package jose

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// How an app keeps an issuer's key set (SPEC section 11.25).
const (
	// KeySetMaxAge is how long a key set is used before a new one is read.
	KeySetMaxAge = time.Hour
	// KeySetRefetchInterval is how often, at most, a key set is read: a token
	// under a kid the set lacks waits for it.
	KeySetRefetchInterval = 30 * time.Second
	// KeySetFetchTimeout bounds one reading of the key set.
	KeySetFetchTimeout = 3 * time.Second
)

// ErrKeySetUnread means the issuer's key set was asked for and could not be
// read. Alone, no set was ever read; beside ErrUnknownKey, the set kept lacks
// the token's key and a newer one could not be had.
var ErrKeySetUnread = errors.New("jose: the key set could not be read")

// KeyCache is an issuer's key set as an app keeps it: used for KeySetMaxAge,
// then still used while a new one is read beside it; read again too for a
// token under a kid it lacks, the one case in which a call waits; at most
// once every KeySetRefetchInterval, whoever asks and whether the last reading
// succeeded; and the last good set kept while a new one cannot be had. So a
// rotation reaches the app as soon as a token under the new key does, an
// issuer that does not answer holds up nothing that the set kept can check,
// and a stream of tokens under made-up kids never makes the app hammer it.
//
// An app that must not begin what it cannot check calls Ready first.
//
// Its methods are safe for concurrent use.
type KeyCache struct {
	fetch func(context.Context) (*KeySet, error)
	now   func() time.Time

	mu sync.Mutex
	// current is the last good set, nil until one is read.
	current *cachedKeySet
	// reading is the reading under way, nil for none; triedAt is when the
	// last one began, and failed its error.
	reading *reading
	triedAt time.Time
	failed  error
}

type cachedKeySet struct {
	set    *KeySet
	readAt time.Time
}

// reading is one reading of the set: done is closed once it ended.
type reading struct {
	done chan struct{}
	set  *cachedKeySet
	err  error
}

// NewKeyCache keeps the key set that fetch reads, such as
//
//	func(ctx context.Context) (*jose.KeySet, error) {
//		return jose.FetchKeySet(ctx, client, "https://id.thehappie.co/.well-known/jwks.json")
//	}
//
// on the clock now (time.Now when nil). fetch runs in a goroutine of its own,
// one at a time, under a context that ends after KeySetFetchTimeout. Nothing
// is read before the first token, or Ready.
func NewKeyCache(fetch func(context.Context) (*KeySet, error), now func() time.Time) *KeyCache {
	if now == nil {
		now = time.Now
	}
	return &KeyCache{fetch: fetch, now: now}
}

// Ready returns nil once a set is held, whatever its age: at once when one
// is, and else after reading a first one. Its error is ErrKeySetUnread. An
// app calls it before it spends what a token would then be checked for.
func (c *KeyCache) Ready(ctx context.Context) error {
	_, err := c.held(ctx)
	return err
}

// Verify is Payload, and decodes the claims into dst as the package's Verify
// does.
func (c *KeyCache) Verify(ctx context.Context, token, typ string, dst any) error {
	payload, err := c.Payload(ctx, token, typ)
	if err != nil || dst == nil {
		return err
	}
	if err := json.Unmarshal(payload, dst); err != nil {
		return fmt.Errorf("%w: claims: %w", ErrMalformed, err)
	}
	return nil
}

// Payload is the package's Payload under the issuer's key set, read or read
// again as KeyCache says. Its errors are the package's and ErrKeySetUnread.
// A malformed token never makes it read the set.
func (c *KeyCache) Payload(ctx context.Context, token, typ string) ([]byte, error) {
	// A first pass with no key: everything but the signature, so that what is
	// refused whatever the keys costs no reading of them.
	if _, err := Payload(token, typ, (*KeySet)(nil).Lookup); !errors.Is(err, ErrUnknownKey) {
		return nil, err
	}
	kept, err := c.held(ctx)
	if err != nil {
		return nil, err
	}
	payload, err := Payload(token, typ, kept.set.Lookup)
	if !errors.Is(err, ErrUnknownKey) {
		return payload, err
	}
	fresh, ferr := c.wait(ctx, c.newer(ctx, kept))
	switch {
	case errors.Is(ferr, errJustRead):
		return nil, err
	case ferr != nil:
		return nil, fmt.Errorf("%w: %w", err, ferr)
	}
	return Payload(token, typ, fresh.set.Lookup)
}

// held is the set to verify with: the one kept, a newer one asked for beside
// it once it is KeySetMaxAge old, and waited for only when there is none.
func (c *KeyCache) held(ctx context.Context) (*cachedKeySet, error) {
	c.mu.Lock()
	kept := c.current
	c.mu.Unlock()
	if kept == nil {
		return c.wait(ctx, c.newer(ctx, nil))
	}
	// A clock that went back is no reason to trust a set for longer.
	if age := c.now().Sub(kept.readAt); age < 0 || age >= KeySetMaxAge {
		c.newer(ctx, kept)
	}
	return kept, nil
}

// errJustRead: the set was read less than KeySetRefetchInterval ago, so there
// is no newer one to ask for yet. No caller sees it.
var errJustRead = errors.New("jose: the key set was just read")

// newer is a set to replace seen, the one the caller found too old or lacking
// a kid (nil for none): the one held, if another reading replaced seen
// meanwhile; the reading under way; or one begun now, unless one began less
// than KeySetRefetchInterval ago, whose failure is then the answer again. A
// reading outlives the caller that began it, so nobody makes the app read
// more often by giving up.
func (c *KeyCache) newer(ctx context.Context, seen *cachedKeySet) *reading {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != seen {
		return ended(c.current, nil)
	}
	if c.reading != nil {
		return c.reading
	}
	if err := ctx.Err(); err != nil {
		return ended(nil, fmt.Errorf("%w: %w", ErrKeySetUnread, err))
	}
	now := c.now()
	if since := now.Sub(c.triedAt); !c.triedAt.IsZero() && since >= 0 && since < KeySetRefetchInterval {
		if c.failed != nil {
			return ended(nil, c.failed)
		}
		return ended(nil, errJustRead)
	}
	r := &reading{done: make(chan struct{})}
	c.reading, c.triedAt = r, now
	go c.read(context.WithoutCancel(ctx), r, now)
	return r
}

func ended(set *cachedKeySet, err error) *reading {
	r := &reading{done: make(chan struct{}), set: set, err: err}
	close(r.done)
	return r
}

func (c *KeyCache) read(ctx context.Context, r *reading, at time.Time) {
	ctx, cancel := context.WithTimeout(ctx, KeySetFetchTimeout)
	defer cancel()
	set, err := c.fetch(ctx)
	switch {
	case err != nil:
		r.err = fmt.Errorf("%w: %w", ErrKeySetUnread, err)
	case len(set.Kids()) == 0:
		r.err = fmt.Errorf("%w: it holds no key", ErrKeySetUnread)
	default:
		r.set = &cachedKeySet{set: set, readAt: at}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reading, c.failed = nil, r.err
	if r.err == nil {
		c.current = r.set
	}
	close(r.done)
}

// wait is what r gives, or the caller's own end before it.
func (c *KeyCache) wait(ctx context.Context, r *reading) (*cachedKeySet, error) {
	select {
	case <-r.done:
		return r.set, r.err
	default:
	}
	select {
	case <-r.done:
		return r.set, r.err
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", ErrKeySetUnread, ctx.Err())
	}
}

// FetchKeySet reads the key set published at address, an https URL, or, for
// development, an http one on a loopback address or a localhost name: whoever
// could change the answer on its way could sign as the issuer. It takes a
// 200 of application/json, at most 64 KiB, that ParseKeySet reads, and
// follows no redirect, whatever hc says; hc is http.DefaultClient when nil.
func FetchKeySet(ctx context.Context, hc *http.Client, address string) (*KeySet, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.User != nil || u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		return nil, fmt.Errorf("%w: not an https address", ErrKeySetUnread)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeySetUnread, err)
	}
	req.Header.Set("Accept", "application/json")
	if hc == nil {
		hc = http.DefaultClient
	}
	once := *hc
	once.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	once.Jar = nil
	res, err := once.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeySetUnread, err)
	}
	defer res.Body.Close() //nolint:errcheck // read, or refused anyway
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrKeySetUnread, res.StatusCode)
	}
	if media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type")); err != nil || media != "application/json" {
		return nil, fmt.Errorf("%w: not application/json", ErrKeySetUnread)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxJWKSLen+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeySetUnread, err)
	}
	return ParseKeySet(body)
}

// loopback reports whether plain http may be used with host.
func loopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
