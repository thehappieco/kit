package jose_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/thehappieco/kit/jose"
)

// issuer publishes a key set to one KeyCache, on a clock the test moves.
type issuer struct {
	t     *testing.T
	cache *jose.KeyCache

	mu     sync.Mutex
	now    time.Time
	keys   []*jose.Key
	err    error
	reads  int
	during func()
}

func newIssuer(t *testing.T, keys ...*jose.Key) *issuer {
	i := &issuer{t: t, now: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC), keys: keys}
	i.cache = jose.NewKeyCache(i.fetch, func() time.Time { i.mu.Lock(); defer i.mu.Unlock(); return i.now })
	return i
}

func (i *issuer) fetch(ctx context.Context) (*jose.KeySet, error) {
	i.mu.Lock()
	during := i.during
	i.mu.Unlock()
	if during != nil {
		during()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.reads++
	if i.err != nil {
		return nil, i.err
	}
	return jose.ParseKeySet(publish(i.t, i.keys...))
}

func (i *issuer) set(f func()) { i.mu.Lock(); defer i.mu.Unlock(); f() }

func (i *issuer) wait(d time.Duration) { i.set(func() { i.now = i.now.Add(d) }) }

// verify signs a token under k and checks it, wanting want (nil for taken)
// and the key set read reads times in all.
func (i *issuer) verify(step string, k *jose.Key, want error, reads int) {
	i.t.Helper()
	token, err := jose.Sign(k, "a-type", claims{Sub: "u1"})
	if err != nil {
		i.t.Fatal(err)
	}
	var got claims
	if err := i.cache.Verify(i.t.Context(), token, "a-type", &got); !errors.Is(err, want) || err == nil && got.Sub != "u1" {
		i.t.Fatalf("%s: %v, want %v", step, err, want)
	}
	i.cache.Settled()
	i.set(func() {
		if i.reads != reads {
			i.t.Fatalf("%s: the key set was read %d times, want %d", step, i.reads, reads)
		}
	})
}

func TestAnUnknownKidReadsTheKeySetAgainAtMostOnceEveryThirtySeconds(t *testing.T) {
	a, b, stranger := newKey(t), newKey(t), newKey(t)
	i := newIssuer(t, a)
	i.verify("the first token", a, nil, 1)
	i.set(func() { i.keys = []*jose.Key{a, b} })
	i.wait(10 * time.Second)
	i.verify("10 s later, the new key", b, jose.ErrUnknownKey, 1)
	i.wait(20*time.Second - time.Nanosecond)
	i.verify("just under 30 s later", b, jose.ErrUnknownKey, 1)
	i.wait(time.Nanosecond)
	i.verify("30 s later", b, nil, 2)
	i.verify("the old key, still published", a, nil, 2)
	i.wait(30 * time.Second)
	i.verify("a key never published", stranger, jose.ErrUnknownKey, 3)
	i.verify("and again", stranger, jose.ErrUnknownKey, 3)

	// Tokens that need the same reading share one.
	c := newKey(t)
	i.set(func() { i.keys = []*jose.Key{b, c} })
	i.wait(30 * time.Second)
	token, _ := jose.Sign(c, "a-type", claims{})
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := i.cache.Payload(context.Background(), token, "a-type"); err != nil {
				t.Errorf("a token under the newly published key: %v", err)
			}
		})
	}
	wg.Wait()
	i.verify("the retired key", a, jose.ErrUnknownKey, 4)
}

// Past its hour a set goes on being used, and the reading that replaces it
// holds nobody up but a token under a key it lacks.
func TestAKeySetIsReadAgainAfterAnHourWhileTheOldOneIsUsed(t *testing.T) {
	a, b := newKey(t), newKey(t)
	i := newIssuer(t, a)
	i.verify("the first token", a, nil, 1)
	i.wait(jose.KeySetMaxAge - time.Second)
	i.verify("just under an hour later", a, nil, 1)
	i.wait(time.Second)
	i.verify("an hour later", a, nil, 2)
	i.set(func() { i.keys = []*jose.Key{b} })
	i.wait(jose.KeySetMaxAge)
	i.verify("a key retired since, under the old set", a, nil, 3)
	i.verify("and once the new one is read", a, jose.ErrUnknownKey, 3)
	i.verify("the new key, from the same reading", b, nil, 3)
	down := errors.New("down")
	i.set(func() { i.err = down })
	i.wait(jose.KeySetMaxAge)
	i.verify("an hour later, with the issuer down", b, nil, 4)
	i.verify("right after, without asking again", b, nil, 4)
	i.wait(jose.KeySetRefetchInterval)
	i.verify("30 s later, asking again", b, nil, 5)
	i.verify("an unknown key, with the issuer down", a, down, 5)
	i.wait(jose.KeySetRefetchInterval)
	i.verify("and 30 s later", a, down, 6)
	// A clock set back trusts no set for longer: it is read again.
	i.set(func() { i.err = nil })
	i.wait(-2 * time.Hour)
	i.verify("the clock set back", b, nil, 7)
}

func TestAnIssuerThatHangsHoldsUpOnlyWhatTheSetKeptLacks(t *testing.T) {
	a, b := newKey(t), newKey(t)
	i := newIssuer(t, a)
	i.verify("the first token", a, nil, 1)
	hang := make(chan struct{})
	i.set(func() { i.keys, i.during = []*jose.Key{a, b}, func() { <-hang } })
	i.wait(jose.KeySetMaxAge)
	under := func(k *jose.Key) error {
		token, _ := jose.Sign(k, "a-type", claims{})
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err := i.cache.Payload(ctx, token, "a-type")
		return err
	}
	if err := errors.Join(under(a), i.cache.Ready(t.Context())); err != nil {
		t.Fatalf("a key the old set has: %v", err)
	}
	if err := under(b); !errors.Is(err, jose.ErrUnknownKey) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a key it lacks, given 50 ms: %v", err)
	}
	close(hang)
	i.verify("the reading it began, once it ends", b, nil, 2)
}

func TestAFirstSetIsReadBeforeItIsNeeded(t *testing.T) {
	a := newKey(t)
	i := newIssuer(t, a)
	i.set(func() { i.err = errors.New("down") })
	for range 2 {
		if err := i.cache.Ready(t.Context()); !errors.Is(err, jose.ErrKeySetUnread) || i.reads != 1 {
			t.Fatalf("with the issuer down: %v, %d reads", err, i.reads)
		}
	}
	i.set(func() { i.err = nil })
	i.wait(jose.KeySetRefetchInterval)
	if err := i.cache.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
	i.verify("the first token", a, nil, 2)
	i.set(func() { i.err = errors.New("down") })
	i.wait(24 * time.Hour)
	if err := i.cache.Ready(t.Context()); err != nil {
		t.Fatalf("with an old set: %v", err)
	}
}

func TestWithNoKeySetNothingVerifiesAndTheIssuerIsNotAskedAgainAtOnce(t *testing.T) {
	a := newKey(t)
	i := newIssuer(t)
	i.set(func() { i.err = errors.New("down") })
	i.verify("the first token", a, jose.ErrKeySetUnread, 1)
	i.verify("right after", a, jose.ErrKeySetUnread, 1)
	i.set(func() { i.err, i.keys = nil, []*jose.Key{a} })
	i.wait(jose.KeySetRefetchInterval)
	i.verify("30 s later, with the issuer back", a, nil, 2)

	empty := jose.NewKeyCache(func(context.Context) (*jose.KeySet, error) { return nil, nil }, nil)
	token, _ := jose.Sign(a, "a-type", claims{})
	if _, err := empty.Payload(t.Context(), token, "a-type"); !errors.Is(err, jose.ErrKeySetUnread) {
		t.Fatalf("a fetch that gives no set and no error: %v", err)
	}
}

func TestATokenRefusedWhateverTheKeysNeverReadsTheKeySet(t *testing.T) {
	k := newKey(t)
	i := newIssuer(t, k)
	token, _ := jose.Sign(k, "a-type", claims{})
	for name, tc := range map[string]struct {
		token, typ string
		want       error
	}{
		"another type":       {token, jose.TypeJWT, jose.ErrHeader},
		"no type asked for":  {token, "", jose.ErrHeader},
		"not three segments": {"a.b", "a-type", jose.ErrMalformed},
		"a short signature":  {withSignature(t, token, make([]byte, 63)), "a-type", jose.ErrSignature},
	} {
		if _, err := i.cache.Payload(t.Context(), tc.token, tc.typ); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if i.reads != 0 {
		t.Fatalf("the key set was read %d times", i.reads)
	}
}

// A caller that goes away in the middle of a reading neither spoils it for
// the others nor makes the app read again sooner.
func TestACallerThatGoesAwayCostsNobodyTheKeySet(t *testing.T) {
	k := newKey(t)
	i := newIssuer(t, k)
	ctx, cancel := context.WithCancel(context.Background())
	i.during = cancel
	token, _ := jose.Sign(k, "a-type", claims{})
	if _, err := i.cache.Payload(ctx, token, "a-type"); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	i.verify("the next caller, from the same reading", k, nil, 1)

	gone := newIssuer(t, k)
	if _, err := gone.cache.Payload(ctx, token, "a-type"); !errors.Is(err, context.Canceled) || gone.reads != 0 {
		t.Fatalf("a caller already gone: %v, %d reads", err, gone.reads)
	}
	gone.verify("and it did not count", k, nil, 1)
}

func TestATokenOfOneTypeNeverPassesForAnother(t *testing.T) {
	k := newKey(t)
	for _, typ := range []string{jose.TypeJWT, "thehappie-signin+jwt", "application/x.y_z"} {
		token, err := jose.Sign(k, typ, claims{Sub: "u1"})
		if err != nil {
			t.Fatal(err)
		}
		if err := jose.Verify(token, typ, lookup(k), nil); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
		for _, other := range []string{"jwt", "JWT ", typ + "x", ""} {
			if err := jose.Verify(token, other, lookupNever(t), nil); !errors.Is(err, jose.ErrHeader) {
				t.Errorf("a %s token asked for as %q: %v", typ, other, err)
			}
		}
	}
	for _, typ := range []string{"", `a"b`, `a\b`, "a b", "é", string(make([]byte, 65))} {
		if _, err := jose.Sign(k, typ, claims{}); !errors.Is(err, jose.ErrHeader) {
			t.Errorf("Sign took the type %q: %v", typ, err)
		}
	}
}

func TestAPayloadComesBackByteForByte(t *testing.T) {
	k := newKey(t)
	const payload = `{ "a":1, "a":2, "A":3 }`
	got, err := jose.Payload(signRaw(t, k.Private, header(k.ID), payload), jose.TypeJWT, lookup(k))
	if err != nil || string(got) != payload {
		t.Fatalf("%q, %v", got, err)
	}
}

func TestTheKeySetIsReadOnlyFromAnAnswerThatIsOne(t *testing.T) {
	k := newKey(t)
	good := publish(t, k)
	answer := func(status int, media string, body []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", media)
			w.WriteHeader(status)
			_, _ = w.Write(body)
		}
	}
	mux := http.NewServeMux()
	mux.Handle("/good", answer(200, "application/json; charset=utf-8", good))
	mux.Handle("/html", answer(200, "text/html", good))
	mux.Handle("/down", answer(503, "application/json", good))
	mux.Handle("/partial", answer(200, "application/json", good[:len(good)-1]))
	mux.Handle("/long", answer(200, "application/json", append(good, make([]byte, 64<<10)...)))
	mux.Handle("/moved", http.RedirectHandler("/good", http.StatusFound))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	set, err := jose.FetchKeySet(t.Context(), srv.Client(), srv.URL+"/good")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.Lookup(k.ID); !ok {
		t.Fatal("the key did not come back")
	}
	for _, path := range []string{"/html", "/down", "/moved", "/none"} {
		if _, err := jose.FetchKeySet(t.Context(), nil, srv.URL+path); !errors.Is(err, jose.ErrKeySetUnread) {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, path := range []string{"/partial", "/long"} {
		if _, err := jose.FetchKeySet(t.Context(), nil, srv.URL+path); !errors.Is(err, jose.ErrKeySet) {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, address := range []string{"http://id.example.test/jwks", "http://127.0.0.1.example.test/", "ftp://127.0.0.1/", "https://u:p@127.0.0.1/", "https:///x", "/x", ""} {
		if _, err := jose.FetchKeySet(t.Context(), nil, address); !errors.Is(err, jose.ErrKeySetUnread) {
			t.Errorf("%q: %v", address, err)
		}
	}
}
