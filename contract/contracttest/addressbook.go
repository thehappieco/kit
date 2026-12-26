package contracttest

// The address book (SPEC section 11.22), played in memory: the ten calls
// under /contract/v1/accounts/{sub}/address-book, with what id.'s page and
// the console do as the test's own methods (AllowAddressBook,
// StopAddressBook, SwitchBookSourceOff, DeleteAddressBook,
// DropAddressBookGrants). The fake opens nothing: it checks lengths, hashes
// and versions as the platform does, and a test seals with profiles/platform
// (section 11.21).
//
// Each call spends one of the app's AddressBookCallsPerMinute for that
// account, once its signature holds, else a signed rate_limited. Then it is
// not_found, signed, unless the app follows the account, the account is
// active, and the person allowed the app; only the read of the book answers
// a stopped app, and only the reconciling needs no grant. The deletion of a
// source asks for none of it: an app's DELETE of its own source is always
// taken, and not_found means only that it has no such source there.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thehappieco/kit/contract"
)

// The address book's calls, as Refuse and Corrupt name them. {book} is
// /contract/v1/accounts/{sub}/address-book.
const (
	CallBook             = "book"            // GET {book}
	CallAddBookSource    = "book-source"     // POST {book}/sources
	CallDeleteBookSource = "book-source-off" // DELETE {book}/sources/{id}
	CallReconcileBook    = "book-reconcile"  // POST {book}/sources/reconcile
	CallPutBookChunk     = "book-chunk-put"  // PUT {book}/sources/{id}/snapshots/{seq}/chunks/{i}
	CallCommitSnapshot   = "book-commit"     // POST {book}/sources/{id}/snapshots/{seq}
	CallBookChunk        = "book-chunk"      // GET {book}/sources/{id}/snapshots/{seq}/chunks/{i}
	CallBookRecords      = "book-records"    // GET {book}/records/from/{id}
	CallPutBookRecord    = "book-record-put" // PUT {book}/records/{id}
	CallDeleteBookRecord = "book-record-off" // POST {book}/records/{id}/delete
)

// DefaultAddressBookFeeder is the app that feeds the books when
// Options.AddressBookFeeder is empty.
const DefaultAddressBookFeeder = "mailie"

type addressBook struct {
	id      string
	sources []*bookSource // in the order they were made
	records map[string]contract.BookRecordItem
	// due is set by a restore, while the feeder has not said which sources
	// it still feeds: nothing is served but that call. It ends too when the
	// last source goes.
	due bool
}

type bookSource struct {
	id, app, item, provider string
	seq                     int64
	chunks                  [][]byte
	tag                     contract.Base64URL
	updated                 time.Time
	// staged are the chunks of the one upload under way, of stagedSeq, by
	// their place.
	stagedSeq int64
	staged    map[int][]byte
}

// BookGrant is what id.'s page leaves with the platform when the person
// allows an app: the grant it sealed (platform.SealBookGrant) for the book
// BookID, under GrantID and the app's product key.
type BookGrant struct {
	BookID, GrantID, ProductKeyID string
	Grant                         []byte
}

type bookGrant struct {
	BookGrant
	state string
}

// addressBookApp is an app's side of the books.
type addressBookApp struct {
	bookGrants map[string]*bookGrant // by sub
	bookRate   map[string]*bucket    // by sub
}

func newAddressBookApp() addressBookApp {
	return addressBookApp{bookGrants: map[string]*bookGrant{}, bookRate: map[string]*bucket{}}
}

// maxBookPageBytes is the platform's bound of a records page, which the
// package's tests shorten.
var maxBookPageBytes = contract.MaxBookRecordsPage

// ---------------------------------------------------------------------------
// What the person does
// ---------------------------------------------------------------------------

// AllowAddressBook plays the person allowing app on id.'s page: it makes the
// book when the account has none, stores the grant and publishes the app's
// document. ErrExists for an app allowed already (a live grant is never
// replaced) or for another book than the account's; ErrInvalid for a grant
// the contract would not carry, or while a restore waits for the feeder.
func (p *Platform) AllowAddressBook(app, sub string, g BookGrant) error {
	served := contract.AddressBook{BookID: g.BookID, GrantID: g.GrantID, State: contract.BookAllowed, ProductKeyID: g.ProductKeyID, Grant: g.Grant,
		Sources: []contract.BookSource{}}
	if served.Validate() != nil {
		return ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	st, a := p.apps[app], p.accounts[sub]
	if st == nil || a == nil {
		return ErrUnknown
	}
	book := p.books[sub]
	if book != nil && book.due {
		return ErrInvalid
	}
	if held := st.bookGrants[sub]; held != nil && held.state == contract.BookAllowed || book != nil && book.id != g.BookID {
		return ErrExists
	}
	if book == nil {
		p.books[sub] = &addressBook{id: g.BookID, records: map[string]contract.BookRecordItem{}}
	}
	g.Grant = bytes.Clone(g.Grant)
	st.bookGrants[sub] = &bookGrant{BookGrant: g, state: contract.BookAllowed}
	p.republishLocked()
	return nil
}

// StopAddressBook plays "Parar" in the console: the app's grant goes and its
// document says stopped. Stopping the feeder switches off every source it
// feeds, and deletes the records that rest on them.
func (p *Platform) StopAddressBook(app, sub string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.apps[app]
	if st == nil || st.bookGrants[sub] == nil {
		return ErrUnknown
	}
	st.bookGrants[sub].stop()
	if book := p.books[sub]; book != nil && app == p.feeder {
		book.dropSources(func(*bookSource) bool { return true })
	}
	p.republishLocked()
	return nil
}

func (g *bookGrant) stop() { g.state, g.Grant, g.ProductKeyID = contract.BookStopped, nil, "" }

// SwitchBookSourceOff plays the console's switch: the source, its snapshot
// and the records that rest on it go, and the feeder's document no longer
// lists it.
func (p *Platform) SwitchBookSourceOff(sub, sourceID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	book := p.books[sub]
	if book == nil || book.source(sourceID) == nil {
		return ErrUnknown
	}
	book.dropSources(func(s *bookSource) bool { return s.id == sourceID })
	p.republishLocked()
	return nil
}

// DeleteAddressBook plays the person deleting their book: every app is
// stopped, and the book, its sources and its records are gone. A book made
// after it has another id.
func (p *Platform) DeleteAddressBook(sub string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.books[sub] == nil {
		return ErrUnknown
	}
	delete(p.books, sub)
	for _, app := range p.apps {
		if g := app.bookGrants[sub]; g != nil {
			g.stop()
		}
	}
	p.republishLocked()
	return nil
}

// DropAddressBookGrants plays the operator's step after a restore of the
// platform's database: every grant goes and leaves no trace, so each app's
// document has no address_book, and a book with sources is served to nobody
// until the feeder reconciles it (Client.ReconcileBookSources). Then the
// person allows each app again. Restore runs it too.
func (p *Platform) DropAddressBookGrants() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dropBookGrantsLocked()
	p.republishLocked()
}

func (p *Platform) dropBookGrantsLocked() {
	for _, app := range p.apps {
		clear(app.bookGrants)
	}
	for _, book := range p.books {
		book.due = len(book.sources) > 0
	}
}

// closeAddressBookLocked deletes what the platform holds of a closed
// account's book, the stopped rows with it.
func (p *Platform) closeAddressBookLocked(sub string) {
	delete(p.books, sub)
	for _, app := range p.apps {
		delete(app.bookGrants, sub)
	}
}

// bookMemberLocked is the address_book of sub's document for app, nil when
// the person never allowed it.
func (p *Platform) bookMemberLocked(app *appState, sub string) *contract.AddressBookMember {
	g := app.bookGrants[sub]
	if g == nil {
		return nil
	}
	m := &contract.AddressBookMember{BookID: g.BookID, GrantID: g.GrantID, State: g.state}
	if app.id == p.feeder {
		m.Sources = []string{}
		if book := p.books[sub]; book != nil && book.id == g.BookID {
			m.Sources = book.sourcesOf(app.id)
		}
	}
	return m
}

func (b *addressBook) source(id string) *bookSource {
	for _, s := range b.sources {
		if s.id == id {
			return s
		}
	}
	return nil
}

// sourcesOf lists the ids of the sources app feeds, never nil.
func (b *addressBook) sourcesOf(app string) []string {
	out := []string{}
	for _, s := range b.sources {
		if s.app == app {
			out = append(out, s.id)
		}
	}
	return out
}

// dropSources deletes the sources off names, and every record that rests on
// one of them. A book left with no source waits for its feeder no more.
func (b *addressBook) dropSources(off func(*bookSource) bool) {
	gone := map[string]bool{}
	b.sources = slices.DeleteFunc(b.sources, func(s *bookSource) bool {
		gone[s.id] = off(s)
		return gone[s.id]
	})
	for id, r := range b.records {
		if slices.ContainsFunc(r.Sources, func(s string) bool { return gone[s] }) {
			delete(b.records, id)
		}
	}
	if len(b.sources) == 0 {
		b.due = false
	}
}

// itemDeletedLocked switches off the source of a mailbox the feeder deleted.
func (p *Platform) itemDeletedLocked(app *appState, item string) {
	for _, book := range p.books {
		book.dropSources(func(s *bookSource) bool { return s.app == app.id && s.item == item })
	}
	p.republishLocked()
}

// ---------------------------------------------------------------------------
// The calls
// ---------------------------------------------------------------------------

// matchAddressBook finds the address book's calls for a method and the raw
// path after /contract/v1/. The argument is the path's ids and numbers, the
// account's first, with '/' between them.
func matchAddressBook(method, rest string) (route, string, bool) {
	parts := strings.Split(rest, "/")
	if len(parts) < 3 || parts[0] != "accounts" || parts[2] != "address-book" || !contract.ValidUUID(parts[1]) {
		return route{}, "", false
	}
	sub, tail := parts[1], parts[3:]
	small, large := int64(contract.AddressBookSmallBodyLimit), int64(contract.AddressBookBodyLimit)
	is := func(m string, words ...string) bool {
		if method != m || len(tail) != len(words) {
			return false
		}
		for i, w := range words {
			switch w {
			case "{source}":
				if !contract.ValidUUID(tail[i]) {
					return false
				}
			case "{record}":
				if !contract.ValidBookID(tail[i]) {
					return false
				}
			case "{from}":
				if tail[i] != contract.FirstBookRecord && !contract.ValidBookID(tail[i]) {
					return false
				}
			case "{seq}":
				if pathNumber(tail[i], 1<<31-1) == 0 {
					return false
				}
			case "{i}":
				if pathNumber(tail[i], contract.MaxBookChunks) == 0 {
					return false
				}
			default:
				if tail[i] != w {
					return false
				}
			}
		}
		return true
	}
	arg := func(at ...int) string {
		out := sub
		for _, i := range at {
			out += "/" + tail[i]
		}
		return out
	}
	switch {
	case is(http.MethodGet):
		return route{CallBook, small, (*Platform).readBook}, sub, true
	case is(http.MethodPost, "sources"):
		return route{CallAddBookSource, small, (*Platform).addBookSource}, sub, true
	case is(http.MethodPost, "sources", "reconcile"):
		return route{CallReconcileBook, small, (*Platform).reconcileBook}, sub, true
	case is(http.MethodDelete, "sources", "{source}"):
		return route{CallDeleteBookSource, small, (*Platform).deleteBookSource}, arg(1), true
	case is(http.MethodPut, "sources", "{source}", "snapshots", "{seq}", "chunks", "{i}"):
		return route{CallPutBookChunk, large, (*Platform).putBookChunk}, arg(1, 3, 5), true
	case is(http.MethodGet, "sources", "{source}", "snapshots", "{seq}", "chunks", "{i}"):
		return route{CallBookChunk, small, (*Platform).bookChunk}, arg(1, 3, 5), true
	case is(http.MethodPost, "sources", "{source}", "snapshots", "{seq}"):
		return route{CallCommitSnapshot, small, (*Platform).commitBookSnapshot}, arg(1, 3), true
	case is(http.MethodGet, "records", "from", "{from}"):
		return route{CallBookRecords, small, (*Platform).bookRecords}, arg(2), true
	case is(http.MethodPut, "records", "{record}"):
		return route{CallPutBookRecord, large, (*Platform).putBookRecord}, arg(1), true
	case is(http.MethodPost, "records", "{record}", "delete"):
		return route{CallDeleteBookRecord, small, (*Platform).deleteBookRecord}, arg(1), true
	}
	return route{}, "", false
}

// pathNumber is a decimal number of a path, from 1 to most, written without
// a leading zero or a sign; 0 for anything else.
func pathNumber(s string, most int64) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 1 || n > most || strconv.FormatInt(n, 10) != s {
		return 0
	}
	return n
}

// bookCall is one address book call: its account, the rest of its path, and
// the book and the grant once access let it in.
type bookCall struct {
	*request
	sub   string
	ids   []string
	book  *addressBook
	grant *bookGrant
}

func (c *bookCall) number(i int) int64 { n, _ := strconv.ParseInt(c.ids[i], 10, 64); return n }

// Who a call is for.
const (
	anyAllowed = iota // an app the person allowed
	feederOnly        // the feeder, allowed
	noGrant           // the feeder, allowed or not
	orStopped         // an app allowed or stopped
	ownSource         // any app, whatever the account: serve looks for the app's own source
)

var bookNotFound = refusal(contract.CodeNotFound, "not found")

func takenAnswer() answer {
	return answer{status: http.StatusOK, body: contract.AccessResult{Accepted: true}}
}

// inBook runs serve for a call of the address book, with the lock held: the
// call's rate first, then the body into body (nil for a call with none),
// then who may make it.
func (p *Platform) inBook(rq *request, who int, body interface{ Validate() error }, serve func(*bookCall) answer) answer {
	parts := strings.Split(rq.arg, "/")
	c := &bookCall{request: rq, sub: parts[0], ids: parts[1:]}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !rq.app.allowBookCall(c.sub, p.now()) {
		return refusal(contract.CodeRateLimited, "too many address book calls for this account")
	}
	if body == nil {
		if ans, ok := noBody(rq); !ok {
			return ans
		}
	} else if decodeContract(rq.body, body) != nil || body.Validate() != nil {
		return refusal(contract.CodeInvalid, "the body is not valid")
	}
	if who == ownSource {
		c.book = p.books[c.sub]
		return serve(c)
	}
	a := p.accounts[c.sub]
	if a == nil || a.disabled || !rq.app.follows[c.sub] || (who == feederOnly || who == noGrant) && rq.app.id != p.feeder {
		return bookNotFound
	}
	c.book, c.grant = p.books[c.sub], rq.app.bookGrants[c.sub]
	switch who {
	case noGrant:
		if c.book == nil {
			return bookNotFound
		}
	case orStopped:
		if c.grant == nil {
			return bookNotFound
		}
	default:
		if c.grant == nil || c.grant.state != contract.BookAllowed || c.book == nil || c.book.due {
			return bookNotFound
		}
	}
	return serve(c)
}

// allowBookCall spends one of the account's calls.
func (a *addressBookApp) allowBookCall(sub string, now time.Time) bool {
	b := a.bookRate[sub]
	if b == nil {
		b = &bucket{tokens: contract.AddressBookCallsPerMinute, metered: now}
		a.bookRate[sub] = b
	}
	if elapsed := now.Sub(b.metered).Minutes(); elapsed > 0 {
		b.tokens = min(contract.AddressBookCallsPerMinute, b.tokens+elapsed*contract.AddressBookCallsPerMinute)
	}
	b.metered = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// readBook answers GET {book}.
func (p *Platform) readBook(rq *request) answer {
	return p.inBook(rq, orStopped, nil, func(c *bookCall) answer {
		out := contract.AddressBook{BookID: c.grant.BookID, GrantID: c.grant.GrantID, State: c.grant.state}
		if out.State == contract.BookStopped {
			return answer{status: http.StatusOK, body: out}
		}
		if c.book == nil || c.book.due {
			return bookNotFound
		}
		out.ProductKeyID, out.Grant, out.Sources = c.grant.ProductKeyID, c.grant.Grant, []contract.BookSource{}
		for _, s := range c.book.sources {
			src := contract.BookSource{SourceID: s.id, App: s.app, Provider: s.provider}
			if s.app == rq.app.id {
				src.ItemID = s.item
			}
			if s.seq > 0 {
				src.Snapshot = &contract.BookSnapshot{Seq: s.seq, Hashes: hashesOf(s.chunks), Tag: s.tag, UpdatedAt: contract.T(s.updated)}
			}
			out.Sources = append(out.Sources, src)
		}
		return answer{status: http.StatusOK, body: out}
	})
}

func hashesOf(chunks [][]byte) []contract.Base64URL {
	out := []contract.Base64URL{}
	for _, c := range chunks {
		h := sha256.Sum256(c)
		out = append(out, h[:])
	}
	return out
}

// addBookSource answers POST {book}/sources: for an item the feeder's latest
// snapshot of the person's own personal workspace lists and does not say
// deleted.
func (p *Platform) addBookSource(rq *request) answer {
	var r contract.BookSourceRequest
	return p.inBook(rq, feederOnly, &r, func(c *bookCall) answer {
		if r.BookID != c.book.id {
			return refusal(contract.CodeConflict, "another book")
		}
		for _, s := range c.book.sources {
			if s.app == rq.app.id && s.item == r.ItemID {
				if s.provider != r.Provider {
					return refusal(contract.CodeConflict, "the mailbox's source has another provider")
				}
				return answer{status: http.StatusOK, body: contract.BookSourceAnswer{SourceID: s.id}}
			}
		}
		items := rq.app.snapshots[p.accounts[c.sub].personal].Items
		if !slices.ContainsFunc(items, func(it contract.Item) bool { return it.ID == r.ItemID && it.State != contract.StateDeleted }) {
			return bookNotFound
		}
		if len(c.book.sources) >= contract.MaxBookSources {
			return refusal(contract.CodeInvalid, "the book has its most sources")
		}
		s := &bookSource{id: newUUID(), app: rq.app.id, item: r.ItemID, provider: r.Provider}
		c.book.sources = append(c.book.sources, s)
		p.republishLocked()
		return answer{status: http.StatusOK, body: contract.BookSourceAnswer{SourceID: s.id}}
	})
}

// deleteBookSource answers DELETE {book}/sources/{id}, taken for every
// source the app feeds: with no grant, while the book waits after a restore,
// whether or not the app follows the account, and whatever the account's
// status. A closed account has no book, and so no source.
func (p *Platform) deleteBookSource(rq *request) answer {
	return p.inBook(rq, ownSource, nil, func(c *bookCall) answer {
		if c.book == nil {
			return bookNotFound
		}
		if s := c.book.source(c.ids[0]); s == nil || s.app != rq.app.id {
			return bookNotFound
		}
		c.book.dropSources(func(s *bookSource) bool { return s.id == c.ids[0] })
		p.republishLocked()
		return takenAnswer()
	})
}

// reconcileBook answers POST {book}/sources/reconcile. Only a book that waits
// after a restore loses the sources the feeder left out.
func (p *Platform) reconcileBook(rq *request) answer {
	var r contract.BookReconcile
	return p.inBook(rq, noGrant, &r, func(c *bookCall) answer {
		if r.BookID != c.book.id {
			return refusal(contract.CodeConflict, "another book")
		}
		if c.book.due {
			c.book.dropSources(func(s *bookSource) bool { return s.app == rq.app.id && !slices.Contains(r.Sources, s.id) })
			c.book.due = false
			p.republishLocked()
		}
		return answer{status: http.StatusOK, body: contract.BookReconciled{Sources: c.book.sourcesOf(rq.app.id)}}
	})
}

// putBookChunk answers PUT .../chunks/{i}. Chunk 1 starts an upload, and so
// drops what an abandoned one left, of the same seq too.
func (p *Platform) putBookChunk(rq *request) answer {
	var body contract.BookChunk
	return p.inBook(rq, feederOnly, &body, func(c *bookCall) answer {
		s, seq := c.book.source(c.ids[0]), c.number(1)
		if s == nil || s.app != rq.app.id {
			return bookNotFound
		}
		if seq <= s.seq {
			return refusal(contract.CodeConflict, "the seq only rises")
		}
		i := int(c.number(2))
		if i == 1 || seq != s.stagedSeq {
			s.stagedSeq, s.staged = seq, map[int][]byte{}
		}
		s.staged[i] = body.Chunk
		return takenAnswer()
	})
}

// commitBookSnapshot answers POST .../snapshots/{seq}.
func (p *Platform) commitBookSnapshot(rq *request) answer {
	var body contract.BookCommit
	return p.inBook(rq, feederOnly, &body, func(c *bookCall) answer {
		s, seq := c.book.source(c.ids[0]), c.number(1)
		if s == nil || s.app != rq.app.id {
			return bookNotFound
		}
		same := func(have []contract.Base64URL) bool {
			return slices.EqualFunc(have, body.Hashes, func(a, b contract.Base64URL) bool { return bytes.Equal(a, b) })
		}
		if seq == s.seq && same(hashesOf(s.chunks)) && bytes.Equal(s.tag, body.Tag) {
			return takenAnswer()
		}
		chunks := make([][]byte, 0, len(s.staged))
		for i := 1; i <= len(s.staged); i++ {
			if s.staged[i] != nil {
				chunks = append(chunks, s.staged[i])
			}
		}
		if seq != s.stagedSeq || len(chunks) != len(s.staged) || !same(hashesOf(chunks)) {
			return refusal(contract.CodeConflict, "the chunks held are not the snapshot's")
		}
		s.seq, s.chunks, s.tag, s.updated = seq, chunks, body.Tag, atMicroseconds(p.now())
		s.staged = map[int][]byte{}
		return takenAnswer()
	})
}

// bookChunk answers GET .../chunks/{i}.
func (p *Platform) bookChunk(rq *request) answer {
	return p.inBook(rq, anyAllowed, nil, func(c *bookCall) answer {
		s, seq, i := c.book.source(c.ids[0]), c.number(1), c.number(2)
		switch {
		case s == nil || seq > s.seq:
			return bookNotFound
		case seq < s.seq:
			return refusal(contract.CodeGone, "the snapshot was replaced")
		case int(i) > len(s.chunks):
			return bookNotFound
		}
		return answer{status: http.StatusOK, body: contract.BookChunk{Chunk: s.chunks[i-1]}}
	})
}

// bookRecords answers GET {book}/records/from/{id}.
func (p *Platform) bookRecords(rq *request) answer {
	return p.inBook(rq, anyAllowed, nil, func(c *bookCall) answer {
		var ids []string
		for id := range c.book.records {
			if id >= c.ids[0] {
				ids = append(ids, id)
			}
		}
		slices.Sort(ids)
		page := contract.BookRecordPage{BookID: c.book.id, Records: []contract.BookRecordItem{}}
		size := 0
		for _, id := range ids {
			r := c.book.records[id]
			text, err := json.Marshal(r)
			if err != nil {
				return refusal(contract.CodeUnavailable, "try again")
			}
			if size += len(text) + 1; size > maxBookPageBytes && len(page.Records) > 0 {
				page.Next = &id
				break
			}
			page.Records = append(page.Records, r)
		}
		return answer{status: http.StatusOK, body: page}
	})
}

// putBookRecord answers PUT {book}/records/{id}.
func (p *Platform) putBookRecord(rq *request) answer {
	var w contract.BookRecordWrite
	return p.inBook(rq, anyAllowed, &w, func(c *bookCall) answer {
		id := c.ids[0]
		if w.BookID != c.book.id {
			return refusal(contract.CodeConflict, "another book")
		}
		held, ok := c.book.records[id]
		if ok && held.Version == w.Version && slices.Equal(held.Sources, w.Sources) && bytes.Equal(held.Record, w.Record) {
			return takenAnswer()
		}
		if w.Version != held.Version+1 {
			return refusal(contract.CodeConflict, "another version")
		}
		for _, s := range w.Sources {
			if c.book.source(s) == nil {
				return bookNotFound
			}
		}
		total := len(w.Record) - len(held.Record)
		for _, r := range c.book.records {
			total += len(r.Record)
		}
		if !ok && len(c.book.records) >= contract.MaxBookRecords || total > contract.MaxBookRecordBytes {
			return refusal(contract.CodeInvalid, "the book has its most records")
		}
		c.book.records[id] = contract.BookRecordItem{RecordID: id, Version: w.Version, Sources: w.Sources, Record: w.Record}
		return takenAnswer()
	})
}

// deleteBookRecord answers POST {book}/records/{id}/delete.
func (p *Platform) deleteBookRecord(rq *request) answer {
	var d contract.BookRecordDelete
	return p.inBook(rq, anyAllowed, &d, func(c *bookCall) answer {
		if d.BookID != c.book.id {
			return refusal(contract.CodeConflict, "another book")
		}
		held, ok := c.book.records[c.ids[0]]
		if !ok {
			return bookNotFound
		}
		if held.Version != d.Version {
			return refusal(contract.CodeConflict, "another version")
		}
		delete(c.book.records, held.RecordID)
		return takenAnswer()
	})
}

// String leaves the grant out.
func (g BookGrant) String() string {
	return fmt.Sprintf("contracttest.BookGrant{BookID: %q, GrantID: %q, ProductKeyID: %q}", g.BookID, g.GrantID, g.ProductKeyID)
}
