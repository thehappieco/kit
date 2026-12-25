package contract

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strconv"
)

// The address book over the contract (SPEC section 11.22; the platform's
// decision 0077): how an app the person allowed gets its grant, how the
// feeder (Mailie) sends each source's sealed snapshot, and how the apps read
// and write the person's sealed records. Every sealed body is package
// profiles/platform's (section 11.21), opened by neither the platform nor
// this package, which checks only its length and its spelling.
//
// The calls are under /contract/v1/accounts/{sub}/address-book, each a
// method of Client. An app reads that it was allowed or stopped in its
// account document (AccountDoc.AddressBook):
//
//   - it erases the book's key and its copy only on state stopped, for the
//     grant_id it holds or for a later one of the same book, or on another
//     book_id, which means the book it holds was deleted. An app that only
//     reads erases on any other book_id and opens the book named. The feeder
//     erases only on a later one than it pinned (UUIDv7s, so the greater
//     text): an older one, which a restore can bring back, it does not use,
//     and it erases nothing for it. It then also drops the feed key and every
//     provider's token of that book, and of a stopped one keeps the book_id
//     alone (BookReconcile);
//   - state allowed with another grant_id under the same book_id is no stop:
//     the person allowed the app again, after a stop it did not see or after a
//     restore. It replaces only the wrapped key and the copy opened with it.
//     The feeder keeps its feed key and its tokens, and ends exactly the
//     sources that count as missing from sources (AddressBookMember.Sources),
//     which are all of them after a real stop;
//   - an absent member, or a signed not_found, only stops use: a restore of
//     the platform's database must destroy nobody's key. A malformed member
//     reads as absent (AccountDoc.UnmarshalJSON).

// Base64URL is bytes the wire carries as unpadded base64url in their one
// canonical spelling. It prints as its length alone.
type Base64URL []byte

// b64 refuses padding, another alphabet and trailing bits set. It skips line
// breaks, which UnmarshalJSON refuses first.
var b64 = base64.RawURLEncoding.Strict()

// MarshalJSON writes the text.
func (b Base64URL) MarshalJSON() ([]byte, error) {
	out := make([]byte, 0, b64.EncodedLen(len(b))+2)
	return append(b64.AppendEncode(append(out, '"'), b), '"'), nil
}

// UnmarshalJSON reads the text in its canonical spelling, with no JSON
// escape. Any failure is ErrInvalid and says nothing of the text.
func (b *Base64URL) UnmarshalJSON(raw []byte) error {
	if len(raw) < 2 || raw[0] != '"' || bytes.ContainsAny(raw, "\\\r\n") {
		return invalid("not base64url")
	}
	out, err := b64.AppendDecode(nil, raw[1:len(raw)-1])
	if err != nil {
		return invalid("not base64url")
	}
	*b = out
	return nil
}

func (b Base64URL) String() string { return fmt.Sprintf("contract.Base64URL(%d bytes)", len(b)) }

// Format writes String for every verb.
func (b Base64URL) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, b.String()) }

// LogValue is the length alone.
func (b Base64URL) LogValue() slog.Value { return slog.IntValue(len(b)) }

// The bounds of the address book on the platform.
const (
	// AddressBookBodyLimit is the body limit of a chunk and of a record;
	// every other call's is AddressBookSmallBodyLimit.
	AddressBookBodyLimit      = 1 << 20
	AddressBookSmallBodyLimit = 4 << 10
	// AddressBookCallsPerMinute is how many calls one app may make a minute
	// for one account, beside its 50 a second.
	AddressBookCallsPerMinute = 120
	// MaxBookChunks is the most chunks of a source's snapshot.
	MaxBookChunks = 32
	// MaxBookSources is the most sources of a book.
	MaxBookSources = 20
	// MaxBookRecords and MaxBookRecordBytes bound a book's records: their
	// number, and the sum of their sealed lengths.
	MaxBookRecords     = 5000
	MaxBookRecordBytes = 32 << 20
	// MaxBookRecordSources is the most sources a record rests on.
	MaxBookRecordSources = 16
	// MaxBookRecordsPage is the size the platform ends a page of records at,
	// in bytes of its JSON; a first record over it still comes alone.
	MaxBookRecordsPage = 4 << 20

	// The sealed lengths of section 11.21: a plaintext is 1 to 32 steps of 16
	// KiB; a chunk adds its enc and tag, a record its first byte, nonce and
	// tag.
	bookStep       = 16 << 10
	maxBookSteps   = 32
	bookChunkOver  = 48
	bookRecordOver = 29
	bookGrantLen   = 61
	bookHashLen    = 32
	maxBookNumber  = 1<<31 - 1
)

// FirstBookRecord is the id Client.BookRecords starts from: the nil UUID,
// before every record's.
const FirstBookRecord = "00000000-0000-0000-0000-000000000000"

// The states of an app's grant.
const (
	BookAllowed = "allowed"
	BookStopped = "stopped"
)

// The providers of a source.
const (
	BookProviderGoogle    = "google"
	BookProviderMicrosoft = "microsoft"
	BookProviderCardDAV   = "carddav"
)

var (
	bookIDRE       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	productKeyIDRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:([1-9][0-9]{0,9})$`)
)

// ValidBookID reports whether s is the id of a book or of a record: a
// canonical lowercase UUIDv7.
func ValidBookID(s string) bool { return bookIDRE.MatchString(s) }

func validProductKeyID(s string) bool {
	m := productKeyIDRE.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	return err == nil && n <= maxBookNumber
}

// validBookSeal reports whether n is the length of a sealed plaintext with
// over bytes around it.
func validBookSeal(n, over int) bool {
	n -= over
	return n >= bookStep && n <= maxBookSteps*bookStep && n%bookStep == 0
}

// validBookIDs checks a list of source ids: at most max, each a UUID, none
// twice, and in ascending order when sorted.
func validBookIDs(ids []string, max int, sorted bool) bool {
	if ids == nil || len(ids) > max {
		return false
	}
	seen := make(map[string]bool, len(ids))
	for i, id := range ids {
		if !ValidUUID(id) || seen[id] || sorted && i > 0 && ids[i-1] >= id {
			return false
		}
		seen[id] = true
	}
	return true
}

// AddressBookMember is an account document's address_book: whether the
// person allowed this app to read their book, and by which grant. The
// document of an account that never allowed the app has none. Whoever writes
// one checks it with Validate; a document read with a malformed one is read
// without it (AccountDoc.UnmarshalJSON).
type AddressBookMember struct {
	BookID  string `json:"book_id"`
	GrantID string `json:"grant_id"`
	State   string `json:"state"`
	// Sources are the ids of the sources the app feeds, for the feeder alone,
	// [] when it feeds none. For the feeder, a source missing from them was
	// switched off, except after a new generation, when it reconciles first
	// (Client.ReconcileBookSources). It counts as missing only once a document
	// has named it, or once a Client.Account sent after Client.AddBookSource
	// returned shows that it is not there: a document computed before the
	// source was made may be applied after it, and its token was just granted.
	// Nil means the platform did not say, never that every source is off.
	Sources []string `json:"sources,omitzero"`
}

type addressBookMemberWire AddressBookMember

// UnmarshalJSON reads the member as every client reads what the platform
// sends: its own members by their exact names, none null, and any other
// ignored.
func (m *AddressBookMember) UnmarshalJSON(b []byte) error {
	return readSent(b, (*addressBookMemberWire)(m), "address_book")
}

// readSent is decodeSent into a value of its own, so that a refusal leaves
// dst as it was.
func readSent[T any](raw []byte, dst *T, what string) error {
	var w T
	if err := decodeSent(raw, &w, what); err != nil {
		return err
	}
	*dst = w
	return nil
}

// Validate checks every member.
func (m AddressBookMember) Validate() error {
	switch {
	case !ValidBookID(m.BookID):
		return invalid("address_book.book_id")
	case !ValidUUID(m.GrantID):
		return invalid("address_book.grant_id")
	case m.State != BookAllowed && m.State != BookStopped:
		return invalid("address_book.state")
	case m.Sources != nil && !validBookIDs(m.Sources, MaxBookSources, false):
		return invalid("address_book.sources")
	}
	return nil
}

// AddressBook is an account's book as an app may read it:
// GET .../address-book. A stopped app gets the grant it had, stopped, and
// nothing else.
type AddressBook struct {
	BookID  string `json:"book_id"`
	GrantID string `json:"grant_id"`
	State   string `json:"state"`
	// ProductKeyID and Grant are for an allowed app: what the app's page
	// opens with the product key id. delivers (section 11.21).
	ProductKeyID string    `json:"product_key_id,omitzero"`
	Grant        Base64URL `json:"grant,omitzero"`
	// Sources are every source of the book, for an allowed app.
	Sources []BookSource `json:"sources,omitzero"`
}

type addressBookWire AddressBook

// UnmarshalJSON reads the answer as AddressBookMember is read.
func (a *AddressBook) UnmarshalJSON(b []byte) error {
	return readSent(b, (*addressBookWire)(a), "address book")
}

// BookSource is one source of a book: one connected email account.
type BookSource struct {
	SourceID string `json:"source_id"`
	// App is the feeder, and Provider where its contacts come from.
	App      string `json:"app"`
	Provider string `json:"provider"`
	// ItemID is the feeder's own id of the mailbox, for the feeder alone.
	ItemID string `json:"item_id,omitzero"`
	// Snapshot is the source's current snapshot, null until the first.
	Snapshot *BookSnapshot `json:"snapshot"`
}

// BookSnapshot is what a reader checks a source's chunks against
// (platform.CheckSnapshot): their number is the number of hashes.
type BookSnapshot struct {
	Seq       int64       `json:"seq"`
	Hashes    []Base64URL `json:"hashes"`
	Tag       Base64URL   `json:"tag"`
	UpdatedAt Time        `json:"updated_at"`
}

// Validate checks every member.
func (a AddressBook) Validate() error {
	if err := (AddressBookMember{BookID: a.BookID, GrantID: a.GrantID, State: a.State}).Validate(); err != nil {
		return err
	}
	if a.State == BookStopped {
		if a.ProductKeyID != "" || a.Grant != nil || a.Sources != nil {
			return invalid("a stopped app gets no grant and no source")
		}
		return nil
	}
	switch {
	case !validProductKeyID(a.ProductKeyID):
		return invalid("product_key_id")
	case len(a.Grant) != bookGrantLen || a.Grant[0] != 1:
		return invalid("grant")
	case a.Sources == nil || len(a.Sources) > MaxBookSources:
		return invalid("sources")
	}
	seen := map[string]bool{}
	for _, s := range a.Sources {
		switch {
		case !ValidUUID(s.SourceID) || seen[s.SourceID]:
			return invalid("sources[].source_id")
		case !ValidApp(s.App):
			return invalid("sources[].app")
		case !validProvider(s.Provider):
			return invalid("sources[].provider")
		case s.ItemID != "" && !ValidItemID(s.ItemID):
			return invalid("sources[].item_id")
		}
		seen[s.SourceID] = true
		if s.Snapshot == nil {
			continue
		}
		if !validBookNumber(s.Snapshot.Seq) || s.Snapshot.UpdatedAt.IsZero() {
			return invalid("sources[].snapshot")
		}
		if err := (BookCommit{Hashes: s.Snapshot.Hashes, Tag: s.Snapshot.Tag}).Validate(); err != nil {
			return err
		}
	}
	return nil
}

func validProvider(p string) bool {
	return p == BookProviderGoogle || p == BookProviderMicrosoft || p == BookProviderCardDAV
}

// validBookNumber reports whether n is a seq or a version.
func validBookNumber(n int64) bool { return n >= 1 && n <= maxBookNumber }

// BookSourceRequest switches a source on: POST .../address-book/sources, for
// the feeder. The same mailbox again gives the source it already has, so a
// request whose answer was lost is sent again.
type BookSourceRequest struct {
	// BookID is the book the feeder pinned. Another one is a signed conflict:
	// the person deleted that book and made a new one, or a restore brought an
	// older book back (BookReconcile).
	BookID   string `json:"book_id"`
	ItemID   string `json:"item_id"`
	Provider string `json:"provider"`
}

// Validate checks every member.
func (r BookSourceRequest) Validate() error {
	switch {
	case !ValidBookID(r.BookID):
		return invalid("book_id")
	case !ValidItemID(r.ItemID):
		return invalid("item_id")
	case !validProvider(r.Provider):
		return invalid("provider")
	}
	return nil
}

// BookSourceAnswer names the source made.
type BookSourceAnswer struct {
	SourceID string `json:"source_id"`
}

type bookSourceAnswerWire BookSourceAnswer

// UnmarshalJSON reads the answer as AddressBookMember is read.
func (a *BookSourceAnswer) UnmarshalJSON(b []byte) error {
	return readSent(b, (*bookSourceAnswerWire)(a), "source answer")
}

// Validate checks the id.
func (a BookSourceAnswer) Validate() error {
	if !ValidUUID(a.SourceID) {
		return invalid("source_id")
	}
	return nil
}

// BookChunk is one sealed chunk, the body of
// PUT .../sources/{id}/snapshots/{seq}/chunks/{i} and the answer of its GET.
type BookChunk struct {
	Chunk Base64URL `json:"chunk"`
}

// bookChunkAnswer is a BookChunk read as AddressBookMember is; the platform
// reads the body strictly (DecodeStrict).
type bookChunkAnswer struct{ BookChunk }

func (c *bookChunkAnswer) UnmarshalJSON(b []byte) error {
	return readSent(b, &c.BookChunk, "chunk")
}

// Validate checks the chunk's length.
func (c BookChunk) Validate() error {
	if !validBookSeal(len(c.Chunk), bookChunkOver) {
		return invalid("chunk")
	}
	return nil
}

// BookCommit makes the chunks sent for a seq the source's snapshot, all at
// once: POST .../sources/{id}/snapshots/{seq}. Hashes are the SHA-256 of each
// chunk, in order.
type BookCommit struct {
	Hashes []Base64URL `json:"hashes"`
	Tag    Base64URL   `json:"tag"`
}

// Validate checks every member.
func (c BookCommit) Validate() error {
	if len(c.Hashes) < 1 || len(c.Hashes) > MaxBookChunks {
		return invalid("hashes")
	}
	for _, h := range c.Hashes {
		if len(h) != bookHashLen {
			return invalid("hashes")
		}
	}
	if len(c.Tag) != bookHashLen {
		return invalid("tag")
	}
	return nil
}

// BookReconcile lists the sources the feeder still feeds, after a restore of
// the platform's database: POST .../sources/reconcile, which needs no grant.
// While the book waits for it, the platform deletes every other source of the
// feeder, and what rests on it; at any other time it deletes nothing.
type BookReconcile struct {
	// BookID is the book the feeder pinned. Another one is a signed conflict,
	// and deletes nothing. After a restore it says that the book brought back
	// is older than the feeder's: the feeder never takes an older book, and
	// this one waits until the person deletes it in the console, or switches
	// its last source off there, which frees the apps that only read. A
	// stopped feeder answers too, with the book_id it kept and no source.
	BookID  string   `json:"book_id"`
	Sources []string `json:"sources"`
}

// Validate checks every member.
func (r BookReconcile) Validate() error {
	switch {
	case !ValidBookID(r.BookID):
		return invalid("book_id")
	case !validBookIDs(r.Sources, MaxBookSources, false):
		return invalid("sources")
	}
	return nil
}

// BookReconciled lists the feeder's sources the platform holds now. One the
// feeder sent that is not here is off: the person switched it off, or made it
// after the backup, and the feeder cannot tell which. It stops fetching that
// mailbox, and never makes the source again by itself: the person switches it
// on again. One that is here and that the feeder no longer feeds, it deletes
// (Client.DeleteBookSource).
type BookReconciled struct {
	Sources []string `json:"sources"`
}

type bookReconciledWire BookReconciled

// UnmarshalJSON reads the answer as AddressBookMember is read.
func (r *BookReconciled) UnmarshalJSON(b []byte) error {
	return readSent(b, (*bookReconciledWire)(r), "reconcile answer")
}

// Validate checks the ids.
func (r BookReconciled) Validate() error {
	if !validBookIDs(r.Sources, MaxBookSources, false) {
		return invalid("sources")
	}
	return nil
}

// BookRecordWrite is one version of a record: PUT .../records/{id}. The
// platform takes version 1 of a record it does not hold, or the version after
// the one it holds, else a signed conflict; the version it holds, sent again
// with the same members, is taken as its first send.
type BookRecordWrite struct {
	// BookID is as BookSourceRequest's.
	BookID  string `json:"book_id"`
	Version int64  `json:"version"`
	// Sources are the ids the record is sealed under, in its own order:
	// ascending, without repeats (platform.BookRecordSources, or
	// BookRecordSourcesFrom when an address or a number came from a source).
	Sources []string  `json:"sources"`
	Record  Base64URL `json:"record"`
}

// Validate checks every member.
func (w BookRecordWrite) Validate() error {
	switch {
	case !ValidBookID(w.BookID):
		return invalid("book_id")
	case !validBookNumber(w.Version):
		return invalid("version")
	case !validBookIDs(w.Sources, MaxBookRecordSources, true):
		return invalid("sources")
	case !validBookSeal(len(w.Record), bookRecordOver):
		return invalid("record")
	}
	return nil
}

// BookRecordDelete deletes a record: POST .../records/{id}/delete.
type BookRecordDelete struct {
	// BookID is the book the record was read from. Another one is a signed
	// conflict, never the not_found of a record already gone.
	BookID string `json:"book_id"`
	// Version is the one the person saw: another is a signed conflict.
	Version int64 `json:"version"`
}

// Validate checks every member.
func (d BookRecordDelete) Validate() error {
	switch {
	case !ValidBookID(d.BookID):
		return invalid("book_id")
	case !validBookNumber(d.Version):
		return invalid("version")
	}
	return nil
}

// BookRecordItem is one record as the platform holds it.
type BookRecordItem struct {
	RecordID string    `json:"record_id"`
	Version  int64     `json:"version"`
	Sources  []string  `json:"sources"`
	Record   Base64URL `json:"record"`
}

// BookRecordPage is a page of a book's records, by their ids:
// GET .../records/from/{id}, those at or after id. Next is the id to ask from
// for the next page, null after the last.
type BookRecordPage struct {
	BookID  string           `json:"book_id"`
	Records []BookRecordItem `json:"records"`
	Next    *string          `json:"next"`
}

type bookRecordPageWire BookRecordPage

// UnmarshalJSON reads the answer as AddressBookMember is read.
func (p *BookRecordPage) UnmarshalJSON(b []byte) error {
	return readSent(b, (*bookRecordPageWire)(p), "records")
}

// ValidateFrom checks a page asked for from an id: every record of it within
// its bounds, in ascending order from that id, and a next above them.
func (p BookRecordPage) ValidateFrom(from string) error {
	if !ValidBookID(p.BookID) {
		return invalid("book_id")
	}
	if p.Records == nil || len(p.Records) > MaxBookRecords {
		return invalid("records")
	}
	last := ""
	for _, r := range p.Records {
		if !ValidBookID(r.RecordID) || r.RecordID < from || r.RecordID <= last {
			return invalid("records[].record_id")
		}
		last = r.RecordID
		if err := (BookRecordWrite{BookID: p.BookID, Version: r.Version, Sources: r.Sources, Record: r.Record}).Validate(); err != nil {
			return err
		}
	}
	if p.Next != nil && (!ValidBookID(*p.Next) || last == "" || *p.Next <= last) {
		return invalid("next")
	}
	return nil
}
