package contracttest_test

// The fake's address book (SPEC section 11.22), through the apps'
// contract.Client: Mailie feeds it, Wappie reads it and writes, and what the
// person does in the console and on id. reaches both. The contents are sealed
// and opened with profiles/platform, so the two halves meet here.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/contract/contracttest"
	"github.com/thehappieco/kit/profiles/platform"
)

const (
	bookID   = "01a3c0de-5a00-7b0c-8a11-5f0e2d9c4b71"
	bookTwo  = "01a3c0df-0100-7b0c-9a11-5f0e2d9c4b72"
	grantW   = "6a1f0d52-3c7e-4b19-9d20-77e1c4a05b83"
	grantM   = "f3b2c1d0-9e8f-4a7b-8c6d-5e4f3a2b1c0d"
	grantNew = "0c1d2e3f-4a5b-4c6d-8e7f-90a1b2c3d4e5"
	recordA  = "01a3c0e0-0200-7aaa-8bbb-0c0d0e0f1011"
	recordB  = "01a3c0e1-0300-7aaa-9bbb-0c0d0e0f1012"
)

// bookSetup is an account both apps follow, whose mailbox m1 is in Mailie's
// snapshot of its personal workspace, with the book's keys.
type bookSetup struct {
	*harness
	mailie, wappie *contract.Client
	skB, pkB       []byte
	skW            []byte
	personal       string
	fed            []string
}

func newBook(t *testing.T) *bookSetup {
	t.Helper()
	h := newHarness(t, contracttest.Options{Apps: []contracttest.App{wappie(), {ID: "mailie", Current: secretB}}, PerSecond: 10000})
	s := &bookSetup{harness: h, mailie: h.p.Client("mailie"), wappie: h.p.Client("wappie"), skW: bytes.Repeat([]byte{3}, 32)}
	var err error
	if s.personal, err = h.p.AddAccount(anaSub); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*contract.Client{s.mailie, s.wappie} {
		if _, err := c.Subscribe(t.Context(), anaSub); err != nil {
			t.Fatal(err)
		}
	}
	if s.skB, s.pkB, err = platform.BookKey(bytes.Repeat([]byte{7}, 32), anaSub, bookID); err != nil {
		t.Fatal(err)
	}
	s.snapshot(t, 1, "m1", "m2")
	return s
}

func (s *bookSetup) snapshot(t *testing.T, seq int64, mailboxes ...string) {
	t.Helper()
	snap := contract.Snapshot{V: contract.SnapshotV, SnapshotSeq: seq, Items: []contract.Item{}}
	for _, id := range mailboxes {
		snap.Items = append(snap.Items, contract.Item{ID: id, Kind: contract.ItemMailbox, State: contract.StateActive, People: []contract.Person{}, Protected: []string{}})
	}
	if err := s.mailie.PutAccess(t.Context(), s.personal, snap); err != nil {
		t.Fatal(err)
	}
}

func (s *bookSetup) allow(t *testing.T, app, grantID string) {
	t.Helper()
	b := platform.BookGrantBinding{Sub: anaSub, BookID: bookID, ProductKeyID: app + ":1", GrantID: grantID}
	grant, err := platform.SealBookGrant(nil, s.skW, s.skB, b)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.p.AllowAddressBook(app, anaSub, contracttest.BookGrant{BookID: bookID, GrantID: grantID, ProductKeyID: b.ProductKeyID, Grant: grant}); err != nil {
		t.Fatal(err)
	}
}

func (s *bookSetup) source(t *testing.T, item string) string {
	t.Helper()
	id, err := s.mailie.AddBookSource(t.Context(), anaSub, contract.BookSourceRequest{BookID: bookID, ItemID: item, Provider: contract.BookProviderGoogle})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// feed seals cards and sends them as the source's snapshot seq.
func (s *bookSetup) feed(t *testing.T, source string, seq int, cards ...platform.BookCard) {
	t.Helper()
	key, err := platform.BookFeedKey(s.skB, anaSub, bookID)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := platform.SealSnapshot(s.pkB, key, platform.SnapshotBinding{Sub: anaSub, BookID: bookID, SourceID: source, Seq: seq}, cards)
	if err != nil {
		t.Fatal(err)
	}
	commit := contract.BookCommit{Tag: snap.Tag}
	for i, chunk := range snap.Chunks {
		if err := s.mailie.PutBookChunk(t.Context(), anaSub, source, int64(seq), i+1, chunk); err != nil {
			t.Fatal(err)
		}
		commit.Hashes = append(commit.Hashes, snap.Hashes[i])
	}
	if err := s.mailie.CommitBookSnapshot(t.Context(), anaSub, source, int64(seq), commit); err != nil {
		t.Fatal(err)
	}
}

// read is what Wappie does: the book, its key from the grant, and the cards
// of each source.
func (s *bookSetup) read(t *testing.T) (contract.AddressBook, map[string][]platform.BookCard) {
	t.Helper()
	a, err := s.wappie.AddressBook(t.Context(), anaSub)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := platform.OpenBookGrant(s.skW, a.Grant, platform.BookGrantBinding{Sub: anaSub, BookID: a.BookID, ProductKeyID: a.ProductKeyID, GrantID: a.GrantID})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]platform.BookCard{}
	for _, src := range a.Sources {
		if src.Snapshot == nil {
			continue
		}
		snap := platform.Snapshot{Tag: src.Snapshot.Tag}
		for i, h := range src.Snapshot.Hashes {
			chunk, err := s.wappie.BookChunk(t.Context(), anaSub, src.SourceID, src.Snapshot.Seq, i+1)
			if err != nil {
				t.Fatal(err)
			}
			snap.Chunks, snap.Hashes = append(snap.Chunks, chunk), append(snap.Hashes, h)
		}
		cards, err := platform.OpenSnapshot(sk, platform.SnapshotBinding{Sub: anaSub, BookID: a.BookID, SourceID: src.SourceID, Seq: int(src.Snapshot.Seq)}, snap)
		if err != nil {
			t.Fatal(err)
		}
		out[src.SourceID] = cards
	}
	return a, out
}

func (s *bookSetup) write(t *testing.T, c *contract.Client, id string, version int, r platform.BookRecord, sources ...string) error {
	t.Helper()
	key, err := platform.BookRecordsKey(s.skB, anaSub, bookID)
	if err != nil {
		t.Fatal(err)
	}
	named, err := platform.BookRecordSources(r, sources)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := platform.SealBookRecord(nil, key, platform.BookRecordBinding{Sub: anaSub, BookID: bookID, RecordID: id, Version: version, Sources: named}, r)
	if err != nil {
		t.Fatal(err)
	}
	return c.PutBookRecord(t.Context(), anaSub, id, contract.BookRecordWrite{BookID: bookID, Version: int64(version), Sources: named, Record: sealed})
}

// refusedWith fails unless err is the platform's signed refusal code.
func refusedWith(t *testing.T, what string, err error, code string) {
	t.Helper()
	var r *contract.Refusal
	if !errors.As(err, &r) || r.Code != code {
		t.Errorf("%s: %v, want a signed %s", what, err, code)
	}
}

func member(t *testing.T, c *contract.Client) *contract.AddressBookMember {
	t.Helper()
	d, err := c.Account(t.Context(), anaSub)
	if err != nil {
		t.Fatal(err)
	}
	return d.AddressBook
}

func edit(source, card, name string) platform.BookRecord {
	return platform.BookRecord{App: platform.BookAppWappie, Kind: platform.BookRecordEdit, Of: platform.CardRef{In: source, ID: card}, Name: name}
}

func TestMailieFeedsABookThatWappieReadsAndWrites(t *testing.T) {
	s := newBook(t)
	if m := member(t, s.wappie); m != nil {
		t.Fatalf("an account that never allowed the app has %+v", m)
	}
	s.allow(t, "mailie", grantM)
	s.allow(t, "wappie", grantW)
	if m := member(t, s.wappie); m == nil || m.State != contract.BookAllowed || m.GrantID != grantW || m.Sources != nil {
		t.Fatalf("Wappie's document: %+v", m)
	}
	if m := member(t, s.mailie); m == nil || m.Sources == nil || len(m.Sources) != 0 {
		t.Fatalf("the feeder's document: %+v", m)
	}
	src := s.source(t, "m1")
	if again := s.source(t, "m1"); again != src {
		t.Fatal("the same mailbox made another source")
	}
	if m := member(t, s.mailie); !slices.Equal(m.Sources, []string{src}) {
		t.Fatalf("the feeder's sources: %v", m.Sources)
	}
	a, cards := s.read(t)
	if len(a.Sources) != 1 || a.Sources[0].Snapshot != nil || a.Sources[0].ItemID != "" || len(cards) != 0 {
		t.Fatalf("a source with no snapshot yet: %+v", a.Sources)
	}
	ana := platform.BookCard{ID: "people/c1", Name: "Ana", Phones: []platform.BookPhone{{E164: "+5511988887777"}}}
	s.feed(t, src, 1, ana)
	s.feed(t, src, 2, ana, platform.BookCard{ID: "people/c2", Name: "Bia"})
	if _, cards = s.read(t); len(cards[src]) != 2 || cards[src][0].Name != "Ana" {
		t.Fatalf("the cards read: %+v", cards)
	}
	if _, err := s.wappie.BookChunk(t.Context(), anaSub, src, 1, 1); err == nil {
		t.Fatal("a replaced snapshot was served")
	} else {
		refusedWith(t, "a replaced snapshot", err, contract.CodeGone)
	}
	if err := s.write(t, s.wappie, recordA, 1, edit(src, "people/c1", "Ana Silva"), src); err != nil {
		t.Fatal(err)
	}
	page, err := s.mailie.BookRecords(t.Context(), anaSub, contract.FirstBookRecord)
	if err != nil || len(page.Records) != 1 || page.Next != nil || page.Records[0].RecordID != recordA {
		t.Fatalf("%+v, %v", page, err)
	}
	key, err := platform.BookRecordsKey(s.skB, anaSub, bookID)
	if err != nil {
		t.Fatal(err)
	}
	got := page.Records[0]
	r, err := platform.OpenBookRecord(key, got.Record, platform.BookRecordBinding{Sub: anaSub, BookID: page.BookID, RecordID: got.RecordID, Version: int(got.Version), Sources: got.Sources})
	if err != nil || r.Name != "Ana Silva" {
		t.Fatalf("%+v, %v", r, err)
	}
}

func TestOnlyTheFeederWritesASource(t *testing.T) {
	s := newBook(t)
	s.allow(t, "mailie", grantM)
	s.allow(t, "wappie", grantW)
	src := s.source(t, "m1")
	chunk := make([]byte, 16384+48)
	_, err := s.wappie.AddBookSource(t.Context(), anaSub, contract.BookSourceRequest{BookID: bookID, ItemID: "m2", Provider: contract.BookProviderGoogle})
	refusedWith(t, "a source", err, contract.CodeNotFound)
	refusedWith(t, "a chunk", s.wappie.PutBookChunk(t.Context(), anaSub, src, 1, 1, chunk), contract.CodeNotFound)
	refusedWith(t, "a commit", s.wappie.CommitBookSnapshot(t.Context(), anaSub, src, 1, contract.BookCommit{Hashes: []contract.Base64URL{make([]byte, 32)}, Tag: make([]byte, 32)}), contract.CodeNotFound)
	refusedWith(t, "a switch off", s.wappie.DeleteBookSource(t.Context(), anaSub, src), contract.CodeNotFound)
	_, err = s.wappie.ReconcileBookSources(t.Context(), anaSub, bookID, nil)
	refusedWith(t, "a reconcile", err, contract.CodeNotFound)
}

func TestASourceIsAMailboxOfThePersonsOwnWorkspace(t *testing.T) {
	s := newBook(t)
	s.allow(t, "mailie", grantM)
	add := func(book, item, provider string) error {
		_, err := s.mailie.AddBookSource(t.Context(), anaSub, contract.BookSourceRequest{BookID: book, ItemID: item, Provider: provider})
		return err
	}
	refusedWith(t, "a mailbox no snapshot lists", add(bookID, "team-mailbox", "google"), contract.CodeNotFound)
	refusedWith(t, "another book", add(bookTwo, "m1", "google"), contract.CodeConflict)
	src := s.source(t, "m1")
	refusedWith(t, "the same mailbox with another provider", add(bookID, "m1", "microsoft"), contract.CodeConflict)
	// The mailbox deleted, its source goes, and what rests on it.
	if err := s.write(t, s.mailie, recordA, 1, edit(src, "x", "Ana"), src); err != nil {
		t.Fatal(err)
	}
	ev := contract.Event{EventID: "0199c000-0000-7000-8000-000000000001", Type: contract.EventDeleted, WorkspaceID: s.personal,
		Item: contract.EventItem{ID: "m1", Kind: contract.ItemMailbox}, ActorKind: contract.ActorPerson, Actor: ptr(anaSub),
		OccurredAt: contract.T(s.clock.Now()), Readers: &[]string{}, PurgeAt: tAt(s.clock.Now(), 30*24*time.Hour)}
	if res, err := s.mailie.PostEvents(t.Context(), []contract.Event{ev}); err != nil || res[0].Outcome != contract.OutcomeAccepted {
		t.Fatalf("%+v, %v", res, err)
	}
	if m := member(t, s.mailie); len(m.Sources) != 0 {
		t.Fatalf("the source outlived its mailbox: %v", m.Sources)
	}
	if page, err := s.mailie.BookRecords(t.Context(), anaSub, contract.FirstBookRecord); err != nil || len(page.Records) != 0 {
		t.Fatalf("a record outlived its source: %d, %v", len(page.Records), err)
	}
}

func TestASnapshotReplacesTheOldOneOnlyWhole(t *testing.T) {
	s := newBook(t)
	s.allow(t, "mailie", grantM)
	s.allow(t, "wappie", grantW)
	src := s.source(t, "m1")
	s.feed(t, src, 3, platform.BookCard{ID: "x", Name: "Ana"})
	chunk := func(b byte) []byte { return bytes.Repeat([]byte{b}, 16384+48) }
	put := func(seq int64, i int, b byte) error {
		return s.mailie.PutBookChunk(t.Context(), anaSub, src, seq, i, chunk(b))
	}
	hash := func(b byte) contract.Base64URL { h := sha256.Sum256(chunk(b)); return h[:] }
	commit := func(seq int64, hashes ...contract.Base64URL) error {
		return s.mailie.CommitBookSnapshot(t.Context(), anaSub, src, seq, contract.BookCommit{Hashes: hashes, Tag: make([]byte, 32)})
	}
	refusedWith(t, "a chunk of the current seq", put(3, 1, 1), contract.CodeConflict)
	refusedWith(t, "a chunk of a lower seq", put(2, 1, 1), contract.CodeConflict)
	for i, b := range []byte{1, 2} {
		if err := put(5, i+1, b); err != nil {
			t.Fatal(err)
		}
	}
	refusedWith(t, "a commit short of a chunk", commit(5, hash(1)), contract.CodeConflict)
	refusedWith(t, "a commit in another order", commit(5, hash(2), hash(1)), contract.CodeConflict)
	refusedWith(t, "a commit of another seq", commit(6, hash(1), hash(2)), contract.CodeConflict)
	if a, _ := s.read(t); a.Sources[0].Snapshot.Seq != 3 {
		t.Fatal("a refused commit replaced the snapshot")
	}
	sent := func(seq int64, i int, b byte) {
		t.Helper()
		if err := put(seq, i, b); err != nil {
			t.Fatalf("chunk %d of %d: %v", i, seq, err)
		}
	}
	// A chunk of another seq, a lower one too, drops what was staged.
	sent(4, 2, 2)
	refusedWith(t, "a commit with its first chunk missing", commit(4, hash(2)), contract.CodeConflict)
	refusedWith(t, "a commit of the upload it dropped", commit(5, hash(1), hash(2)), contract.CodeConflict)
	// Chunk 1 drops what was sent before it, of its own seq.
	sent(7, 2, 2)
	sent(7, 1, 1)
	refusedWith(t, "a commit of chunks sent the other way round", commit(7, hash(1), hash(2)), contract.CodeConflict)
	// An upload of three chunks cut short, and one of two at the same seq.
	for i, b := range []byte{4, 5, 6} {
		sent(7, i+1, b)
	}
	sent(7, 1, 1)
	sent(7, 2, 9)
	sent(7, 2, 2) // sent again, it replaces itself
	for range 2 { // the second is a retry whose first answer was lost
		if err := commit(7, hash(1), hash(2)); err != nil {
			t.Fatal(err)
		}
	}
	if a, err := s.wappie.AddressBook(t.Context(), anaSub); err != nil || a.Sources[0].Snapshot.Seq != 7 || len(a.Sources[0].Snapshot.Hashes) != 2 {
		t.Fatalf("%+v, %v", a.Sources, err)
	}
	_, err := s.wappie.BookChunk(t.Context(), anaSub, src, 7, 3)
	refusedWith(t, "a chunk past the last", err, contract.CodeNotFound)
	_, err = s.wappie.BookChunk(t.Context(), anaSub, src, 8, 1)
	refusedWith(t, "a snapshot not made yet", err, contract.CodeNotFound)
}

func TestARecordsVersionsGoOneByOne(t *testing.T) {
	s := newBook(t)
	s.allow(t, "mailie", grantM)
	s.allow(t, "wappie", grantW)
	src := s.source(t, "m1")
	w := contract.BookRecordWrite{BookID: bookID, Version: 1, Sources: []string{}, Record: bytes.Repeat([]byte{1}, 16384+29)}
	put := func(id string, change func(*contract.BookRecordWrite)) error {
		w := w
		if change != nil {
			change(&w)
		}
		return s.wappie.PutBookRecord(t.Context(), anaSub, id, w)
	}
	refusedWith(t, "a second version first", put(recordA, func(w *contract.BookRecordWrite) { w.Version = 2 }), contract.CodeConflict)
	for range 2 { // the second is a retry whose first answer was lost
		if err := put(recordA, nil); err != nil {
			t.Fatal(err)
		}
	}
	other := func(w *contract.BookRecordWrite) { w.Record = bytes.Repeat([]byte{2}, 16384+29) }
	refusedWith(t, "another first version", put(recordA, other), contract.CodeConflict)
	refusedWith(t, "a version skipped", put(recordA, func(w *contract.BookRecordWrite) { w.Version = 3 }), contract.CodeConflict)
	if err := put(recordA, func(w *contract.BookRecordWrite) { other(w); w.Version = 2 }); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, "a record sealed for another book", put(recordB, func(w *contract.BookRecordWrite) { w.BookID = bookTwo }), contract.CodeConflict)
	refusedWith(t, "a source the book does not hold", put(recordB, func(w *contract.BookRecordWrite) { w.Sources = []string{grantNew} }), contract.CodeNotFound)
	if err := put(recordB, func(w *contract.BookRecordWrite) { w.Sources = []string{src} }); err != nil {
		t.Fatal(err)
	}

	// Pages end at their bound, and go on from next.
	defer contracttest.ShortenBookPages(1000)()
	page, err := s.wappie.BookRecords(t.Context(), anaSub, contract.FirstBookRecord)
	if err != nil || len(page.Records) != 1 || page.Next == nil || *page.Next != recordB {
		t.Fatalf("%d records, %v", len(page.Records), err)
	}
	if page, err = s.wappie.BookRecords(t.Context(), anaSub, *page.Next); err != nil || len(page.Records) != 1 || page.Next != nil {
		t.Fatalf("%d records, %v", len(page.Records), err)
	}

	// Another book is a conflict whether the record is there or not: a
	// not_found would say the deletion was done.
	for _, id := range []string{recordA, "01a3c0e0-0200-7aaa-8bbb-0c0d0e0f1099"} {
		refusedWith(t, "a deletion in another book", s.wappie.DeleteBookRecord(t.Context(), anaSub, id, contract.BookRecordDelete{BookID: bookTwo, Version: 2}), contract.CodeConflict)
	}
	refusedWith(t, "a deletion of a version not seen", s.wappie.DeleteBookRecord(t.Context(), anaSub, recordA, contract.BookRecordDelete{BookID: bookID, Version: 1}), contract.CodeConflict)
	if err := s.wappie.DeleteBookRecord(t.Context(), anaSub, recordA, contract.BookRecordDelete{BookID: bookID, Version: 2}); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, "a deletion twice", s.wappie.DeleteBookRecord(t.Context(), anaSub, recordA, contract.BookRecordDelete{BookID: bookID, Version: 2}), contract.CodeNotFound)
	// The switch goes off in the console.
	if err := s.p.SwitchBookSourceOff(anaSub, src); err != nil {
		t.Fatal(err)
	}
	if page, err := s.wappie.BookRecords(t.Context(), anaSub, contract.FirstBookRecord); err != nil || len(page.Records) != 0 {
		t.Fatalf("%d records, %v", len(page.Records), err)
	}
}

func TestAStoppedAppReadsAndWritesNothing(t *testing.T) {
	s := newBook(t)
	s.allow(t, "mailie", grantM)
	s.allow(t, "wappie", grantW)
	src := s.source(t, "m1")
	s.feed(t, src, 1)
	if err := s.write(t, s.wappie, recordA, 1, platform.BookRecord{App: "wappie", Kind: "cards", Cards: []platform.BookCard{{ID: "own"}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.p.StopAddressBook("wappie", anaSub); err != nil {
		t.Fatal(err)
	}
	if m := member(t, s.wappie); m == nil || m.State != contract.BookStopped || m.GrantID != grantW {
		t.Fatalf("the stopped app's document: %+v", m)
	}
	if a, err := s.wappie.AddressBook(t.Context(), anaSub); err != nil || a.State != contract.BookStopped || a.Grant != nil || a.Sources != nil {
		t.Fatalf("%+v, %v", a, err)
	}
	_, err := s.wappie.BookChunk(t.Context(), anaSub, src, 1, 1)
	refusedWith(t, "a chunk", err, contract.CodeNotFound)
	_, err = s.wappie.BookRecords(t.Context(), anaSub, contract.FirstBookRecord)
	refusedWith(t, "the records", err, contract.CodeNotFound)
	refusedWith(t, "a write", s.write(t, s.wappie, recordB, 1, platform.BookRecord{App: "wappie", Kind: "cards"}), contract.CodeNotFound)
	refusedWith(t, "a deletion", s.wappie.DeleteBookRecord(t.Context(), anaSub, recordA, contract.BookRecordDelete{BookID: bookID, Version: 1}), contract.CodeNotFound)

	// Allowed again, by another grant; Mailie stopped, its sources go and
	// the person's own cards stay.
	s.allow(t, "wappie", grantNew)
	if m := member(t, s.wappie); m.GrantID != grantNew || m.State != contract.BookAllowed {
		t.Fatalf("%+v", m)
	}
	if err := s.write(t, s.wappie, recordB, 1, edit(src, "x", "Ana"), src); err != nil {
		t.Fatal(err)
	}
	if err := s.p.StopAddressBook("mailie", anaSub); err != nil {
		t.Fatal(err)
	}
	if m := member(t, s.mailie); m.State != contract.BookStopped || m.Sources == nil || len(m.Sources) != 0 {
		t.Fatalf("the feeder's document: %+v", m)
	}
	a, _ := s.read(t)
	page, err := s.wappie.BookRecords(t.Context(), anaSub, contract.FirstBookRecord)
	if err != nil || len(a.Sources) != 0 || len(page.Records) != 1 || page.Records[0].RecordID != recordA {
		t.Fatalf("%d sources, %d records, %v", len(a.Sources), len(page.Records), err)
	}
}

func TestADeletedBookLeavesEveryAppStoppedAndAClosedAccountNothing(t *testing.T) {
	s := newBook(t)
	s.allow(t, "mailie", grantM)
	s.allow(t, "wappie", grantW)
	if err := s.p.AllowAddressBook("wappie", anaSub, contracttest.BookGrant{BookID: bookID, GrantID: grantNew, ProductKeyID: "wappie:1", Grant: append([]byte{1}, make([]byte, 60)...)}); !errors.Is(err, contracttest.ErrExists) {
		t.Fatalf("a live grant replaced: %v", err)
	}
	if err := s.p.DeleteAddressBook(anaSub); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*contract.Client{s.mailie, s.wappie} {
		if m := member(t, c); m == nil || m.State != contract.BookStopped || m.BookID != bookID {
			t.Fatalf("%+v", m)
		}
	}
	// A new book has another id.
	if err := s.p.AllowAddressBook("wappie", anaSub, contracttest.BookGrant{BookID: bookTwo, GrantID: grantNew, ProductKeyID: "wappie:1", Grant: append([]byte{1}, make([]byte, 60)...)}); err != nil {
		t.Fatal(err)
	}
	if m := member(t, s.wappie); m.BookID != bookTwo || m.State != contract.BookAllowed {
		t.Fatalf("%+v", m)
	}
	if err := s.p.CloseAccount(anaSub); err != nil {
		t.Fatal(err)
	}
	if m := member(t, s.wappie); m != nil {
		t.Fatalf("a closed account's document: %+v", m)
	}
	_, err := s.wappie.AddressBook(t.Context(), anaSub)
	refusedWith(t, "a closed account's book", err, contract.CodeNotFound)
}

func TestAfterARestoreNothingIsServedUntilTheFeederReconciles(t *testing.T) {
	s := newBook(t)
	s.allow(t, "mailie", grantM)
	s.allow(t, "wappie", grantW)
	one, two := s.source(t, "m1"), s.source(t, "m2")
	for id, src := range map[string]string{recordA: one, recordB: two} {
		if err := s.write(t, s.wappie, id, 1, edit(src, "x", "Ana"), src); err != nil {
			t.Fatal(err)
		}
	}
	s.p.DropAddressBookGrants()
	for _, c := range []*contract.Client{s.mailie, s.wappie} {
		if m := member(t, c); m != nil {
			t.Fatalf("a dropped grant left %+v", m)
		}
		_, err := c.AddressBook(t.Context(), anaSub)
		refusedWith(t, "the book", err, contract.CodeNotFound)
	}
	early := contracttest.BookGrant{BookID: bookID, GrantID: grantNew, ProductKeyID: "wappie:1", Grant: append([]byte{1}, make([]byte, 60)...)}
	if err := s.p.AllowAddressBook("wappie", anaSub, early); !errors.Is(err, contracttest.ErrInvalid) {
		t.Fatalf("allowed before the feeder reconciled: %v", err)
	}
	_, err := s.mailie.ReconcileBookSources(t.Context(), anaSub, bookTwo, nil)
	refusedWith(t, "another book's sources", err, contract.CodeConflict)
	kept, err := s.mailie.ReconcileBookSources(t.Context(), anaSub, bookID, []string{one, grantNew})
	if err != nil || !slices.Equal(kept, []string{one}) {
		t.Fatalf("%v, %v", kept, err)
	}
	s.allow(t, "wappie", grantNew)
	// The book waits no more, so what the feeder leaves out stays.
	for _, feeding := range [][]string{nil, {grantNew}} {
		if kept, err = s.mailie.ReconcileBookSources(t.Context(), anaSub, bookID, feeding); err != nil || !slices.Equal(kept, []string{one}) {
			t.Fatalf("%v, %v", kept, err)
		}
	}
	a, _ := s.read(t)
	page, err := s.wappie.BookRecords(t.Context(), anaSub, contract.FirstBookRecord)
	if err != nil || len(a.Sources) != 1 || a.Sources[0].SourceID != one || len(page.Records) != 1 || page.Records[0].RecordID != recordA {
		t.Fatalf("%+v, %d records, %v", a.Sources, len(page.Records), err)
	}
}

// The person switched a source off while the book waited: the answer leaves
// it out, as it does one made after the backup.
func TestASourceSwitchedOffWhileTheBookWaitsIsNotInTheAnswer(t *testing.T) {
	s := newBook(t)
	s.allow(t, "mailie", grantM)
	one, two := s.source(t, "m1"), s.source(t, "m2")
	s.p.DropAddressBookGrants()
	if err := s.p.SwitchBookSourceOff(anaSub, one); err != nil {
		t.Fatal(err)
	}
	kept, err := s.mailie.ReconcileBookSources(t.Context(), anaSub, bookID, []string{one, two})
	if err != nil || !slices.Equal(kept, []string{two}) {
		t.Fatalf("%v, %v", kept, err)
	}
}

// A restore brought back a book the person had replaced: its feeder, which
// holds the later one, cannot reconcile it, and it waits until the person
// deletes it.
func TestABookOlderThanItsFeedersWaitsUntilItIsDeleted(t *testing.T) {
	s := newBook(t)
	s.allow(t, "mailie", grantM)
	src := s.source(t, "m1")
	s.p.DropAddressBookGrants()
	allow := func(app, book string) error {
		return s.p.AllowAddressBook(app, anaSub, contracttest.BookGrant{BookID: book, GrantID: grantNew, ProductKeyID: app + ":1", Grant: append([]byte{1}, make([]byte, 60)...)})
	}
	for range 2 {
		_, err := s.mailie.ReconcileBookSources(t.Context(), anaSub, bookTwo, []string{src})
		refusedWith(t, "the later book", err, contract.CodeConflict)
		if err := allow("mailie", bookID); !errors.Is(err, contracttest.ErrInvalid) {
			t.Fatalf("the older book is served: %v", err)
		}
	}
	if err := s.p.DeleteAddressBook(anaSub); err != nil {
		t.Fatal(err)
	}
	if err := allow("mailie", bookTwo); err != nil {
		t.Fatal(err)
	}
	if m := member(t, s.mailie); m == nil || m.BookID != bookTwo || len(m.Sources) != 0 {
		t.Fatalf("%+v", m)
	}
}

// A book that waits after a restore waits for its sources: once the last of
// them goes, whichever way, there is nothing left to wait for.
func TestABooksWaitEndsWhenItsLastSourceGoes(t *testing.T) {
	for name, tc := range map[string]struct {
		off func(s *bookSetup, item, source string) error
	}{
		"switched off in the console": {off: func(s *bookSetup, _, source string) error { return s.p.SwitchBookSourceOff(anaSub, source) }},
		"deleted by the feeder": {off: func(s *bookSetup, _, source string) error {
			return s.mailie.DeleteBookSource(t.Context(), anaSub, source)
		}},
		"their mailboxes deleted": {off: func(s *bookSetup, item, _ string) error {
			ev := contract.Event{EventID: map[string]string{"m1": eventA, "m2": eventB}[item], Type: contract.EventDeleted, WorkspaceID: s.personal,
				Item: contract.EventItem{ID: item, Kind: contract.ItemMailbox}, ActorKind: contract.ActorPerson, Actor: ptr(anaSub),
				OccurredAt: contract.T(s.clock.Now()), Readers: &[]string{}, PurgeAt: tAt(s.clock.Now(), 30*24*time.Hour)}
			res, err := s.mailie.PostEvents(t.Context(), []contract.Event{ev})
			if err == nil && res[0].Outcome != contract.OutcomeAccepted {
				err = errors.New(res[0].Outcome)
			}
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newBook(t)
			s.allow(t, "mailie", grantM)
			one, two := s.source(t, "m1"), s.source(t, "m2")
			s.p.DropAddressBookGrants()
			waits := func() bool {
				return errors.Is(s.p.AllowAddressBook("wappie", anaSub, contracttest.BookGrant{BookID: bookID, GrantID: grantNew, ProductKeyID: "wappie:1",
					Grant: append([]byte{1}, make([]byte, 60)...)}), contracttest.ErrInvalid)
			}
			if err := tc.off(s, "m1", one); err != nil {
				t.Fatal(err)
			}
			if !waits() {
				t.Fatal("the wait ended with a source still there")
			}
			if err := tc.off(s, "m2", two); err != nil {
				t.Fatal(err)
			}
			if waits() {
				t.Fatal("the book still waits, for no source")
			}
			if a, err := s.wappie.AddressBook(t.Context(), anaSub); err != nil || a.BookID != bookID || len(a.Sources) != 0 {
				t.Fatalf("%+v, %v", a, err)
			}
		})
	}
}

// A feeder's DELETE of its own source is always taken (the contract's section
// 16.4): none of what the other calls ask for holds it back, and it takes the
// source, its snapshot and what rests on it.
func TestAFeedersDeleteOfItsOwnSourceIsAlwaysTaken(t *testing.T) {
	for name, before := range map[string]func(s *bookSetup) error{
		"the feeder allowed": func(*bookSetup) error { return nil },
		"no grant, and the book waits after a restore": func(s *bookSetup) error {
			s.p.DropAddressBookGrants()
			return nil
		},
		"no grant, once the book is reconciled": func(s *bookSetup) error {
			s.p.DropAddressBookGrants()
			a, err := s.mailie.ReconcileBookSources(t.Context(), anaSub, bookID, s.fed)
			if err == nil && len(a) != 2 {
				err = fmt.Errorf("%d sources kept", len(a))
			}
			return err
		},
		"an account the feeder does not follow": func(s *bookSetup) error { return s.mailie.Unsubscribe(t.Context(), anaSub) },
		"a disabled account":                    func(s *bookSetup) error { return s.p.Disable(anaSub, s.clock.Now()) },
		"all of them": func(s *bookSetup) error {
			s.p.DropAddressBookGrants()
			return errors.Join(s.mailie.Unsubscribe(t.Context(), anaSub), s.p.Disable(anaSub, s.clock.Now()))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newBook(t)
			s.allow(t, "mailie", grantM)
			s.allow(t, "wappie", grantW)
			one, two := s.source(t, "m1"), s.source(t, "m2")
			s.fed = []string{one, two}
			for id, src := range map[string]string{recordA: one, recordB: two} {
				if err := s.write(t, s.wappie, id, 1, edit(src, "x", "Ana"), src); err != nil {
					t.Fatal(err)
				}
			}
			if err := before(s); err != nil {
				t.Fatal(err)
			}
			refusedWith(t, "another app's source", s.wappie.DeleteBookSource(t.Context(), anaSub, one), contract.CodeNotFound)
			refusedWith(t, "a source of nobody", s.mailie.DeleteBookSource(t.Context(), anaSub, grantNew), contract.CodeNotFound)
			refusedWith(t, "another account's", s.mailie.DeleteBookSource(t.Context(), bobSub, one), contract.CodeNotFound)
			if err := s.mailie.DeleteBookSource(t.Context(), anaSub, one); err != nil {
				t.Fatal(err)
			}
			refusedWith(t, "one gone already", s.mailie.DeleteBookSource(t.Context(), anaSub, one), contract.CodeNotFound)

			// What is left, once the account and the feeder are back: the
			// other source, and the record that rests on it.
			_ = s.p.Enable(anaSub)
			if _, err := s.mailie.Subscribe(t.Context(), anaSub); err != nil {
				t.Fatal(err)
			}
			left, err := s.mailie.ReconcileBookSources(t.Context(), anaSub, bookID, []string{one, two})
			if err != nil || !slices.Equal(left, []string{two}) {
				t.Fatalf("%v, %v", left, err)
			}
			if a, err := s.wappie.AddressBook(t.Context(), anaSub); err != nil || a.State != contract.BookAllowed {
				s.allow(t, "wappie", grantNew)
			}
			page, err := s.wappie.BookRecords(t.Context(), anaSub, contract.FirstBookRecord)
			if err != nil || len(page.Records) != 1 || page.Records[0].RecordID != recordB {
				t.Fatalf("%+v, %v", page, err)
			}
		})
	}
}

// It still spends the account's rate, takes no body, and finds nothing of a
// closed account.
func TestAFeedersDeleteIsStillMeteredAndFindsNothingOfAClosedAccount(t *testing.T) {
	s := newBook(t)
	s.allow(t, "mailie", grantM)
	src := s.source(t, "m1")
	c := call{method: http.MethodDelete, target: "/contract/v1/accounts/" + anaSub + "/address-book/sources/" + src, app: "mailie", secret: secretB, body: "{}"}
	a := s.send(t, c)
	if a.status != http.StatusBadRequest || a.code(t) != contract.CodeInvalid {
		t.Fatalf("a body: %d %s", a.status, a.body)
	}
	for {
		if err := s.mailie.DeleteBookSource(t.Context(), anaSub, grantNew); err != nil {
			var r *contract.Refusal
			if !errors.As(err, &r) {
				t.Fatal(err)
			}
			if r.Code == contract.CodeRateLimited {
				break
			}
		}
	}
	refusedWith(t, "its own source, over the rate", s.mailie.DeleteBookSource(t.Context(), anaSub, src), contract.CodeRateLimited)
	s.clock.Add(time.Minute)
	if err := s.p.CloseAccount(anaSub); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, "a closed account's", s.mailie.DeleteBookSource(t.Context(), anaSub, src), contract.CodeNotFound)
}

// An app whose database went back unsubscribes people who are alive in it,
// and that costs them no source.
func TestAnUnsubscribeDeletesNoSource(t *testing.T) {
	s := newBook(t)
	s.allow(t, "mailie", grantM)
	s.allow(t, "wappie", grantW)
	src := s.source(t, "m1")
	if err := s.write(t, s.wappie, recordA, 1, edit(src, "x", "Ana"), src); err != nil {
		t.Fatal(err)
	}
	if err := s.mailie.Unsubscribe(t.Context(), anaSub); err != nil {
		t.Fatal(err)
	}
	book, err := s.wappie.AddressBook(t.Context(), anaSub)
	if err != nil || len(book.Sources) != 1 || book.Sources[0].SourceID != src {
		t.Fatalf("%+v, %v", book, err)
	}
	if page, err := s.wappie.BookRecords(t.Context(), anaSub, contract.FirstBookRecord); err != nil || len(page.Records) != 1 {
		t.Fatalf("%+v, %v", page, err)
	}
	if _, err := s.mailie.Subscribe(t.Context(), anaSub); err != nil {
		t.Fatal(err)
	}
	if m := member(t, s.mailie); m == nil || !slices.Equal(m.Sources, []string{src}) {
		t.Fatalf("%+v", m)
	}
}

func TestTheAddressBookIsRateLimitedPerAccountAndRefusesWhoItShould(t *testing.T) {
	s := newBook(t)
	s.allow(t, "wappie", grantW)
	if err := s.p.Disable(anaSub, s.clock.Now()); err != nil {
		t.Fatal(err)
	}
	_, err := s.wappie.AddressBook(t.Context(), anaSub)
	refusedWith(t, "a disabled account", err, contract.CodeNotFound)
	if err := s.p.Enable(anaSub); err != nil {
		t.Fatal(err)
	}
	for range contract.AddressBookCallsPerMinute - 1 {
		if _, err := s.wappie.AddressBook(t.Context(), anaSub); err != nil {
			t.Fatal(err)
		}
	}
	_, err = s.wappie.AddressBook(t.Context(), anaSub)
	refusedWith(t, "the call past the minute's", err, contract.CodeRateLimited)
	// The document is not the book's to limit.
	if m := member(t, s.wappie); m == nil {
		t.Fatal("no document")
	}
}

func TestAnAppThatNoLongerFollowsTheAccountReadsNothing(t *testing.T) {
	s := newBook(t)
	s.allow(t, "wappie", grantW)
	if err := s.wappie.Unsubscribe(t.Context(), anaSub); err != nil {
		t.Fatal(err)
	}
	_, err := s.wappie.AddressBook(t.Context(), anaSub)
	refusedWith(t, "an account not followed", err, contract.CodeNotFound)
}

func TestTheClientSendsNoAddressBookCallThatCannotHold(t *testing.T) {
	s := newBook(t)
	c, ctx := s.wappie, t.Context()
	c.Base = "http://127.0.0.1:1" // nothing listens: a call that is sent fails otherwise
	chunk, hash := make([]byte, 16384+48), make([]byte, 32)
	write := contract.BookRecordWrite{BookID: bookID, Version: 1, Record: make([]byte, 16384+29)}
	for what, call := range map[string]func() error{
		"a sub that is no UUID":     func() error { _, err := c.AddressBook(ctx, "ana"); return err },
		"a source id in upper case": func() error { return c.DeleteBookSource(ctx, anaSub, strings.ToUpper(grantW)) },
		"a seq of 0":                func() error { return c.PutBookChunk(ctx, anaSub, grantW, 0, 1, chunk) },
		"chunk 0":                   func() error { return c.PutBookChunk(ctx, anaSub, grantW, 1, 0, chunk) },
		"chunk 33":                  func() error { _, err := c.BookChunk(ctx, anaSub, grantW, 1, 33); return err },
		"a chunk of another length": func() error { return c.PutBookChunk(ctx, anaSub, grantW, 1, 1, chunk[1:]) },
		"no hash":                   func() error { return c.CommitBookSnapshot(ctx, anaSub, grantW, 1, contract.BookCommit{Tag: hash}) },
		"a provider unknown": func() error {
			_, err := c.AddBookSource(ctx, anaSub, contract.BookSourceRequest{BookID: bookID, ItemID: "m1", Provider: "file"})
			return err
		},
		"a source twice": func() error {
			_, err := c.ReconcileBookSources(ctx, anaSub, bookID, []string{grantW, grantW})
			return err
		},
		"a from that is a UUIDv4":      func() error { _, err := c.BookRecords(ctx, anaSub, grantW); return err },
		"a record id that is a UUIDv4": func() error { return c.PutBookRecord(ctx, anaSub, grantW, write) },
		"a deletion in no book": func() error {
			return c.DeleteBookRecord(ctx, anaSub, recordA, contract.BookRecordDelete{Version: 1})
		},
		"a version of 0": func() error {
			return c.DeleteBookRecord(ctx, anaSub, recordA, contract.BookRecordDelete{BookID: bookID, Version: 0})
		},
	} {
		if err := call(); !errors.Is(err, contract.ErrInvalid) || errors.Is(err, contract.ErrUnverified) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// What fails in the transport names the route, never an id.
	err := c.DeleteBookRecord(ctx, anaSub, recordA, contract.BookRecordDelete{BookID: bookID, Version: 1})
	if err == nil || !strings.Contains(err.Error(), "/contract/v1/accounts/{id}/address-book/records/{id}/delete") || strings.Contains(err.Error(), recordA) {
		t.Errorf("%v", err)
	}
	if got := fmt.Sprint(contracttest.BookGrant{BookID: bookID, Grant: []byte("sealed")}); strings.Contains(got, "115") {
		t.Errorf("a grant printed: %s", got)
	}
}
