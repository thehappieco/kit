package contract_test

// The kit's generator of wire-address-book.json (SPEC section 11.22),
// written ahead of the platform's: the account document's address_book, every
// body of the address book's calls and every answer. The sealed bytes are
// made up: only their length and spelling are the wire's.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/thehappieco/kit/contract"
)

// WireAddressBook is wire-address-book.json.
type WireAddressBook struct {
	Format      string         `json:"format"`
	Version     int            `json:"version"`
	Kind        string         `json:"kind"`
	Description string         `json:"description"`
	Documents   []WireCase     `json:"documents"`
	Bodies      []BookWireCase `json:"bodies"`
	Answers     []BookWireCase `json:"answers"`
}

// BookWireCase is one body or answer of a call, named by Of. From is the id a
// page of records was asked from.
type BookWireCase struct {
	Name  string          `json:"name"`
	Of    string          `json:"of"`
	From  string          `json:"from,omitempty"`
	Value json.RawMessage `json:"value"`
	Valid bool            `json:"valid"`
}

const (
	vecBook    = "01a3c0de-5a00-7b0c-8a11-5f0e2d9c4b71"
	vecGrant   = "6a1f0d52-3c7e-4b19-9d20-77e1c4a05b83"
	vecSourceA = "1c9e4f70-8a2b-4d3c-9e5f-0a1b2c3d4e5f"
	vecSourceB = "b7d6e5f4-0c1b-4a29-8f3e-2d1c0b9a8f7e"
	vecRecordA = "01a3c0e0-0200-7aaa-8bbb-0c0d0e0f1011"
	vecRecordB = "01a3c0e1-0300-7aaa-9bbb-0c0d0e0f1012"
)

func fillBytes(n int, b byte) contract.Base64URL { return bytes.Repeat([]byte{b}, n) }

// vecGrantBytes is a made-up grant: its first byte 1, as every grant's.
func vecGrantBytes() contract.Base64URL { return append(contract.Base64URL{1}, fillBytes(60, 7)...) }

// docValid says whether a document is one the platform may send: a client
// reads it whole, its address_book included. Since kit v0.14.0 a client takes
// a document whose address_book is malformed, without the member
// (wire-v014.json); a writer never sends one, which is what valid says of the
// documents of this frozen file.
func docValid(raw []byte) bool {
	var d contract.AccountDoc
	return json.Unmarshal(raw, &d) == nil && d.Validate() == nil && !d.AddressBookMalformed
}

// bookBodyValid is what the platform makes of a body: decoded strictly, then
// Validate.
func bookBodyValid(of string, raw []byte) bool {
	var v interface{ Validate() error }
	switch of {
	case "source":
		v = &contract.BookSourceRequest{}
	case "chunk":
		v = &contract.BookChunk{}
	case "commit":
		v = &contract.BookCommit{}
	case "reconcile":
		v = &contract.BookReconcile{}
	case "record":
		v = &contract.BookRecordWrite{}
	case "record-delete":
		v = &contract.BookRecordDelete{}
	default:
		panic("no body " + of)
	}
	return contract.DecodeStrict(raw, v) == nil && v.Validate() == nil
}

// bookAnswerValid is what a client makes of an answer.
func bookAnswerValid(of, from string, raw []byte) bool {
	switch of {
	case "book":
		var a contract.AddressBook
		return json.Unmarshal(raw, &a) == nil && a.Validate() == nil
	case "source":
		var a contract.BookSourceAnswer
		return json.Unmarshal(raw, &a) == nil && a.Validate() == nil
	case "reconcile":
		var a contract.BookReconciled
		return json.Unmarshal(raw, &a) == nil && a.Validate() == nil
	case "records":
		var p contract.BookRecordPage
		return json.Unmarshal(raw, &p) == nil && p.ValidateFrom(from) == nil
	}
	panic("no answer " + of)
}

func wireAddressBook() (any, error) {
	out := WireAddressBook{
		Format: Format, Version: 1, Kind: "wire-address-book",
		Description: "The address book over the contract (SPEC section 11.22). documents: account documents, read as a client reads them (unknown members ignored), then AccountDoc.Validate: address_book absent or null for an account that never allowed the app; else book_id a UUIDv7, grant_id, state allowed or stopped, and sources for the feeder alone, at most 20. bodies: a body of the call named by of (source, chunk, commit, reconcile, record, record-delete), decoded strictly, then Validate. answers: the platform's answer to the call named by of (book, source, reconcile, records), read as a client reads it, then Validate (records: ValidateFrom the id it was asked from). Every sealed value is unpadded base64url in its canonical spelling: a grant 61 bytes, a hash and a tag 32, a chunk 48 bytes more than 1 to 32 steps of 16384, a record 29 more.",
	}
	doc := func(member *contract.AddressBookMember) json.RawMessage {
		return mustRaw(contract.AccountDoc{V: contract.DocV, Type: contract.DocType, App: "mailie", Generation: vecGeneration, Sub: vecSub, Version: 7,
			Status: contract.AccountActive, Workspaces: []contract.Workspace{}, AddressBook: member})
	}
	member := func(state string, sources []string) *contract.AddressBookMember {
		return &contract.AddressBookMember{BookID: vecBook, GrantID: vecGrant, State: state, Sources: sources}
	}
	allowed := doc(member(contract.BookAllowed, nil))
	feeder := doc(member(contract.BookAllowed, []string{vecSourceB, vecSourceA}))
	manySources := make([]string, contract.MaxBookSources+1)
	for i := range manySources {
		manySources[i] = fmt.Sprintf("1c9e4f70-8a2b-4d3c-9e5f-0a1b2c3d4e%02x", i)
	}
	for _, c := range []struct {
		name  string
		raw   json.RawMessage
		valid bool
	}{
		{"an account that never allowed the app: no address_book", doc(nil), true},
		{"allowed", allowed, true},
		{"stopped", doc(member(contract.BookStopped, nil)), true},
		{"the feeder, with two sources", feeder, true},
		{"the feeder, with none", doc(member(contract.BookAllowed, []string{})), true},
		{"the feeder, stopped", doc(member(contract.BookStopped, []string{})), true},
		{"20 sources, the most", doc(member(contract.BookAllowed, manySources[:20])), true},
		{"address_book null: as absent", edit(doc(nil), `"workspaces":[]`, `"workspaces":[],"address_book":null`), true},
		{"a member of address_book the app does not know, ignored", edit(allowed, `"state":"allowed"`, `"state":"allowed","since":"2026-12-24"`), true},
		{"a state the app does not know", edit(allowed, `"state":"allowed"`, `"state":"paused"`), false},
		{"no grant_id", edit(allowed, `"grant_id":"`+vecGrant+`",`, ""), false},
		{"grant_id null", edit(allowed, `"grant_id":"`+vecGrant+`"`, `"grant_id":null`), false},
		{"a book_id that is a UUIDv4", edit(allowed, vecBook, vecSourceA), false},
		{"a grant_id in upper case", edit(allowed, vecGrant, strings.ToUpper(vecGrant)), false},
		{"sources null", edit(feeder, `["`+vecSourceB+`","`+vecSourceA+`"]`, "null"), false},
		{"a source twice", edit(feeder, vecSourceB, vecSourceA), false},
		{"21 sources", doc(member(contract.BookAllowed, manySources)), false},
		{"state written State", edit(allowed, `"state":`, `"State":`), false},
	} {
		if got := docValid(c.raw); got != c.valid {
			return nil, fmt.Errorf("contractvec: document %q is valid %v, the spec asks %v", c.name, got, c.valid)
		}
		out.Documents = append(out.Documents, wireCase(c.name, c.raw, c.valid))
	}

	chunk, record := fillBytes(16384+48, 5), fillBytes(16384+29, 6)
	hash, tag := fillBytes(32, 8), fillBytes(32, 9)
	text := func(b contract.Base64URL) string { return base64.RawURLEncoding.EncodeToString(b) }
	source := mustRaw(contract.BookSourceRequest{BookID: vecBook, ItemID: vecMailbox, Provider: contract.BookProviderGoogle})
	commit := mustRaw(contract.BookCommit{Hashes: []contract.Base64URL{hash, fillBytes(32, 10)}, Tag: tag})
	reconcile := mustRaw(contract.BookReconcile{BookID: vecBook, Sources: []string{vecSourceB, vecSourceA}})
	gone := mustRaw(contract.BookRecordDelete{BookID: vecBook, Version: 3})
	link := contract.BookRecordWrite{BookID: vecBook, Version: 3, Sources: []string{vecSourceA, vecSourceB}, Record: record}
	write := mustRaw(link)
	own := link
	own.Version, own.Sources = 1, []string{}
	manyHashes := slices.Repeat([]contract.Base64URL{hash}, contract.MaxBookChunks+1)
	many := own
	many.Sources = manySources[:contract.MaxBookRecordSources+1]
	for _, c := range []struct {
		name, of string
		raw      json.RawMessage
		valid    bool
	}{
		{"a Google mailbox", "source", source, true},
		{"a Microsoft mailbox", "source", edit(source, "google", "microsoft"), true},
		{"a CardDAV mailbox", "source", edit(source, "google", "carddav"), true},
		{"a provider the contract does not know", "source", edit(source, "google", "file"), false},
		{"an item id with a slash", "source", edit(source, vecMailbox, "a/b"), false},
		{"no book_id", "source", edit(source, `"book_id":"`+vecBook+`",`, ""), false},
		{"an unknown member", "source", edit(source, `"provider"`, `"address":"ana@example.com","provider"`), false},

		{"a chunk of one step", "chunk", mustRaw(contract.BookChunk{Chunk: chunk}), true},
		{"a chunk of another length", "chunk", mustRaw(contract.BookChunk{Chunk: chunk[:64]}), false},
		{"an empty chunk", "chunk", json.RawMessage(`{"chunk":""}`), false},
		{"a chunk with padding", "chunk", json.RawMessage(`{"chunk":"BQU="}`), false},
		{"a chunk null", "chunk", json.RawMessage(`{"chunk":null}`), false},
		{"an unknown member beside the chunk", "chunk", edit(mustRaw(contract.BookChunk{Chunk: chunk}), `{"chunk"`, `{"n":1,"chunk"`), false},

		{"two chunks", "commit", commit, true},
		{"32 chunks, the most", "commit", mustRaw(contract.BookCommit{Hashes: manyHashes[:32], Tag: tag}), true},
		{"33 chunks", "commit", mustRaw(contract.BookCommit{Hashes: manyHashes, Tag: tag}), false},
		{"no chunk", "commit", mustRaw(contract.BookCommit{Hashes: []contract.Base64URL{}, Tag: tag}), false},
		{"hashes null", "commit", mustRaw(contract.BookCommit{Tag: tag}), false},
		{"a hash of 31 bytes", "commit", mustRaw(contract.BookCommit{Hashes: []contract.Base64URL{hash[:31]}, Tag: tag}), false},
		{"a tag of 33 bytes", "commit", mustRaw(contract.BookCommit{Hashes: []contract.Base64URL{hash}, Tag: fillBytes(33, 9)}), false},
		{"a tag that is not canonical", "commit", edit(commit, text(tag), notCanonical(text(tag))), false},
		{"a tag in standard base64", "commit", edit(commit, text(tag), strings.Repeat("+/", 21)+"8"), false},
		{"a tag with a line break in it", "commit", edit(commit, text(tag), text(tag)[:20]+`\n`+text(tag)[20:]), false},
		{"no tag", "commit", edit(commit, `,"tag":"`+text(tag)+`"`, ""), false},

		{"the sources it still feeds", "reconcile", reconcile, true},
		{"none", "reconcile", mustRaw(contract.BookReconcile{BookID: vecBook, Sources: []string{}}), true},
		{"a source twice", "reconcile", edit(reconcile, vecSourceB, vecSourceA), false},
		{"sources null", "reconcile", mustRaw(contract.BookReconcile{BookID: vecBook}), false},
		{"21 sources", "reconcile", mustRaw(contract.BookReconcile{BookID: vecBook, Sources: manySources}), false},
		{"no book_id", "reconcile", edit(reconcile, `"book_id":"`+vecBook+`",`, ""), false},

		{"a link resting on two sources", "record", write, true},
		{"the person's own cards, on no source", "record", mustRaw(own), true},
		{"the largest version", "record", edit(write, `"version":3`, `"version":2147483647`), true},
		{"a version of 2^31", "record", edit(write, `"version":3`, `"version":2147483648`), false},
		{"a version of 0", "record", edit(write, `"version":3`, `"version":0`), false},
		{"sources out of order", "record", edit(write, `"`+vecSourceA+`","`+vecSourceB+`"`, `"`+vecSourceB+`","`+vecSourceA+`"`), false},
		{"17 sources", "record", mustRaw(many), false},
		{"a record of a chunk's length", "record", mustRaw(contract.BookRecordWrite{BookID: vecBook, Version: 1, Sources: []string{}, Record: chunk}), false},
		{"a book_id that is a UUIDv4", "record", edit(write, vecBook, vecGrant), false},

		{"the version the person saw", "record-delete", gone, true},
		{"no version", "record-delete", edit(gone, `,"version":3`, ``), false},
		{"no book_id", "record-delete", edit(gone, `"book_id":"`+vecBook+`",`, ``), false},
		{"a book_id that is a UUIDv4", "record-delete", edit(gone, vecBook, vecGrant), false},
		{"a version of 0", "record-delete", edit(gone, `"version":3`, `"version":0`), false},
	} {
		if got := bookBodyValid(c.of, c.raw); got != c.valid {
			return nil, fmt.Errorf("contractvec: %s body %q is valid %v, the spec asks %v", c.of, c.name, got, c.valid)
		}
		out.Bodies = append(out.Bodies, BookWireCase{Name: c.of + ": " + c.name, Of: c.of, Value: bigValue(c.raw), Valid: c.valid})
	}

	snapshot := &contract.BookSnapshot{Seq: 7, Hashes: []contract.Base64URL{hash}, Tag: tag, UpdatedAt: at(0)}
	book := contract.AddressBook{BookID: vecBook, GrantID: vecGrant, State: contract.BookAllowed, ProductKeyID: "wappie:1", Grant: vecGrantBytes(),
		Sources: []contract.BookSource{{SourceID: vecSourceA, App: "mailie", Provider: contract.BookProviderGoogle, Snapshot: snapshot},
			{SourceID: vecSourceB, App: "mailie", Provider: contract.BookProviderCardDAV}}}
	read := mustRaw(book)
	empty, feeds := book, book
	empty.Sources = []contract.BookSource{}
	feeds.ProductKeyID, feeds.Sources = "mailie:2147483647", []contract.BookSource{{SourceID: vecSourceA, App: "mailie", Provider: contract.BookProviderGoogle, ItemID: vecMailbox, Snapshot: snapshot}}
	stopped := mustRaw(contract.AddressBook{BookID: vecBook, GrantID: vecGrant, State: contract.BookStopped})
	item := func(id string, version int64, sources ...string) contract.BookRecordItem {
		return contract.BookRecordItem{RecordID: id, Version: version, Sources: append([]string{}, sources...), Record: record}
	}
	page := func(next *string, items ...contract.BookRecordItem) json.RawMessage {
		return mustRaw(contract.BookRecordPage{BookID: vecBook, Records: append([]contract.BookRecordItem{}, items...), Next: next})
	}
	first := contract.FirstBookRecord
	for _, c := range []struct {
		name, of, from string
		raw            json.RawMessage
		valid          bool
	}{
		{"allowed, a source with its snapshot and one without", "book", "", read, true},
		{"allowed, a book with no source", "book", "", mustRaw(empty), true},
		{"the feeder's own source, with its item_id", "book", "", mustRaw(feeds), true},
		{"stopped", "book", "", stopped, true},
		{"a member the app does not know, ignored", "book", "", edit(stopped, `"state"`, `"since":1,"state"`), true},
		{"stopped, with a grant", "book", "", edit(read, `"state":"allowed"`, `"state":"stopped"`), false},
		{"allowed without a grant", "book", "", edit(stopped, "stopped", "allowed"), false},
		{"a grant of 60 bytes", "book", "", edit(read, text(book.Grant), text(book.Grant[:60])), false},
		{"a grant of another first byte", "book", "", edit(read, text(book.Grant), text(fillBytes(61, 7))), false},
		{"a product_key_id without its epoch", "book", "", edit(read, "wappie:1", "wappie"), false},
		{"an epoch of 2^31", "book", "", edit(read, "wappie:1", "wappie:2147483648"), false},
		{"a source twice", "book", "", edit(read, vecSourceB, vecSourceA), false},
		{"a snapshot of seq 0", "book", "", edit(read, `"seq":7`, `"seq":0`), false},
		{"a snapshot of no chunk", "book", "", edit(read, `["`+text(hash)+`"]`, `[]`), false},
		{"no snapshot member", "book", "", edit(read, `,"snapshot":null`, ""), false},
		{"a provider the app does not know", "book", "", edit(read, "carddav", "ldap"), false},

		{"a source made", "source", "", mustRaw(contract.BookSourceAnswer{SourceID: vecSourceA}), true},
		{"no source_id", "source", "", json.RawMessage(`{}`), false},
		{"the source kept", "reconcile", "", mustRaw(contract.BookReconciled{Sources: []string{vecSourceA}}), true},
		{"none kept", "reconcile", "", json.RawMessage(`{"sources":[]}`), true},
		{"sources null", "reconcile", "", json.RawMessage(`{"sources":null}`), false},

		{"two records, and no more", "records", first, page(nil, item(vecRecordA, 1), item(vecRecordB, 3, vecSourceA)), true},
		{"a page with a next", "records", vecRecordA, page(ptr(vecRecordB), item(vecRecordA, 1)), true},
		{"no record", "records", first, page(nil), true},
		{"a record before the id asked from", "records", vecRecordB, page(nil, item(vecRecordA, 1)), false},
		{"records out of order", "records", first, page(nil, item(vecRecordB, 1), item(vecRecordA, 1)), false},
		{"a record twice", "records", first, page(nil, item(vecRecordA, 1), item(vecRecordA, 2)), false},
		{"a next at the last record", "records", first, page(ptr(vecRecordA), item(vecRecordA, 1)), false},
		{"a next after no record", "records", first, page(ptr(vecRecordA)), false},
		{"records null", "records", first, json.RawMessage(`{"book_id":"` + vecBook + `","records":null,"next":null}`), false},
		{"no next member", "records", first, json.RawMessage(`{"book_id":"` + vecBook + `","records":[]}`), false},
	} {
		if got := bookAnswerValid(c.of, c.from, c.raw); got != c.valid {
			return nil, fmt.Errorf("contractvec: %s answer %q is valid %v, the spec asks %v", c.of, c.name, got, c.valid)
		}
		out.Answers = append(out.Answers, BookWireCase{Name: c.of + ": " + c.name, Of: c.of, From: c.from, Value: bigValue(c.raw), Valid: c.valid})
	}
	return out, nil
}

func TestEveryAddressBookWireVectorHolds(t *testing.T) {
	var f WireAddressBook
	read(t, "wire-address-book.json", &f)
	header(t, "wire-address-book.json", f.Format, f.Version, f.Kind, "wire-address-book")
	var documents []bool
	bodies, answers := map[string][]bool{}, map[string][]bool{}
	for _, c := range f.Documents {
		if docValid(c.Value) != c.Valid {
			t.Errorf("document %q: valid should be %v", c.Name, c.Valid)
		}
		documents = append(documents, c.Valid)
	}
	for _, c := range f.Bodies {
		if bookBodyValid(c.Of, c.Value) != c.Valid {
			t.Errorf("body %q: valid should be %v", c.Name, c.Valid)
		}
		bodies[c.Of] = append(bodies[c.Of], c.Valid)
	}
	for _, c := range f.Answers {
		if bookAnswerValid(c.Of, c.From, c.Value) != c.Valid {
			t.Errorf("answer %q: valid should be %v", c.Name, c.Valid)
		}
		answers[c.Of] = append(answers[c.Of], c.Valid)
	}
	bothWays(t, "documents", documents)
	for of, valid := range bodies {
		bothWays(t, of+" bodies", valid)
	}
	for of, valid := range answers {
		bothWays(t, of+" answers", valid)
	}
}

// Every published version of the kit reads an account document with
// encoding/json, which ignores a member its AccountDoc does not have, so an
// app on one keeps following its feed. This holds the reading to that: the
// type those versions had, on the documents of the vectors.
func TestAClientWithoutTheMemberReadsTheDocumentAsBefore(t *testing.T) {
	type published struct {
		V                    int                  `json:"v"`
		Type                 string               `json:"type"`
		App                  string               `json:"app"`
		Generation           string               `json:"generation"`
		Sub                  string               `json:"sub"`
		Version              int64                `json:"version"`
		Status               string               `json:"status"`
		DisabledAt           *contract.Time       `json:"disabled_at"`
		SessionsRevokedAt    *contract.Time       `json:"sessions_revoked_at"`
		CredentialsRevokedAt *contract.Time       `json:"credentials_revoked_at"`
		Workspaces           []contract.Workspace `json:"workspaces"`
	}
	d := contract.AccountDoc{V: 1, Type: contract.DocType, App: "wappie", Generation: vecGeneration, Sub: vecSub, Version: 1, Status: contract.AccountActive,
		Workspaces: []contract.Workspace{}}
	without := mustRaw(d)
	old := published{V: 1, Type: contract.DocType, App: "wappie", Generation: vecGeneration, Sub: vecSub, Version: 1, Status: contract.AccountActive,
		Workspaces: []contract.Workspace{}}
	if !bytes.Equal(without, mustRaw(old)) {
		t.Fatalf("an account without a book is written %s", without)
	}
	d.AddressBook = &contract.AddressBookMember{BookID: vecBook, GrantID: vecGrant, State: contract.BookAllowed}
	var got published
	if err := json.Unmarshal(mustRaw(d), &got); err != nil || !bytes.Equal(mustRaw(got), without) {
		t.Fatalf("the document reads as %+v, %v", got, err)
	}
}

func TestBase64URLPrintsItsLengthAlone(t *testing.T) {
	b := vecGrantBytes()
	for _, verb := range []string{"%v", "%s", "%q", "%x", "%#v", "%d"} {
		if got := fmt.Sprintf(verb, b); got != "contract.Base64URL(61 bytes)" {
			t.Errorf("%s: %s", verb, got)
		}
	}
	if got := fmt.Sprintf("%+v", contract.AddressBook{Grant: b}); strings.Contains(got, "7 7 7") || !strings.Contains(got, "(61 bytes)") {
		t.Errorf("inside a struct: %s", got)
	}
	for _, bad := range []string{`"AQ=="`, `"AR"`, `"A"`, `"\u0041Q"`, "\"A\nQ\"", `null`, `1`, `["AQ"]`} {
		var out contract.Base64URL
		if err := out.UnmarshalJSON([]byte(bad)); err == nil || out != nil {
			t.Errorf("%s was read", bad)
		}
	}
}

// FuzzAnAddressBookAnswerThatValidatesReadsAgainTheSame: no answer or body of the address book panics, and one that
// is valid is written back to one that reads the same.
func FuzzAnAddressBookAnswerThatValidatesReadsAgainTheSame(f *testing.F) {
	for _, s := range []string{`{"book_id":"` + vecBook + `","grant_id":"` + vecGrant + `","state":"stopped"}`, `{"records":[],"next":null}`, `{"chunk":"AQ"}`, `{}`, `null`, `[`} {
		f.Add([]byte(s))
	}
	f.Add([]byte(mustRaw(contract.AddressBook{BookID: vecBook, GrantID: vecGrant, State: contract.BookAllowed, ProductKeyID: "wappie:1", Grant: vecGrantBytes(),
		Sources: []contract.BookSource{{SourceID: vecSourceA, App: "mailie", Provider: "google", Snapshot: &contract.BookSnapshot{Seq: 1,
			Hashes: []contract.Base64URL{fillBytes(32, 1)}, Tag: fillBytes(32, 2), UpdatedAt: at(0)}}}})))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var a contract.AddressBook
		if json.Unmarshal(raw, &a) == nil && a.Validate() == nil {
			var b contract.AddressBook
			if err := json.Unmarshal(mustRaw(a), &b); err != nil || !bytes.Equal(mustRaw(a), mustRaw(b)) {
				t.Fatalf("a valid answer does not read back: %v", err)
			}
		}
		var p contract.BookRecordPage
		if json.Unmarshal(raw, &p) == nil {
			_ = p.ValidateFrom(contract.FirstBookRecord)
		}
		for _, of := range []string{"source", "chunk", "commit", "reconcile", "record", "record-delete"} {
			bookBodyValid(of, raw)
		}
	})
}
