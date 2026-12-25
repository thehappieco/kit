package contract_test

// The kit's generator of wire-v014.json (kit v0.14.0, SPEC section 11.22):
// an account document's address_book judged apart from the rest of it. Every
// case states the outcome the spec asks of it, and the generator fails rather
// than write a case whose outcome the code does not give.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thehappieco/kit/contract"
)

// The made-up accounts and team of this file.
const (
	v014SubA = "0199a0c2-0000-7000-8000-00000000a11c"
	v014SubB = "0199a0c2-0000-7000-8000-00000000b0b0"
	v014Team = "0199c000-0000-7000-8000-00000000cafe"
)

// What a reader makes of a document's address_book.
const (
	memberRead      = "read"
	memberAbsent    = "absent"
	memberMalformed = "malformed"
)

// WireV014 is wire-v014.json.
type WireV014 struct {
	Format      string           `json:"format"`
	Version     int              `json:"version"`
	Kind        string           `json:"kind"`
	Description string           `json:"description"`
	Documents   []MemberDocument `json:"documents"`
	Feeds       []MemberFeed     `json:"feeds"`
}

// MemberDocument is one document as an app reads it: Valid when the document
// is taken, and then what its address_book reads as.
type MemberDocument struct {
	Name        string          `json:"name"`
	Value       json.RawMessage `json:"value"`
	Valid       bool            `json:"valid"`
	AddressBook string          `json:"address_book,omitempty"`
}

// MemberFeed is one page of an app's feed, with what each document's
// address_book reads as when the page is taken.
type MemberFeed struct {
	Name         string          `json:"name"`
	App          string          `json:"app"`
	Value        json.RawMessage `json:"value"`
	Valid        bool            `json:"valid"`
	AddressBooks []string        `json:"address_books,omitempty"`
}

func memberOf(d contract.AccountDoc) string {
	switch {
	case d.AddressBookMalformed && d.AddressBook != nil:
		return "both malformed and read"
	case d.AddressBookMalformed:
		return memberMalformed
	case d.AddressBook == nil:
		return memberAbsent
	}
	return memberRead
}

// readDocument is what an app makes of a document: "" when it is refused.
func readDocument(raw []byte) string {
	var d contract.AccountDoc
	if json.Unmarshal(raw, &d) != nil || d.Validate() != nil {
		return ""
	}
	return memberOf(d)
}

// readFeed is what an app makes of a page: nil when it is refused.
func readFeed(app string, raw []byte) []string {
	var f contract.Feed
	if json.Unmarshal(raw, &f) != nil || f.Validate(app) != nil {
		return nil
	}
	out := []string{}
	for _, it := range f.Items {
		out = append(out, memberOf(it.Doc))
	}
	return out
}

func wireV014() (any, error) {
	out := WireV014{
		Format: Format, Version: 1, Kind: "wire-v014",
		Description: "An account document's address_book judged apart (SPEC section 11.22). documents: a document as an app reads it, valid when it takes it, and address_book what the member reads as then: read, absent (missing or null), or malformed (one given more than once too, whatever each holds), which the app uses as absent and logs. feeds: a page of app's feed, valid when the app takes it, and address_books what each of its documents' members reads as. A malformed member refuses neither its document nor its page, so it holds back nobody's revocation; anything else wrong refuses both, as before. In wire-address-book.json, a document that is not valid for its address_book alone is one no writer may send, and one a reader takes with the member malformed.",
	}
	doc := func(member *contract.AddressBookMember, mut func(*contract.AccountDoc)) json.RawMessage {
		d := contract.AccountDoc{V: contract.DocV, Type: contract.DocType, App: "mailie", Generation: vecGeneration, Sub: v014SubA, Version: 7,
			Status: contract.AccountActive, Workspaces: []contract.Workspace{}, AddressBook: member}
		if mut != nil {
			mut(&d)
		}
		return mustRaw(d)
	}
	member := func(state string, sources []string) *contract.AddressBookMember {
		return &contract.AddressBookMember{BookID: vecBook, GrantID: vecGrant, State: state, Sources: sources}
	}
	none := doc(nil, nil)
	allowed := doc(member(contract.BookAllowed, nil), nil)
	feeder := doc(member(contract.BookAllowed, []string{vecSourceA, vecSourceB}), nil)
	// as is a document whose address_book is the text given, whatever it is.
	as := func(member string) json.RawMessage {
		return edit(none, `"workspaces":[]`, `"workspaces":[],"address_book":`+member)
	}
	// twice is a document with a second address_book after its first, under
	// the name given.
	memberText := func(state string) string { return string(mustRaw(member(state, nil))) }
	twice := func(first, name, second string) json.RawMessage {
		return as(first + `,"` + name + `":` + second)
	}
	manySources := make([]string, contract.MaxBookSources+1)
	for i := range manySources {
		manySources[i] = fmt.Sprintf("1c9e4f70-8a2b-4d3c-9e5f-0a1b2c3d4e%02x", i)
	}
	for _, c := range []struct {
		name string
		raw  json.RawMessage
		want string
	}{
		{"no address_book", none, memberAbsent},
		{"address_book null", as("null"), memberAbsent},
		{"allowed", allowed, memberRead},
		{"stopped", doc(member(contract.BookStopped, nil), nil), memberRead},
		{"the feeder, with two sources", feeder, memberRead},
		{"a member the app does not know, ignored", edit(allowed, `"state":"allowed"`, `"state":"allowed","since":"2026-12-24"`), memberRead},
		{"a string", as(`"allowed"`), memberMalformed},
		{"a number", as("1"), memberMalformed},
		{"true", as("true"), memberMalformed},
		{"a list", as("[" + string(mustRaw(member(contract.BookAllowed, nil))) + "]"), memberMalformed},
		{"an empty object", as("{}"), memberMalformed},
		{"a state the app does not know", edit(allowed, `"state":"allowed"`, `"state":"paused"`), memberMalformed},
		{"state a number", edit(allowed, `"state":"allowed"`, `"state":1`), memberMalformed},
		{"state null", edit(allowed, `"state":"allowed"`, `"state":null`), memberMalformed},
		{"state written State", edit(allowed, `"state":`, `"State":`), memberMalformed},
		{"state twice", edit(allowed, `"state":"allowed"`, `"state":"allowed","state":"stopped"`), memberMalformed},
		{"no book_id", edit(allowed, `"book_id":"`+vecBook+`",`, ""), memberMalformed},
		{"a book_id that is a UUIDv4", edit(allowed, vecBook, vecSourceA), memberMalformed},
		{"no grant_id", edit(allowed, `"grant_id":"`+vecGrant+`",`, ""), memberMalformed},
		{"a grant_id in upper case", edit(allowed, vecGrant, strings.ToUpper(vecGrant)), memberMalformed},
		{"sources null", edit(feeder, `["`+vecSourceA+`","`+vecSourceB+`"]`, "null"), memberMalformed},
		{"sources a string", edit(feeder, `["`+vecSourceA+`","`+vecSourceB+`"]`, `"`+vecSourceA+`"`), memberMalformed},
		{"a source that is no UUID", edit(feeder, vecSourceB, "x"), memberMalformed},
		{"a source twice", edit(feeder, vecSourceB, vecSourceA), memberMalformed},
		{"21 sources", doc(member(contract.BookAllowed, manySources), nil), memberMalformed},
		{"stopped, with a grant_id that is no UUID", edit(doc(member(contract.BookStopped, nil), nil), vecGrant, "x"), memberMalformed},
		{"address_book twice: malformed, then allowed", twice("1", "address_book", memberText(contract.BookAllowed)), memberMalformed},
		{"address_book twice: stopped, then allowed as Address_Book", twice(memberText(contract.BookStopped), "Address_Book", memberText(contract.BookAllowed)), memberMalformed},
		{"malformed, beside a team and a revocation", edit(doc(member(contract.BookAllowed, nil), func(d *contract.AccountDoc) {
			d.SessionsRevokedAt, d.CredentialsRevokedAt = ptr(at(-time.Hour)), ptr(at(-time.Hour))
			d.Workspaces = []contract.Workspace{{ID: v014Team, Kind: contract.KindTeam, Name: ptr("Loja"), Role: contract.RoleAdmin, Status: contract.StatusOpen, WVersion: 3, Owners: ptr(1)}}
		}), `"state":"allowed"`, `"state":"paused"`), memberMalformed},
		{"allowed, with a status the app does not know", edit(allowed, `"status":"active"`, `"status":"paused"`), ""},
		{"malformed, with a status the app does not know", edit(as("1"), `"status":"active"`, `"status":"paused"`), ""},
		{"malformed, with a version that is a string", edit(as("1"), `"version":7`, `"version":"7"`), ""},
		{"malformed, with a sub that is no UUID", edit(as("1"), v014SubA, "x"), ""},
	} {
		if got := readDocument(c.raw); got != c.want {
			return nil, fmt.Errorf("contractvec: document %q reads as %q, the spec asks %q", c.name, got, c.want)
		}
		out.Documents = append(out.Documents, MemberDocument{Name: c.name, Value: c.raw, Valid: c.want != "", AddressBook: c.want})
	}

	// A page: Ana's document, then Bob's, whose recovery must reach the app.
	page := func(first json.RawMessage) json.RawMessage {
		bob := doc(nil, func(d *contract.AccountDoc) {
			d.Sub, d.Version = v014SubB, 8
			d.SessionsRevokedAt, d.CredentialsRevokedAt = ptr(at(-time.Minute)), ptr(at(-time.Minute))
		})
		return json.RawMessage(`{"generation":"` + vecGeneration + `","generation_confirmed":true,"head":8,"published_through":` + string(mustRaw(at(0))) + `,"items":[{"seq":7,"doc":` + string(first) + `},{"seq":8,"doc":` + string(bob) + `}],"next_after":8,"more":false}`)
	}
	for _, c := range []struct {
		name string
		app  string
		raw  json.RawMessage
		want []string
	}{
		{"an address_book beside another person's recovery", "mailie", page(allowed), []string{memberRead, memberAbsent}},
		{"a malformed address_book beside another person's recovery", "mailie", page(edit(allowed, `"state":"allowed"`, `"state":"paused"`)), []string{memberMalformed, memberAbsent}},
		{"an address_book of the wrong type beside another person's recovery", "mailie", page(as(`["x"]`)), []string{memberMalformed, memberAbsent}},
		{"a malformed address_book in a document with another fault", "mailie", page(edit(as("1"), `"status":"active"`, `"status":"paused"`)), nil},
		{"a malformed address_book in another app's page", "wappie", page(as("1")), nil},
	} {
		if got := readFeed(c.app, c.raw); !slices.Equal(got, c.want) || (got == nil) != (c.want == nil) {
			return nil, fmt.Errorf("contractvec: feed %q reads as %q, the spec asks %q", c.name, got, c.want)
		}
		out.Feeds = append(out.Feeds, MemberFeed{Name: c.name, App: c.app, Value: c.raw, Valid: c.want != nil, AddressBooks: c.want})
	}
	return out, nil
}

func TestEveryV014VectorReadsAsItSays(t *testing.T) {
	var w WireV014
	read(t, "wire-v014.json", &w)
	header(t, "wire-v014.json", w.Format, w.Version, w.Kind, "wire-v014")
	seen := map[string]bool{}
	for _, c := range w.Documents {
		got := readDocument(c.Value)
		if got != c.AddressBook || (got != "") != c.Valid {
			t.Errorf("document %q reads as %q, want %q", c.Name, got, c.AddressBook)
		}
		seen[got] = true
	}
	for _, want := range []string{memberRead, memberAbsent, memberMalformed, ""} {
		if !seen[want] {
			t.Errorf("no document reads as %q", want)
		}
	}
	var feeds []bool
	for _, c := range w.Feeds {
		got := readFeed(c.App, c.Value)
		if !slices.Equal(got, c.AddressBooks) || (got != nil) != c.Valid {
			t.Errorf("feed %q reads as %q, want %q", c.Name, got, c.AddressBooks)
		}
		feeds = append(feeds, c.Valid)
	}
	bothWays(t, "feeds", feeds)
}

// The nine documents of wire-address-book.json that are not valid are so for
// their address_book alone: a writer refuses each, and a reader takes each
// without its member.
func TestTheFrozenDocumentsNoWriterMaySendAreReadWithoutTheirMember(t *testing.T) {
	var f WireAddressBook
	read(t, "wire-address-book.json", &f)
	malformed := 0
	for _, c := range f.Documents {
		var d contract.AccountDoc
		if err := json.Unmarshal(c.Value, &d); err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if err := d.Validate(); err != nil {
			t.Errorf("%s: %v", c.Name, err)
		}
		if d.AddressBookMalformed == c.Valid {
			t.Errorf("%s: valid is %v and malformed %v", c.Name, c.Valid, d.AddressBookMalformed)
		}
		if c.Valid {
			continue
		}
		malformed++
		var raw struct {
			AddressBook json.RawMessage `json:"address_book"`
		}
		var m contract.AddressBookMember
		if err := json.Unmarshal(c.Value, &raw); err != nil {
			t.Fatal(err)
		}
		if json.Unmarshal(raw.AddressBook, &m) == nil && m.Validate() == nil {
			t.Errorf("%s: a writer's check takes the member", c.Name)
		}
	}
	if malformed != 9 {
		t.Errorf("%d documents with a malformed member, want 9", malformed)
	}
}

func TestAWriterStillRefusesAMalformedAddressBook(t *testing.T) {
	good := contract.AddressBookMember{BookID: vecBook, GrantID: vecGrant, State: contract.BookAllowed}
	for name, mut := range map[string]func(*contract.AddressBookMember){
		"a state":     func(m *contract.AddressBookMember) { m.State = "paused" },
		"a book id":   func(m *contract.AddressBookMember) { m.BookID = vecGrant },
		"a grant id":  func(m *contract.AddressBookMember) { m.GrantID = "" },
		"the sources": func(m *contract.AddressBookMember) { m.Sources = []string{vecSourceA, vecSourceA} },
	} {
		m := good
		mut(&m)
		d := contract.AccountDoc{V: contract.DocV, Type: contract.DocType, App: "mailie", Generation: vecGeneration, Sub: vecSub, Version: 7,
			Status: contract.AccountActive, Workspaces: []contract.Workspace{}, AddressBook: &m}
		if d.Validate() == nil || m.Validate() == nil {
			t.Errorf("%s: a writer may send it", name)
		}
		d.AddressBook = &good
		if err := d.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The flag is the reader's: a document written again has neither the member
// nor a trace of it, and reads as absent; and reading into a document that
// held something leaves nothing of it.
func TestAMalformedAddressBookIsNeverWrittenAgain(t *testing.T) {
	d := contract.AccountDoc{V: contract.DocV, Type: contract.DocType, App: "mailie", Generation: vecGeneration, Sub: vecSub, Version: 7,
		Status: contract.AccountActive, Workspaces: []contract.Workspace{}}
	without := mustRaw(d)
	bad := edit(without, `"workspaces":[]`, `"workspaces":[],"address_book":{"state":"paused"}`)
	read := contract.AccountDoc{AddressBook: &contract.AddressBookMember{BookID: vecBook, GrantID: vecGrant, State: contract.BookAllowed}}
	if err := json.Unmarshal(bad, &read); err != nil || !read.AddressBookMalformed || read.AddressBook != nil {
		t.Fatalf("%+v, %v", read, err)
	}
	if got := mustRaw(read); string(got) != string(without) {
		t.Fatalf("written again as %s", got)
	}
	if err := json.Unmarshal(without, &read); err != nil || read.AddressBookMalformed {
		t.Fatalf("the flag outlives its document: %+v, %v", read, err)
	}
	// JSON that is no JSON is no document at all, wherever it breaks.
	if err := json.Unmarshal([]byte(strings.TrimSuffix(string(bad), "}")), &read); err == nil {
		t.Fatal("a document cut short was read")
	}
}

// A member given more than once is malformed whatever each one holds, in
// whatever order and whichever of the names the decoder takes: the last never
// hides a stop, nor a malformed one, before it.
func TestAnAddressBookGivenMoreThanOnceIsMalformed(t *testing.T) {
	allowed := string(mustRaw(contract.AddressBookMember{BookID: vecBook, GrantID: vecGrant, State: contract.BookAllowed}))
	stopped := string(mustRaw(contract.AddressBookMember{BookID: vecBook, GrantID: vecGrant, State: contract.BookStopped}))
	for name, members := range map[string]string{
		"allowed twice":             `"address_book":` + allowed + `,"address_book":` + allowed,
		"stopped, then allowed":     `"address_book":` + stopped + `,"address_book":` + allowed,
		"allowed, then null":        `"address_book":` + allowed + `,"address_book":null`,
		"null, then allowed":        `"address_book":null,"address_book":` + allowed,
		"null twice":                `"address_book":null,"address_book":null`,
		"malformed, then null":      `"address_book":1,"address_book":null`,
		"the first in another case": `"Address_Book":` + stopped + `,"address_book":` + allowed,
		"both in another case":      `"ADDRESS_BOOK":` + stopped + `,"Address_Book":` + allowed,
		"three times":               `"address_book":` + stopped + `,"address_book":{},"address_book":` + allowed,
	} {
		raw := strings.Replace(string(mustRaw(doc("wappie", subA))), `"workspaces":[]`, `"workspaces":[],`+members, 1)
		var d contract.AccountDoc
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := d.Validate(); err != nil || d.AddressBook != nil || !d.AddressBookMalformed || d.Sub != subA {
			t.Errorf("%s: %+v, %v", name, d, err)
		}
	}
}

// One person's malformed member holds back neither their own document nor the
// page that carries another person's revocation, on every call that gives a
// document.
func TestTheClientTakesAFeedPageAroundAMalformedAddressBook(t *testing.T) {
	bad := strings.Replace(string(mustRaw(doc("wappie", subA))), `"workspaces":[]`, `"workspaces":[],"address_book":{"book_id":1,"state":"allowed"}`, 1)
	recovered := doc("wappie", subB)
	recovered.Version = 2
	recovered.CredentialsRevokedAt = ptr(at(0))
	page := `{"generation":"` + recovered.Generation + `","generation_confirmed":true,"head":2,"published_through":` + string(mustRaw(at(0))) +
		`,"items":[{"seq":1,"doc":` + bad + `},{"seq":2,"doc":` + string(mustRaw(recovered)) + `}],"next_after":2,"more":false}`
	c := &contract.Client{App: "wappie", Secret: clientSecret, Base: platformAnsweringRaw(t, clientSecret, "wappie", http.StatusOK, page, nil).URL}
	f, err := c.Feed(t.Context(), 0, 0)
	if err != nil || len(f.Items) != 2 {
		t.Fatalf("%d items, %v", len(f.Items), err)
	}
	if d := f.Items[0].Doc; d.AddressBook != nil || !d.AddressBookMalformed || d.Sub != subA {
		t.Errorf("the malformed one reads as %+v", d)
	}
	if d := f.Items[1].Doc; d.CredentialsRevokedAt == nil || d.AddressBookMalformed {
		t.Errorf("the revocation reads as %+v", d)
	}
	c.Base = platformAnsweringRaw(t, clientSecret, "wappie", http.StatusOK, bad, nil).URL
	for name, call := range map[string]func() (contract.AccountDoc, error){
		"subscribe": func() (contract.AccountDoc, error) { return c.Subscribe(t.Context(), subA) },
		"account":   func() (contract.AccountDoc, error) { return c.Account(t.Context(), subA) },
	} {
		if d, err := call(); err != nil || d.AddressBook != nil || !d.AddressBookMalformed {
			t.Errorf("%s: %+v, %v", name, d, err)
		}
	}
}

// FuzzNoAddressBookRefusesItsDocument: whatever JSON value stands as the
// member, the document around it is read and valid, and the member is read
// only when a writer's check takes it, and never when another follows it.
func FuzzNoAddressBookRefusesItsDocument(f *testing.F) {
	good := string(mustRaw(contract.AddressBookMember{BookID: vecBook, GrantID: vecGrant, State: contract.BookAllowed, Sources: []string{vecSourceA}}))
	for _, s := range []string{good, "null", "1", `""`, "[]", "{}", strings.Replace(good, "allowed", "paused", 1), `{"state":"\ud800"}`, "\"\xff\""} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, member []byte) {
		// Under encoding/json's own nesting limit with the document around it.
		if len(member) > 9000 || !json.Valid(member) {
			return
		}
		raw := strings.Replace(string(mustRaw(doc("wappie", subA))), `"workspaces":[]`, `"workspaces":[],"address_book":`+string(member), 1)
		var d contract.AccountDoc
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatalf("%q refuses its document: %v", member, err)
		}
		if err := d.Validate(); err != nil || d.Sub != subA {
			t.Fatalf("%q refuses its document: %v", member, err)
		}
		if (d.AddressBook != nil) && d.AddressBookMalformed {
			t.Fatalf("%q is read and malformed", member)
		}
		raw = strings.Replace(raw, `"workspaces":[],`, `"workspaces":[],"Address_Book":`+good+`,`, 1)
		if err := json.Unmarshal([]byte(raw), &d); err != nil || d.AddressBook != nil || !d.AddressBookMalformed {
			t.Fatalf("%q after another member: %+v, %v", member, d, err)
		}
	})
}
