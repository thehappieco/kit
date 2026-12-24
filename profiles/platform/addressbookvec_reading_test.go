package platform_test

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/thehappieco/kit/internal/forge"
	"github.com/thehappieco/kit/profiles/platform"
)

// bookReadingCase is a case of reading.json. Op says what to run:
//
//	sources       BookRecordSources of the record in text, with the open
//	              book's source_ids
//	seal-record   SealBookRecord, which must refuse
//	snapshot      OpenSnapshot of a source that repeats a card id: the cards
//	              it returns are those of the chunk in canonical
//	record        OpenBookRecord, the same for a record
//	write-chunk   the cards of text read, and EncodeBookChunk must refuse them
//	write-record  the record of text reads, and EncodeBookRecord must refuse it
//	record-text   DecodeBookRecord, and EncodeBookRecord back when it reads
//	self-link     IsSelfLink of the record in text
//	phone         NormalizeBookPhone of input, no want when there is no answer
//	email         NormalizeBookEmail of input
type bookReadingCase struct {
	Name      string   `json:"name"`
	Op        string   `json:"op"`
	Text      string   `json:"text,omitempty"`
	SourceIDs []string `json:"source_ids,omitempty"`
	Sources   []string `json:"sources,omitempty"`
	SKB       string   `json:"sk_b,omitempty"`
	KRec      string   `json:"k_rec,omitempty"`
	Sub       string   `json:"sub,omitempty"`
	BookID    string   `json:"book_id,omitempty"`
	SourceID  string   `json:"source_id,omitempty"`
	Seq       int      `json:"seq,omitempty"`
	RecordID  string   `json:"record_id,omitempty"`
	Version   int      `json:"version,omitempty"`
	Chunks    []string `json:"chunks,omitempty"`
	Hashes    []string `json:"hashes,omitempty"`
	Tag       string   `json:"tag,omitempty"`
	Record    string   `json:"record,omitempty"`
	Canonical string   `json:"canonical,omitempty"`
	Self      *bool    `json:"self,omitempty"`
	Input     *string  `json:"input,omitempty"`
	Country   string   `json:"country,omitempty"`
	Want      *string  `json:"want,omitempty"`
	Error     string   `json:"error,omitempty"`
}

type bookReadingFile struct {
	Format  string            `json:"format"`
	Version int               `json:"version"`
	Kind    string            `json:"kind"`
	Cases   []bookReadingCase `json:"cases"`
}

func generateBookReading() bookReadingFile {
	e := platform.EncodeB64
	f := bookReadingFile{Format: bookFormat, Version: 1, Kind: "address-book-reading"}
	add := func(c bookReadingCase) { f.Cases = append(f.Cases, c) }

	in := func(source, id string) string { return bookCardRef(source, id) }
	link := func(kind, a, b string) string { return recordText("mailie", kind, `"a":`+a+`,"b":`+b) }
	const number, address = `{"wa":"+12025550123"}`, `{"mail":"ana@example.com"}`
	edit := func(of string) string { return recordText("wappie", "edit", `"of":`+of+`,"name":"Ana","company":""`) }

	// The sources a record rests on.
	open := []string{bookSrcC, bookSrcA, bookSrcB}
	sources := func(name, text string, want ...string) {
		add(bookReadingCase{Name: name, Op: "sources", Text: text, SourceIDs: open, Sources: want})
	}
	noSources := func(name, text string, open []string, code string) {
		add(bookReadingCase{Name: name, Op: "sources", Text: text, SourceIDs: open, Error: code})
	}
	sources("two sources, given sorted", link("same", in(bookSrcB, "x"), in(bookSrcA, "y")), bookSrcA, bookSrcB)
	sources("one source twice", link("different", in(bookSrcA, "x"), in(bookSrcA, "y")), bookSrcA)
	sources("a source and a number", link("same", number, in(bookSrcC, "x")), bookSrcC)
	sources("a source and one of the person's own cards", link("same", in(bookRecOne, "x"), in(bookSrcC, "x")), bookSrcC)
	sources("a correction of a source's card", edit(in(bookSrcB, "x")), bookSrcB)
	sources("a number and an address", link("same", number, address))
	sources("two of the person's own cards", link("same", in(bookRecOne, "x"), in(bookRecTwo, "x")))
	sources("the person's own cards", recordText("wappie", "cards", `"cards":[`+bookCardBare+`]`))
	const sourceV7 = "01a3c0e5-0100-7abc-8def-0102030405a6"
	add(bookReadingCase{Name: "a source whose id is a UUIDv7", Op: "sources", Text: edit(in(sourceV7, "x")), SourceIDs: []string{sourceV7}, Sources: []string{sourceV7}})
	noSources("a source the book does not hold", link("same", in(bookSrcA, "x"), in(bookSrcB, "x")), []string{bookSrcA}, bookRefused)
	noSources("a book with no source", edit(in(bookSrcA, "x")), nil, bookRefused)
	noSources("a source id in upper case", edit(in(bookSrcA, "x")), []string{bookSrcA, strings.ToUpper(bookSrcB)}, bookRefused)

	root := bookSeed(32, "root")
	skB, pkB, err := platform.BookKey(root, bookSub, bookIDOne)
	if err != nil {
		panic(err)
	}
	kRec := must(platform.BookRecordsKey(skB, bookSub, bookIDOne))
	recAAD := func(sources ...string) string {
		elems := []any{bookL, 1, "record", bookSub, bookIDOne, bookRecOne, 1}
		for _, s := range sources {
			elems = append(elems, s)
		}
		return specArray(elems...)
	}
	noSeal := func(name, text string, sources ...string) {
		add(bookReadingCase{Name: name, Op: "seal-record", KRec: e(kRec), Sub: bookSub, BookID: bookIDOne, RecordID: bookRecOne, Version: 1,
			Sources: sources, Text: text, Error: bookRefused})
	}
	noSeal("a link whose second source is not named", link("same", in(bookSrcA, "x"), in(bookSrcB, "x")), bookSrcA)
	noSeal("a correction that names no source", edit(in(bookSrcA, "x")))

	// A card id repeated: the first is kept.
	other := strings.Replace(bookCardAna, `"name":"`, `"name":"Another `, 1)
	texts := []string{chunkText(bookCardAna, bookCardBare, other), chunkText(other, bookCardOdd)}
	snapshot := bookReadingCase{Name: "a card id repeated in its chunk and in the next", Op: "snapshot", SKB: e(skB), Sub: bookSub, BookID: bookIDOne,
		SourceID: bookSrcA, Seq: 1, Canonical: chunkText(bookCardAna, bookCardBare, bookCardOdd)}
	manifest := []any{bookL, 1, "manifest", bookSub, bookIDOne, bookSrcA, 1, len(texts)}
	for i, text := range texts {
		aad := specArray(bookL, 1, "snapshot", bookSub, bookIDOne, bookSrcA, 1, i+1, len(texts))
		chunk := must(forge.SealBase(pkB, bookSeed(32, "ephemeral repeated "+text), []byte(bookL+"/snapshot"), []byte(aad), specPad(text)))
		snapshot.Chunks = append(snapshot.Chunks, e(chunk))
		snapshot.Hashes = append(snapshot.Hashes, e(sum(chunk)))
		manifest = append(manifest, e(sum(chunk)))
	}
	snapshot.Tag = e(specHMAC(specHKDF(specHKDF(skB, "feed", bookSub, bookIDOne), "feed-tag", bookSub, bookIDOne), specArray(manifest...)))
	add(snapshot)
	repeated := recordText("mailie", "cards", `"cards":[`+bookCardAna+`,`+other+`,`+bookCardBare+`]`)
	add(bookReadingCase{Name: "a card id repeated in a record", Op: "record", KRec: e(kRec), Sub: bookSub, BookID: bookIDOne, RecordID: bookRecOne, Version: 1,
		Record:    e(specGCM(kRec, bookSeed(12, "record nonce repeated"), recAAD(), specPad(repeated))),
		Canonical: recordText("mailie", "cards", `"cards":[`+bookCardAna+`,`+bookCardBare+`]`)})
	add(bookReadingCase{Name: "a card id repeated", Op: "write-chunk", Text: chunkText(bookCardAna, other), Error: bookNoText})
	add(bookReadingCase{Name: "a card id repeated", Op: "write-record", Text: repeated, Error: bookNoText})

	// A ref's mail is the address as the book compares it.
	mail := func(name, value, code string) {
		add(bookReadingCase{Name: name, Op: "record-text", Text: edit(`{"mail":` + value + `}`), Error: code})
	}
	mail("a mail in lower case", `"ana.silva+x@example.com"`, "")
	mail("a mail with a letter outside ASCII in upper case", `"Ágata@example.com"`, "")
	mail("a mail with a capital", `"Ana@example.com"`, bookNoText)
	mail("a mail with a space before it", `" ana@example.com"`, bookNoText)
	mail("a mail with a line break after it", `"ana@example.com\n"`, bookNoText)
	mail("a mail of spaces", `"  "`, bookNoText)

	self := func(name, text string, is bool) {
		add(bookReadingCase{Name: name, Op: "self-link", Text: text, Self: &is})
	}
	self("a card linked to itself", link("same", in(bookSrcA, "x"), in(bookSrcA, "x")), true)
	self("a card kept apart from itself", link("different", in(bookRecOne, "x"), in(bookRecOne, "x")), true)
	self("a number linked to itself", link("same", number, number), true)
	self("an address linked to itself", link("same", address, address), true)
	self("two cards of one source", link("same", in(bookSrcA, "x"), in(bookSrcA, "y")), false)
	self("one id in two sources", link("same", in(bookSrcA, "x"), in(bookSrcB, "x")), false)
	self("a number and an address", link("same", number, address), false)
	self("a correction", edit(in(bookSrcA, "x")), false)
	self("the person's own cards", recordText("mailie", "cards", `"cards":[]`), false)

	phone := func(name, input, country, want string) {
		c := bookReadingCase{Name: name, Op: "phone", Input: &input, Country: country}
		if want != "" {
			c.Want = &want
		}
		add(c)
	}
	phone("international, with separators", " +1 (202) 555-0123 ", "", "+12025550123")
	phone("international already in E.164", "+5511988887777", "", "+5511988887777")
	phone("international, whatever the country given", "+1 202 555 0123", "BR", "+12025550123")
	phone("international with invisible direction marks and a no-break space", "\u202a+55\u00a011 98888\u20117777\u202c", "", "+5511988887777")
	phone("international with a trunk zero in brackets", "+44 (0)20 7946 0018", "", "+442079460018")
	phone("an Italian landline, whose zero is its own", "+39 06 1234 5678", "", "+390612345678")
	phone("international, of 7 digits", "+290 1234", "", "+2901234")
	phone("international, of 15 digits", "+123456789012345", "", "+123456789012345")
	phone("Brazilian international with the trunk zero", "+55 011 98888-7777", "", "+5511988887777")
	phone("Brazilian international with the trunk zero in brackets", "+55 (0) 11 3333-4444", "", "+551133334444")
	phone("international, of 6 digits", "+290 123", "", "")
	phone("international, of 16 digits", "+1234567890123456", "", "")
	phone("international starting with 0", "+0 11 98888-7777", "", "")
	phone("Brazilian international with a zero that is no trunk's", "+55 0800 123 4567", "", "")
	phone("a zero in brackets inside the number", "+55 11 9888(0)7777", "", "")
	phone("two zeros in brackets", "+44 (0)(0)20 7946 0018", "", "")
	phone("a zero in brackets after a Brazilian area", "11 (0) 98888-7777", "BR", "")
	phone("a national number with no country", "11 98888-7777", "", "")
	phone("a national number of a country with no rules", "(202) 555-0123", "US", "")
	phone("a country in lower case", "11 98888-7777", "br", "")
	phone("a dialling prefix in place of the plus", "0044 20 7946 0018", "", "")
	phone("a Brazilian mobile", "(11) 98888-7777", "BR", "+5511988887777")
	phone("a Brazilian landline", "11 3333.4444", "BR", "+551133334444")
	phone("a Brazilian mobile without the ninth digit", "11 8888-7777", "BR", "+551188887777")
	phone("a Brazilian number with 55 and no plus", "55 11 98888-7777", "BR", "+5511988887777")
	phone("a Brazilian number of area 55", "(55) 98888-7777", "BR", "+5555988887777")
	phone("a Brazilian number of area 55 with 55", "55 55 3222-1234", "BR", "+555532221234")
	phone("a Brazilian number with the trunk zero", "011 98888-7777", "BR", "+5511988887777")
	phone("a Brazilian number with the trunk zero in brackets", "(0)11 98888-7777", "BR", "+5511988887777")
	phone("a Brazilian number with a carrier", "0 21 11 98888-7777", "BR", "+5511988887777")
	phone("a Brazilian number without its area", "98888-7777", "BR", "")
	phone("a Brazilian free number", "0800 123 4567", "BR", "")
	phone("a Brazilian number of 9 digits that starts with 8", "11 88888-7777", "BR", "")
	phone("a Brazilian number of 8 digits that starts with 1", "11 1888-7777", "BR", "")
	phone("a Brazilian area with a zero", "10 98888-7777", "BR", "")
	phone("two numbers", "11 3222-1234/35", "BR", "")
	phone("two numbers of area 55", "55 3222-1234/35", "BR", "")
	phone("an extension", "+1 202 555 0123 x45", "", "")
	phone("a pause", "+12025550123,45", "", "")
	phone("a plus inside", "+55+11988887777", "", "")
	phone("letters", "ligar para Ana", "BR", "")
	phone("digits outside ASCII", "+\u0661\u0662\u0660\u0662\u0665\u0665\u0665\u0660\u0661\u0662\u0663", "", "")
	phone("nothing", "", "BR", "")
	phone("a plus alone", "+", "", "")
	phone("a text of 1024 bytes", "+12025550123"+strings.Repeat(" ", 1012), "", "+12025550123")
	phone("a text of 1025 bytes", "+12025550123"+strings.Repeat(" ", 1013), "", "")

	email := func(name, input, want string) {
		add(bookReadingCase{Name: name, Op: "email", Input: &input, Want: &want})
	}
	email("spaces and capitals", "\t Ana.Silva+Casa@Example.COM \r\n", "ana.silva+casa@example.com")
	email("letters outside ASCII", "ÁGATA@Example.com", "Ágata@example.com")
	email("a Kelvin sign and a dotted capital I", "\u212a\u0130@Example.com", "\u212a\u0130@example.com")
	email("a no-break space, which stays", "\u00a0ana@example.com", "\u00a0ana@example.com")
	email("what is not an address", " Ana ", "ana")
	email("nothing", "", "")
	return f
}

func TestEveryAddressBookReadingVectorHolds(t *testing.T) {
	var f bookReadingFile
	readBookVectors(t, "reading.json", &f)
	if f.Format != bookFormat || f.Version != 1 || f.Kind != "address-book-reading" {
		t.Fatalf("header %q %d %q", f.Format, f.Version, f.Kind)
	}
	record := func(t *testing.T, text string) platform.BookRecord {
		t.Helper()
		r, err := platform.DecodeBookRecord(specPad(text))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, c := range f.Cases {
		t.Run(c.Op+"/"+c.Name, func(t *testing.T) {
			binding := platform.BookRecordBinding{Sub: c.Sub, BookID: c.BookID, RecordID: c.RecordID, Version: c.Version, Sources: c.Sources}
			switch c.Op {
			case "sources":
				got, err := platform.BookRecordSources(record(t, c.Text), c.SourceIDs)
				if outcome(t, err, c.Error) && (got == nil || !slices.Equal(got, c.Sources)) {
					t.Fatalf("sources %v", got)
				}
			case "seal-record":
				if _, err := platform.SealBookRecord(nil, b64(t, c.KRec), binding, record(t, c.Text)); outcome(t, err, c.Error) {
					t.Fatal("a seal-record case with no error")
				}
			case "snapshot":
				s := platform.Snapshot{Tag: b64(t, c.Tag)}
				for i, chunk := range c.Chunks {
					s.Chunks, s.Hashes = append(s.Chunks, b64(t, chunk)), append(s.Hashes, b64(t, c.Hashes[i]))
				}
				cards, err := platform.OpenSnapshot(b64(t, c.SKB), platform.SnapshotBinding{Sub: c.Sub, BookID: c.BookID, SourceID: c.SourceID, Seq: c.Seq}, s)
				if err != nil || !reflect.DeepEqual(cards, jsonCards(t, c.Canonical)) {
					t.Fatalf("%d cards, %v", len(cards), err)
				}
			case "record":
				r, err := platform.OpenBookRecord(b64(t, c.KRec), b64(t, c.Record), binding)
				if err != nil {
					t.Fatal(err)
				}
				if text, err := platform.EncodeBookRecord(r); err != nil || !bytes.Equal(text, specPad(c.Canonical)) {
					t.Fatalf("the record is not the canonical one: %v", err)
				}
			case "write-chunk":
				cards, err := platform.DecodeBookChunk(specPad(c.Text))
				if err != nil {
					t.Fatal(err)
				}
				_, err = platform.EncodeBookChunk(cards)
				_, pub, feed := testBook(t)
				_, sealErr := platform.SealSnapshot(pub, feed, platform.SnapshotBinding{Sub: bookSub, BookID: bookIDOne, SourceID: bookSrcA, Seq: 1}, cards)
				if outcome(t, err, c.Error) || outcome(t, sealErr, c.Error) {
					t.Fatal("a write-chunk case with no error")
				}
			case "write-record":
				if _, err := platform.EncodeBookRecord(record(t, c.Text)); outcome(t, err, c.Error) {
					t.Fatal("a write-record case with no error")
				}
			case "record-text":
				r, err := platform.DecodeBookRecord(specPad(c.Text))
				if !outcome(t, err, c.Error) {
					return
				}
				if text, err := platform.EncodeBookRecord(r); err != nil || !bytes.Equal(text, specPad(c.Text)) {
					t.Fatalf("the text written back differs: %v", err)
				}
			case "self-link":
				if platform.IsSelfLink(record(t, c.Text)) != *c.Self {
					t.Fatalf("want %v", *c.Self)
				}
			case "phone":
				got, ok := platform.NormalizeBookPhone(*c.Input, c.Country)
				want := ""
				if c.Want != nil {
					want = *c.Want
				}
				if got != want || ok != (c.Want != nil) {
					t.Fatalf("%q, %v; want %q", got, ok, want)
				}
				if again, ok := platform.NormalizeBookPhone(got, ""); c.Want != nil && (!ok || again != got) {
					t.Fatalf("its own output gives %q, %v", again, ok)
				}
			case "email":
				got := platform.NormalizeBookEmail(*c.Input)
				if got != *c.Want || platform.NormalizeBookEmail(got) != got {
					t.Fatalf("%q", got)
				}
			default:
				t.Fatalf("op %q is not handled", c.Op)
			}
		})
	}
}

// FuzzNormalizeBookPhone: no text panics, and an answer is an E.164 number
// that a card takes and that gives itself again.
func FuzzNormalizeBookPhone(f *testing.F) {
	for _, s := range []string{"+1 (202) 555-0123", "(11) 98888-7777", "+55 (0)11 3333-4444", "0 21 11 98888-7777", "+", "(0)", "\xff"} {
		f.Add(s, "BR")
		f.Add(s, "")
	}
	f.Fuzz(func(t *testing.T, text, country string) {
		got, ok := platform.NormalizeBookPhone(text, country)
		if !ok {
			if got != "" {
				t.Fatal("no answer, and a number")
			}
			return
		}
		if again, ok := platform.NormalizeBookPhone(got, ""); !ok || again != got {
			t.Fatalf("%q gives %q, %v", got, again, ok)
		}
		if _, err := platform.EncodeBookChunk([]platform.BookCard{{ID: "x", Phones: []platform.BookPhone{{E164: got}}}}); err != nil {
			t.Fatal(err)
		}
	})
}

// A snapshot's repeats are dropped by the reader, not refused, and the cards
// a caller holds are left as they were.
func TestUniqueBookCardsLeavesItsInputAlone(t *testing.T) {
	cards := []platform.BookCard{{ID: "a", Name: "1"}, {ID: "a", Name: "2"}, {ID: "b"}}
	got := platform.UniqueBookCards(cards)
	if len(got) != 2 || got[0].Name != "1" || cards[1].Name != "2" {
		t.Fatalf("%v from %v", got, cards)
	}
	if got := platform.UniqueBookCards(nil); got == nil || len(got) != 0 {
		t.Fatal("no cards give an empty list")
	}
}
