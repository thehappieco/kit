package platform_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/thehappieco/kit/profiles/platform"
)

// bookSourcesCase is a case of sources.json (kit v0.14.0). Its one op,
// sources-from, is BookRecordSourcesFrom of the record in text, with the open
// book's source_ids and the sources the writer took each address or number
// from.
type bookSourcesCase struct {
	Name      string   `json:"name"`
	Op        string   `json:"op"`
	Text      string   `json:"text"`
	SourceIDs []string `json:"source_ids,omitempty"`
	From      []string `json:"from,omitempty"`
	Sources   []string `json:"sources,omitempty"`
	Error     string   `json:"error,omitempty"`
}

type bookSourcesFile struct {
	Format  string            `json:"format"`
	Version int               `json:"version"`
	Kind    string            `json:"kind"`
	Cases   []bookSourcesCase `json:"cases"`
}

func generateBookSources() bookSourcesFile {
	f := bookSourcesFile{Format: bookFormat, Version: 1, Kind: "address-book-sources"}
	in := bookCardRef
	link := func(kind, a, b string) string { return recordText("wappie", kind, `"a":`+a+`,"b":`+b) }
	edit := func(of string) string { return recordText("mailie", "edit", `"of":`+of+`,"name":"Ana","company":""`) }
	const (
		number, address = `{"wa":"+12025550123"}`, `{"mail":"ana@example.com"}`
		sourceV7        = "01a3c0e5-0100-7abc-8def-0102030405a6"
	)
	open := []string{bookSrcC, bookSrcA, bookSrcB}
	many := make([]string, platform.MaxRecordSources+1)
	for i := range many {
		many[i] = fmt.Sprintf("5b0e7c21-4d3f-4a6b-8c9d-0e1f2a3b4c%02x", i)
	}
	list := func(ids ...string) []string { return ids }
	good := func(name, text string, open, from, want []string) {
		f.Cases = append(f.Cases, bookSourcesCase{Name: name, Op: "sources-from", Text: text, SourceIDs: open, From: from, Sources: want})
	}
	good("a number linked to an address taken from a source", link("same", number, address), open, list(bookSrcA), list(bookSrcA))
	good("a number and an address, each from a source of its own, given sorted", link("same", number, address), open, list(bookSrcC, bookSrcA), list(bookSrcA, bookSrcC))
	good("a card in a source, and an address from another", link("same", in(bookSrcB, "x"), address), open, list(bookSrcA), list(bookSrcA, bookSrcB))
	good("an address from the source the other card is in", link("different", in(bookSrcA, "x"), address), open, list(bookSrcA), list(bookSrcA))
	good("one of the person's own cards, and a number from a source", link("same", in(bookRecOne, "x"), number), open, list(bookSrcB), list(bookSrcB))
	good("a correction of an address found in two sources", edit(address), open, list(bookSrcB, bookSrcA), list(bookSrcA, bookSrcB))
	good("a source given twice", edit(address), open, list(bookSrcA, bookSrcA), list(bookSrcA))
	good("a source whose id is a UUIDv7", edit(number), list(sourceV7), list(sourceV7), list(sourceV7))
	good("16 sources, the most", edit(address), many[:16], many[:16], many[:16])
	good("a number and an address the writer had by itself", link("same", number, address), open, nil, nil)
	good("a card in a source, and a number the writer had by itself", link("same", in(bookSrcA, "x"), number), open, nil, list(bookSrcA))
	good("the person's own cards", recordText("mailie", "cards", `"cards":[`+bookCardBare+`]`), open, nil, nil)

	bad := func(name, text string, open, from []string) {
		f.Cases = append(f.Cases, bookSourcesCase{Name: name, Op: "sources-from", Text: text, SourceIDs: open, From: from, Error: bookRefused})
	}
	bad("an address from a source the book does not hold", edit(address), list(bookSrcA), list(bookSrcB))
	bad("an address from a source, in a book with none", edit(address), nil, list(bookSrcA))
	bad("an address from one of the person's records", edit(address), open, list(bookRecOne))
	bad("an address from a source written in upper case", edit(address), open, list(strings.ToUpper(bookSrcA)))
	bad("an address from an empty id", edit(address), open, list(""))
	bad("one source of the book, and one it does not hold", link("same", number, address), list(bookSrcA, bookSrcB), list(bookSrcA, bookSrcC))
	bad("a source for a link of two cards", link("same", in(bookSrcA, "x"), in(bookSrcB, "x")), open, list(bookSrcC))
	bad("a source for the person's own cards", recordText("mailie", "cards", `"cards":[`+bookCardBare+`]`), open, list(bookSrcA))
	bad("a card in a source the book does not hold, and an address from one it does", link("same", in(bookSrcB, "x"), address), list(bookSrcA), list(bookSrcA))
	bad("a source of the book in upper case", edit(address), list(bookSrcA, strings.ToUpper(bookSrcB)), list(bookSrcA))
	bad("17 sources", edit(address), many, many)
	return f
}

func TestEveryAddressBookSourcesVectorHolds(t *testing.T) {
	var f bookSourcesFile
	readBookVectors(t, "sources.json", &f)
	if f.Format != bookFormat || f.Version != 1 || f.Kind != "address-book-sources" {
		t.Fatalf("header %q %d %q", f.Format, f.Version, f.Kind)
	}
	runBookSources(t, f)
}

// The cases hold as the generator builds them, so a rule is tried before the
// file that pins it is written.
func TestTheBuiltAddressBookSourcesCasesHold(t *testing.T) { runBookSources(t, generateBookSources()) }

func runBookSources(t *testing.T, f bookSourcesFile) {
	t.Helper()
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if c.Op != "sources-from" {
				t.Fatalf("op %q", c.Op)
			}
			r, err := platform.DecodeBookRecord(specPad(c.Text))
			if err != nil {
				t.Fatal(err)
			}
			open, from := slices.Clone(c.SourceIDs), slices.Clone(c.From)
			got, err := platform.BookRecordSourcesFrom(r, open, from)
			if !slices.Equal(open, c.SourceIDs) || !slices.Equal(from, c.From) {
				t.Error("the caller's lists changed")
			}
			if !outcome(t, err, c.Error) {
				if got != nil {
					t.Fatalf("a refusal gave %v", got)
				}
				return
			}
			if got == nil || !slices.Equal(got, c.Sources) {
				t.Fatalf("sources %v", got)
			}
			// What it gives is what a record is sealed under.
			if _, err := platform.BookRecordAAD(platform.BookRecordBinding{Sub: bookSub, BookID: bookIDOne, RecordID: bookRecOne, Version: 1, Sources: got}); err != nil {
				t.Fatal(err)
			}
			// With nothing taken from a source it is BookRecordSources.
			plain, err := platform.BookRecordSources(r, open)
			if err != nil || len(c.From) == 0 && !slices.Equal(plain, got) {
				t.Fatalf("BookRecordSources gives %v, %v", plain, err)
			}
		})
	}
}
