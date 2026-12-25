package platform

import (
	"fmt"
	"slices"
	"strings"
)

// The rules of the address book that need the open book or compare what
// sources wrote (section 11.21, "Reading and naming"): which sources a
// record rests on, a repeated card id, a contact linked to itself, and the
// one spelling a phone and an address are compared in.
//
// The normalizers are in Go because a feeder's server makes a card's e164
// and the page compares it; the matching itself runs in the page alone and
// is TypeScript only (js/src/internal/platform/addressbookmatch.ts).

// BookRecordSources gives the ids of the sources a record's refs are in,
// sorted and without repeats, ready for BookRecordBinding.Sources. sourceIDs
// are the ids of every source of the open book. A record that rests on none
// (the person's own cards, a link of a number to an address) gives an empty
// list.
//
// A ref's In that is no known source is a record's id, which is a UUIDv7. One
// that is neither names a source this book does not hold, so the record would
// outlive what it rests on: it is refused, wrapping ErrAddressBook, as a
// source id outside its spelling is. A record section 11.21 does not allow
// wraps ErrBookPlaintext.
//
// A ref by Mail or by WA names no source, so this gives none for it. When the
// writer took the address or the number from a card in a source, the record
// rests on that source too: BookRecordSourcesFrom.
func BookRecordSources(r BookRecord, sourceIDs []string) ([]string, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(sourceIDs))
	for _, id := range sourceIDs {
		if !ValidSub(id) {
			return nil, fmt.Errorf("%w: a source id is not a lowercase UUID", ErrAddressBook)
		}
		known[id] = true
	}
	out := []string{}
	for _, in := range r.refsIn() {
		switch {
		case known[in]:
			out = append(out, in)
		case !validUUIDv7(in):
			return nil, fmt.Errorf("%w: a ref in a source the open book does not hold", ErrAddressBook)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// BookRecordSourcesFrom is BookRecordSources for a record with a ref by Mail
// or by WA that the writer took from a card in a source: from are the ids of
// the sources it took them from, in any order. It gives the union of both
// lists, sorted and without repeats, ready for BookRecordBinding.Sources. A
// writer must use it for every such record: a record that did not name the
// source would keep the address after the person switched the source off.
// With no from it is BookRecordSources, right for a number or an address the
// writer had by itself.
//
// Each of from must be a source of the open book, and never a record's id:
// anything else is refused, wrapping ErrAddressBook, and so are a from for a
// record with no ref by Mail or by WA, which nothing was taken for, and a
// union over MaxRecordSources.
func BookRecordSourcesFrom(r BookRecord, sourceIDs, from []string) ([]string, error) {
	out, err := BookRecordSources(r, sourceIDs)
	if err != nil {
		return nil, err
	}
	if len(from) > 0 && !r.refsNoSource() {
		return nil, fmt.Errorf("%w: a source for a record with no ref by an address or a number", ErrAddressBook)
	}
	for _, id := range from {
		// BookRecordSources checked every id of sourceIDs.
		if !slices.Contains(sourceIDs, id) {
			return nil, fmt.Errorf("%w: an address or a number from a source the open book does not hold", ErrAddressBook)
		}
		out = append(out, id)
	}
	slices.Sort(out)
	if out = slices.Compact(out); len(out) > MaxRecordSources {
		return nil, fmt.Errorf("%w: a record on %d sources", ErrAddressBook, len(out))
	}
	return out, nil
}

// refsNoSource says whether a record has a ref by Mail or by WA, which names
// no source.
func (r BookRecord) refsNoSource() bool {
	for _, ref := range []CardRef{r.A, r.B, r.Of} {
		if ref.Mail != "" || ref.WA != "" {
			return true
		}
	}
	return false
}

// refsIn lists the In of each of a record's refs to a card.
func (r BookRecord) refsIn() []string {
	var out []string
	for _, ref := range []CardRef{r.A, r.B, r.Of} {
		if ref.In != "" {
			out = append(out, ref.In)
		}
	}
	return out
}

// checkSources refuses, for a writer, a record with a ref in a source its
// binding does not name. An In that is a UUIDv7 may be a record's id, which
// this cannot tell from a source's: BookRecordSources can. Nor can it tell
// that a ref by Mail or by WA was taken from a source: only the writer knows.
func (r BookRecord) checkSources(sources []string) error {
	for _, in := range r.refsIn() {
		if !validUUIDv7(in) && !slices.Contains(sources, in) {
			return fmt.Errorf("%w: a record with a ref in a source it does not name", ErrAddressBook)
		}
	}
	return nil
}

// UniqueBookCards keeps the first card of each id, in order: a reader's rule
// for a source, or a record, that repeats one. OpenSnapshot, over all the
// chunks, and OpenBookRecord apply it already.
func UniqueBookCards(cards []BookCard) []BookCard {
	seen := make(map[string]bool, len(cards))
	out := make([]BookCard, 0, len(cards))
	for _, c := range cards {
		if !seen[c.ID] {
			seen[c.ID] = true
			out = append(out, c)
		}
	}
	return out
}

// checkUniqueCards is the writer's side of that rule.
func checkUniqueCards(cards []BookCard) error {
	seen := make(map[string]bool, len(cards))
	for _, c := range cards {
		if seen[c.ID] {
			return refuseText("a card id repeated")
		}
		seen[c.ID] = true
	}
	return nil
}

// IsSelfLink reports whether a record links a contact to itself, or keeps it
// apart from itself. A reader ignores such a record.
func IsSelfLink(r BookRecord) bool {
	return (r.Kind == BookRecordSame || r.Kind == BookRecordDifferent) && r.A == r.B
}

// NormalizeBookEmail gives an address as the book compares it and as a ref's
// mail holds it: without ASCII spaces, tabs and line breaks at both ends,
// and with ASCII letters in lower case. Nothing else changes, so a dot or a
// "+tag" stays and so does a letter outside ASCII, whose case mapping the two
// languages do not agree on. It does not say whether the text is an address.
func NormalizeBookEmail(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, strings.Trim(s, " \t\r\n"))
}

// isPhoneSeparator reports whether r is a character people and phones write
// between a number's digits: spaces, dashes, dots, brackets, and the
// invisible direction marks a phone's own address book adds. A slash is not
// one: "3222-1234/35" is two numbers.
func isPhoneSeparator(r rune) bool {
	switch r {
	case ' ', '\t', '-', '.', '(', ')',
		0x00a0, 0x2007, 0x2009, 0x200a, 0x202f, // spaces
		0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2212, // dashes
		0x200b, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x2060, 0xfeff: // invisible
		return true
	}
	return false
}

// NormalizeBookPhone gives a phone in E.164, or false when the text does not
// say one number for certain; the card then keeps it as Raw.
//
//   - A text starting with '+' is international: 7 to 15 digits, the first
//     not 0. After +55 the trunk 0 of a Brazilian number is dropped.
//   - Any other text needs country, the ISO 3166-1 code of the country it was
//     written in. Only "BR" has rules here: an area code and 8 or 9 digits,
//     alone or after 55, 0, or 0 and a carrier's two digits. Without an area
//     code, or for another country, there is no answer: a caller that knows
//     better gives the e164 itself.
//   - One "(0)" is dropped where a trunk 0 stands: after the 1 to 3 digits of
//     a country code, or first in a national text. Anywhere else, or twice,
//     it means no answer.
//   - Separators are ignored (isPhoneSeparator). Any other character, such as
//     an extension's letters, a pause or a second number, means no answer.
func NormalizeBookPhone(text, country string) (string, bool) {
	if len(text) > MaxCardAddressLen {
		return "", false
	}
	before, after, trunk := strings.Cut(text, "(0)")
	head, international, ok := phoneDigits(before, true)
	if !ok {
		return "", false
	}
	tail, _, ok := phoneDigits(after, false)
	if !ok || strings.Contains(after, "(0)") {
		return "", false
	}
	d := head + tail
	if international {
		if trunk && (len(head) < 1 || len(head) > 3) {
			return "", false
		}
		if n, ok := strings.CutPrefix(d, "550"); ok {
			if !brazilianNumber(n) {
				return "", false
			}
			d = "55" + n
		}
		if len(d) < 7 || len(d) > 15 || d[0] == '0' {
			return "", false
		}
		return "+" + d, true
	}
	if country != "BR" || trunk && head != "" && head != "55" {
		return "", false
	}
	switch {
	case (len(d) == 12 || len(d) == 13) && d[:2] == "55":
		d = d[2:]
	case (len(d) == 11 || len(d) == 12) && d[0] == '0':
		d = d[1:]
	case (len(d) == 13 || len(d) == 14) && d[0] == '0' && d[1] != '0':
		d = d[3:]
	}
	if !brazilianNumber(d) {
		return "", false
	}
	return "+55" + d, true
}

// phoneDigits gives the digits of a part of a phone's text, and whether a
// '+' stands before them, which only the first part may have. ok is false for
// any other character that is no separator.
func phoneDigits(text string, first bool) (digits string, plus, ok bool) {
	var b []byte
	for _, r := range text {
		switch {
		case '0' <= r && r <= '9':
			b = append(b, byte(r))
		case r == '+' && first && !plus && len(b) == 0:
			plus = true
		case !isPhoneSeparator(r):
			return "", false, false
		}
	}
	return string(b), plus, true
}

// brazilianNumber reports whether d is an area code and a number: 9 digits
// starting with 9, or 8 starting with 2 to 9.
func brazilianNumber(d string) bool {
	switch {
	case len(d) != 10 && len(d) != 11, d[0] == '0', d[1] == '0':
		return false
	case len(d) == 11:
		return d[2] == '9'
	}
	return d[2] >= '2'
}
