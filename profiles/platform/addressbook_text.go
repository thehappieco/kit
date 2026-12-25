package platform

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"unicode/utf8"

	"github.com/thehappieco/kit/jcs"
)

// The plaintext of the address book (section 11.21): what is inside a
// snapshot chunk and inside a record.
//
//	chunk   {"v":1,"cards":[card,...]}
//	card    {"id":string,"name":string,"given":string,"family":string,
//	         "phones":[phone,...],"emails":[string,...],"company":string}
//	phone   {"e164":"+..."} or {"raw":string}
//	record  {"v":1,"app":"mailie"|"wappie","kind":kind,...}
//	  "cards"               "cards":[card,...]
//	  "same", "different"   "a":ref,"b":ref
//	  "edit"                "of":ref,"name":string,"company":string
//	ref     {"in":source_id or record_id,"id":card id}, {"wa":"+..."} or {"mail":string}
//
// Strict JSON in UTF-8: every member shown is present, exactly once and
// under exactly that name, and no other is; every string is well-formed
// Unicode within its bound. The text starts with '{', ends with '}' and is
// followed by ASCII spaces alone, up to the next multiple of 16 KiB (none
// when it is one already), at most 512 KiB in all. A writer writes the
// members in the order above without spaces and with the escapes of section
// 10, so Go and TypeScript write the same bytes; a reader takes any order,
// any JSON escape and JSON's white space between tokens.
//
// Every refusal wraps ErrBookPlaintext and never repeats what was there.

const (
	// BookStep is the step every plaintext is padded to.
	BookStep = 16 << 10
	// MaxBookPlaintext is the length of the largest plaintext, padding
	// included.
	MaxBookPlaintext = 512 << 10
	// MaxCardIDLen bounds a card's id, in UTF-8 bytes; it has at least one.
	MaxCardIDLen = 1024
	// MaxCardTextLen bounds a name, given name, family name or company, in
	// UTF-8 bytes; each may be empty.
	MaxCardTextLen = 4096
	// MaxCardAddressLen bounds an email address and a raw phone, in UTF-8
	// bytes; each has at least one.
	MaxCardAddressLen = 1024
	// MaxCardEntries bounds a card's phones, and its emails.
	MaxCardEntries = 500

	bookTextVersion = 1
)

// The apps that write records.
const (
	BookAppMailie = "mailie"
	BookAppWappie = "wappie"
)

// The kinds of a record.
const (
	// BookRecordCards holds the person's own cards, or part of an imported
	// file.
	BookRecordCards = "cards"
	// BookRecordSame is a confirmed link between two contacts.
	BookRecordSame = "same"
	// BookRecordDifferent says two contacts are never to be joined, or
	// suggested. It wins over BookRecordSame for the same pair.
	BookRecordDifferent = "different"
	// BookRecordEdit corrects a contact's name and company.
	BookRecordEdit = "edit"
)

// BookCard is one contact as its source gives it.
type BookCard struct {
	// ID is its source's own: Google's resourceName, Microsoft's contact id,
	// CardDAV's UID, a random UUID for an own or imported card. It may change,
	// so a record names a card by it only when the card has no address or
	// number that no other card of the book has (SPEC section 11.21).
	ID      string
	Name    string
	Given   string
	Family  string
	Phones  []BookPhone
	Emails  []string
	Company string
}

// BookPhone is one phone of a card, exactly one of its two members set: E164,
// '+' and 2 to 15 digits, the first not 0, or Raw, the source's own text,
// when no country is known.
type BookPhone struct {
	E164 string
	Raw  string
}

// CardRef names a contact inside a record: a card by the source or record it
// is in (In and ID), a WhatsApp number (WA, spelled as BookPhone.E164), or an
// email address (Mail, as NormalizeBookEmail gives it). Exactly one of the
// three is set. A ref to a card that
// is not found is ignored.
type CardRef struct {
	In   string
	ID   string
	WA   string
	Mail string
}

// BookRecord is what a record holds. Kind says which of the other members
// are its own; a member of another kind must be empty.
type BookRecord struct {
	App  string // the app that wrote it: BookAppMailie or BookAppWappie
	Kind string
	// Cards, for BookRecordCards.
	Cards []BookCard
	// A and B, for BookRecordSame and BookRecordDifferent.
	A, B CardRef
	// Of, Name and Company, for BookRecordEdit.
	Of      CardRef
	Name    string
	Company string
}

var bookE164 = regexp.MustCompile(`^\+[1-9][0-9]{1,14}$`)

// bookText reports whether s is well-formed Unicode of min to max UTF-8
// bytes.
func bookText(s string, min, max int) bool {
	return len(s) >= min && len(s) <= max && utf8.ValidString(s)
}

// paddedLen reports whether n is the length of a plaintext.
func paddedLen(n int) bool { return n >= BookStep && n <= MaxBookPlaintext && n%BookStep == 0 }

func refuseText(why string) error { return fmt.Errorf("%w: %s", ErrBookPlaintext, why) }

func (c BookCard) check() error {
	if !bookText(c.ID, 1, MaxCardIDLen) {
		return refuseText("a card's id")
	}
	for _, s := range []string{c.Name, c.Given, c.Family, c.Company} {
		if !bookText(s, 0, MaxCardTextLen) {
			return refuseText("a card's name or company")
		}
	}
	if len(c.Phones) > MaxCardEntries || len(c.Emails) > MaxCardEntries {
		return refuseText("a card's number of phones or emails")
	}
	for _, p := range c.Phones {
		if (p.E164 == "") == (p.Raw == "") {
			return refuseText("a phone is e164 or raw")
		}
		if p.E164 != "" && !bookE164.MatchString(p.E164) || p.Raw != "" && !bookText(p.Raw, 1, MaxCardAddressLen) {
			return refuseText("a card's phone")
		}
	}
	for _, e := range c.Emails {
		if !bookText(e, 1, MaxCardAddressLen) {
			return refuseText("a card's email")
		}
	}
	return nil
}

func (r CardRef) check() error {
	card := r.In != "" || r.ID != ""
	n := 0
	for _, set := range []bool{card, r.WA != "", r.Mail != ""} {
		if set {
			n++
		}
	}
	switch {
	case n != 1:
		return refuseText("a ref names a card, a number or an address")
	case card && (!ValidSub(r.In) || !bookText(r.ID, 1, MaxCardIDLen)):
		return refuseText("a ref's card")
	case r.WA != "" && !bookE164.MatchString(r.WA):
		return refuseText("a ref's number")
	case r.Mail != "" && (!bookText(r.Mail, 1, MaxCardAddressLen) || NormalizeBookEmail(r.Mail) != r.Mail):
		return refuseText("a ref's address")
	}
	return nil
}

func (r BookRecord) check() error {
	if r.App != BookAppMailie && r.App != BookAppWappie {
		return refuseText("a record's app")
	}
	none := CardRef{}
	pair := r.A != none || r.B != none
	edit := r.Of != none || r.Name != "" || r.Company != ""
	switch r.Kind {
	case BookRecordCards:
		if pair || edit {
			return refuseText("a member of another kind")
		}
		return nil // appendCard and readCard check each card
	case BookRecordSame, BookRecordDifferent:
		if len(r.Cards) > 0 || edit {
			return refuseText("a member of another kind")
		}
		if err := r.A.check(); err != nil {
			return err
		}
		return r.B.check()
	case BookRecordEdit:
		if len(r.Cards) > 0 || pair {
			return refuseText("a member of another kind")
		}
		if !bookText(r.Name, 0, MaxCardTextLen) || !bookText(r.Company, 0, MaxCardTextLen) {
			return refuseText("an edit's name or company")
		}
		return r.Of.check()
	}
	return refuseText("a record's kind")
}

// EncodeBookChunk writes the plaintext of one snapshot chunk, padded. It
// refuses a card outside its bounds, a card id repeated and cards that do not fit in 512 KiB:
// SealSnapshot packs a whole source into as many chunks as it needs.
func EncodeBookChunk(cards []BookCard) ([]byte, error) {
	if err := checkUniqueCards(cards); err != nil {
		return nil, err
	}
	list, err := appendCards(nil, cards)
	if err != nil {
		return nil, err
	}
	return padBook(append(append([]byte(chunkHead), list...), chunkTail...))
}

const (
	chunkHead = `{"v":1,"cards":[`
	chunkTail = `]}`
)

// newBookText gives the buffer a chunk's plaintext is written in, allocated
// whole, so that growing it leaves no copy behind. A test replaces it to see
// what is left there.
var newBookText = func() []byte { return make([]byte, 0, MaxBookPlaintext) }

// packCards writes the plaintexts of a whole source: as many cards in each
// chunk as fit, in order. On an error it returns the chunks it had finished,
// for the caller to clear, and clears the one it was writing.
func packCards(cards []BookCard) (out [][]byte, err error) {
	if err := checkUniqueCards(cards); err != nil {
		return nil, err
	}
	fresh := func() []byte { return append(newBookText(), chunkHead...) }
	text := fresh()
	defer func() {
		if err != nil {
			clear(text)
		}
	}()
	flush := func() error {
		padded, err := padBook(append(text, chunkTail...))
		if err == nil {
			out = append(out, padded)
		}
		return err
	}
	first := true
	for _, c := range cards {
		card, err := appendCard(nil, c)
		if err != nil {
			return out, err
		}
		if len(chunkHead)+len(card)+len(chunkTail) > MaxBookPlaintext {
			clear(card)
			return out, refuseText("a card over 512 KiB")
		}
		if !first && len(text)+1+len(card)+len(chunkTail) > MaxBookPlaintext {
			if err := flush(); err != nil {
				return out, err
			}
			text, first = fresh(), true
		}
		if !first {
			text = append(text, ',')
		}
		text, first = append(text, card...), false
		clear(card)
	}
	err = flush()
	return out, err
}

// EncodeBookRecord writes the plaintext of a record, padded. It refuses a
// record outside its bounds, one with a member of another kind, one that
// repeats a card id, and one over 512 KiB: an imported file is a few records
// of many cards.
func EncodeBookRecord(r BookRecord) ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	if err := checkUniqueCards(r.Cards); err != nil {
		return nil, err
	}
	b := []byte(`{"v":1,"app":`)
	b = appendText(b, r.App)
	b = append(b, `,"kind":`...)
	b = appendText(b, r.Kind)
	switch r.Kind {
	case BookRecordCards:
		b = append(b, `,"cards":[`...)
		var err error
		if b, err = appendCards(b, r.Cards); err != nil {
			return nil, err
		}
		b = append(b, ']')
	case BookRecordEdit:
		b = append(b, `,"of":`...)
		b = appendRef(b, r.Of)
		b = append(b, `,"name":`...)
		b = appendText(b, r.Name)
		b = append(b, `,"company":`...)
		b = appendText(b, r.Company)
	default:
		b = append(b, `,"a":`...)
		b = appendRef(b, r.A)
		b = append(b, `,"b":`...)
		b = appendRef(b, r.B)
	}
	return padBook(append(b, '}'))
}

// padBook pads a text with spaces to the next multiple of BookStep.
func padBook(text []byte) ([]byte, error) {
	if len(text) > MaxBookPlaintext {
		return nil, refuseText("over 512 KiB")
	}
	if over := len(text) % BookStep; over != 0 {
		text = append(text, bytes.Repeat([]byte{' '}, BookStep-over)...)
	}
	return text, nil
}

// appendText writes a string as section 10 does. Every caller has checked
// that it is well-formed, which is all jcs refuses of a string.
func appendText(b []byte, s string) []byte {
	text, _ := jcs.Marshal(s)
	return append(b, text...)
}

func appendCards(b []byte, cards []BookCard) ([]byte, error) {
	for i, c := range cards {
		if i > 0 {
			b = append(b, ',')
		}
		var err error
		if b, err = appendCard(b, c); err != nil {
			return nil, err
		}
	}
	return b, nil
}

func appendCard(b []byte, c BookCard) ([]byte, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	b = append(b, `{"id":`...)
	b = appendText(b, c.ID)
	b = append(b, `,"name":`...)
	b = appendText(b, c.Name)
	b = append(b, `,"given":`...)
	b = appendText(b, c.Given)
	b = append(b, `,"family":`...)
	b = appendText(b, c.Family)
	b = append(b, `,"phones":[`...)
	for i, p := range c.Phones {
		if i > 0 {
			b = append(b, ',')
		}
		if p.E164 != "" {
			b = append(b, `{"e164":`...)
			b = appendText(b, p.E164)
		} else {
			b = append(b, `{"raw":`...)
			b = appendText(b, p.Raw)
		}
		b = append(b, '}')
	}
	b = append(b, `],"emails":[`...)
	for i, e := range c.Emails {
		if i > 0 {
			b = append(b, ',')
		}
		b = appendText(b, e)
	}
	b = append(b, `],"company":`...)
	b = appendText(b, c.Company)
	return append(b, '}'), nil
}

func appendRef(b []byte, r CardRef) []byte {
	switch {
	case r.WA != "":
		b = append(b, `{"wa":`...)
		b = appendText(b, r.WA)
	case r.Mail != "":
		b = append(b, `{"mail":`...)
		b = appendText(b, r.Mail)
	default:
		b = append(b, `{"in":`...)
		b = appendText(b, r.In)
		b = append(b, `,"id":`...)
		b = appendText(b, r.ID)
	}
	return append(b, '}')
}

// DecodeBookChunk reads the plaintext of one snapshot chunk, padding
// included, and returns its cards as they are written, an empty list for an
// empty source. A card id repeated is the reader's to drop
// (UniqueBookCards), as OpenSnapshot does over the whole source.
func DecodeBookChunk(plaintext []byte) ([]BookCard, error) {
	text, err := unpadBook(plaintext)
	if err != nil {
		return nil, err
	}
	m, err := readBookObject(text, "v", "cards")
	if err != nil {
		return nil, err
	}
	if err := readBookVersion(m["v"]); err != nil {
		return nil, err
	}
	return readCards(m["cards"])
}

// DecodeBookRecord reads the plaintext of a record, padding included, as it
// is written: OpenBookRecord drops a card id repeated.
func DecodeBookRecord(plaintext []byte) (BookRecord, error) {
	r, err := decodeBookRecord(plaintext)
	if err != nil {
		return BookRecord{}, err
	}
	return r, nil
}

func decodeBookRecord(plaintext []byte) (r BookRecord, err error) {
	text, err := unpadBook(plaintext)
	if err != nil {
		return r, err
	}
	// Every member any kind has, first, to learn the kind; then exactly the
	// kind's own.
	m, err := readMembers(text, "v", "app", "kind", "cards", "a", "b", "of", "name", "company")
	if err != nil {
		return r, refuseText(err.Error())
	}
	if err := readBookVersion(m["v"]); err != nil {
		return r, err
	}
	if r.Kind, err = readBookString(m["kind"]); err != nil {
		return r, err
	}
	own := map[string][]string{
		BookRecordCards:     {"cards"},
		BookRecordSame:      {"a", "b"},
		BookRecordDifferent: {"a", "b"},
		BookRecordEdit:      {"of", "name", "company"},
	}[r.Kind]
	if own == nil {
		return r, refuseText("a record's kind")
	}
	if len(m) != 3+len(own) {
		return r, refuseText("a member missing, or of another kind")
	}
	for _, name := range append([]string{"app"}, own...) {
		raw, ok := m[name]
		if !ok {
			return r, refuseText("a member missing")
		}
		switch name {
		case "app":
			r.App, err = readBookString(raw)
		case "cards":
			r.Cards, err = readCards(raw)
		case "a":
			r.A, err = readRef(raw)
		case "b":
			r.B, err = readRef(raw)
		case "of":
			r.Of, err = readRef(raw)
		case "name":
			r.Name, err = readBookString(raw)
		case "company":
			r.Company, err = readBookString(raw)
		}
		if err != nil {
			return r, err
		}
	}
	return r, r.check()
}

// unpadBook checks a plaintext's length, padding and encoding and returns
// its JSON text, which is one well-formed JSON value starting with '{'.
func unpadBook(plaintext []byte) ([]byte, error) {
	if !paddedLen(len(plaintext)) {
		return nil, refuseText("a length that is not a 16 KiB step up to 512 KiB")
	}
	text := bytes.TrimRight(plaintext, " ")
	if len(plaintext)-len(text) >= BookStep {
		return nil, refuseText("padded past the next 16 KiB step")
	}
	if len(text) == 0 || text[0] != '{' || text[len(text)-1] != '}' {
		return nil, refuseText("not one JSON object and spaces")
	}
	// encoding/json reads ill-formed UTF-8 and lone surrogates as U+FFFD,
	// which would turn two card ids into one.
	if !utf8.Valid(text) || !json.Valid(text) || loneSurrogateEscape(text) {
		return nil, refuseText("not well-formed JSON")
	}
	return text, nil
}

// loneSurrogateEscape reports whether well-formed JSON text holds a \u escape
// of a surrogate that is not half of an escaped pair. A backslash stands only
// inside a string there, and always starts an escape.
func loneSurrogateEscape(text []byte) bool {
	unit := func(i int) (u uint16, ok bool) {
		if i+6 > len(text) || text[i] != '\\' || text[i+1] != 'u' {
			return 0, false
		}
		for _, c := range text[i+2 : i+6] {
			switch {
			case '0' <= c && c <= '9':
				c -= '0'
			case 'a' <= c && c <= 'f':
				c -= 'a' - 10
			default:
				c -= 'A' - 10
			}
			u = u<<4 | uint16(c)
		}
		return u, true
	}
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' {
			continue
		}
		u, ok := unit(i)
		switch {
		case !ok:
			i++ // a two-character escape
		case u < 0xd800 || u > 0xdfff:
			i += 5
		default:
			low, ok := unit(i + 6)
			if u > 0xdbff || !ok || low < 0xdc00 || low > 0xdfff {
				return true
			}
			i += 11
		}
	}
	return false
}

func readBookObject(raw []byte, names ...string) (map[string]json.RawMessage, error) {
	m, err := readObject(raw, names...)
	if err != nil {
		// The reader's errors say what kind of defect, never the input.
		return nil, refuseText(err.Error())
	}
	return m, nil
}

func readBookVersion(raw json.RawMessage) error {
	if v, err := jsonInt(raw); err != nil || v != bookTextVersion {
		return refuseText("an unknown version")
	}
	return nil
}

func readBookString(raw json.RawMessage) (string, error) {
	s, err := jsonString(raw)
	if err != nil {
		return "", refuseText(errType.Error())
	}
	return s, nil
}

func readBookArray(raw json.RawMessage) ([]json.RawMessage, error) {
	a, err := jsonArray(raw)
	if err != nil {
		return nil, refuseText(errType.Error())
	}
	return a, nil
}

func readCards(raw json.RawMessage) ([]BookCard, error) {
	list, err := readBookArray(raw)
	if err != nil {
		return nil, err
	}
	cards := make([]BookCard, 0, len(list))
	for _, item := range list {
		c, err := readCard(item)
		if err != nil {
			return nil, err
		}
		cards = append(cards, c)
	}
	return cards, nil
}

func readCard(raw json.RawMessage) (c BookCard, err error) {
	m, err := readBookObject(raw, "id", "name", "given", "family", "phones", "emails", "company")
	if err != nil {
		return c, err
	}
	for _, f := range []struct {
		name string
		dst  *string
	}{{"id", &c.ID}, {"name", &c.Name}, {"given", &c.Given}, {"family", &c.Family}, {"company", &c.Company}} {
		if *f.dst, err = readBookString(m[f.name]); err != nil {
			return c, err
		}
	}
	phones, err := readBookArray(m["phones"])
	if err != nil {
		return c, err
	}
	for _, item := range phones {
		p, err := readPhone(item)
		if err != nil {
			return c, err
		}
		c.Phones = append(c.Phones, p)
	}
	emails, err := readBookArray(m["emails"])
	if err != nil {
		return c, err
	}
	for _, item := range emails {
		e, err := readBookString(item)
		if err != nil {
			return c, err
		}
		c.Emails = append(c.Emails, e)
	}
	return c, c.check()
}

// readPhone reads one phone. An empty member leaves the phone with neither,
// which check refuses.
func readPhone(raw json.RawMessage) (p BookPhone, err error) {
	m, err := readMembers(raw, "e164", "raw")
	if err != nil || len(m) != 1 {
		return p, refuseText("a phone is e164 or raw")
	}
	if v, ok := m["e164"]; ok {
		p.E164, err = readBookString(v)
	} else {
		p.Raw, err = readBookString(m["raw"])
	}
	return p, err
}

// readRef reads one ref. An empty member is refused by check.
func readRef(raw json.RawMessage) (r CardRef, err error) {
	m, err := readMembers(raw, "in", "id", "wa", "mail")
	if err != nil {
		return r, refuseText(err.Error())
	}
	_, in := m["in"]
	_, id := m["id"]
	_, wa := m["wa"]
	_, mail := m["mail"]
	switch {
	case len(m) == 2 && in && id:
		if r.In, err = readBookString(m["in"]); err != nil {
			return r, err
		}
		r.ID, err = readBookString(m["id"])
	case len(m) == 1 && wa:
		r.WA, err = readBookString(m["wa"])
	case len(m) == 1 && mail:
		r.Mail, err = readBookString(m["mail"])
	default:
		err = errors.New("shape")
	}
	if err != nil {
		return r, refuseText("a ref names a card, a number or an address")
	}
	return r, nil
}
