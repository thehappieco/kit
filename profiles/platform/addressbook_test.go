package platform_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/thehappieco/kit/hpke"
	"github.com/thehappieco/kit/internal/forge"
	"github.com/thehappieco/kit/profiles/platform"
	"github.com/thehappieco/kit/vectors"
)

const bookVectorDir = "platform/address-book-v1"

// readBookVectors reads a file strictly: a member its type does not declare
// fails, since a runner that ignored it would test nothing.
func readBookVectors(t testing.TB, name string, into any) {
	t.Helper()
	raw, err := fs.ReadFile(vectors.FS, bookVectorDir+"/"+name)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if dec.More() {
		t.Fatalf("%s: more than one value", name)
	}
}

func TestTheKitWritesTheAddressBookVectorsAgain(t *testing.T) {
	files, err := generateBookVectors()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := fs.ReadDir(vectors.FS, bookVectorDir)
	if err != nil {
		t.Fatal(err)
	}
	// matching.json is written by hand: the matching runs in the page alone
	// (js/test/addressbook-match.spec.ts), so there is no Go to write it.
	if len(entries) != len(files)+1 {
		t.Errorf("%s holds %d files, the generator writes %d and one is written by hand", bookVectorDir, len(entries), len(files))
	}
	for _, f := range files {
		have, err := fs.ReadFile(vectors.FS, bookVectorDir+"/"+f.Name)
		if err != nil || !bytes.Equal(have, f.Data) {
			t.Errorf("%s/%s is missing, or this package writes other bytes: a frozen file never changes, so the package regressed", bookVectorDir, f.Name)
		}
	}
}

// TestWriteTheAddressBookVectors writes, into the directory
// KIT_ADDRESS_BOOK_OUT names, each file of the generator that is not there
// yet, and leaves every file that is: a frozen file never changes, so a new
// case goes into a new file. Without the variable it does nothing.
// KIT_ADDRESS_BOOK_OUT=vectors/platform/address-book-v1, from the
// repository's root, adds a new file; make manifest then records it.
func TestWriteTheAddressBookVectors(t *testing.T) {
	out := os.Getenv("KIT_ADDRESS_BOOK_OUT")
	if out == "" {
		t.Skip("KIT_ADDRESS_BOOK_OUT is not set")
	}
	if !filepath.IsAbs(out) {
		out = filepath.Join("..", "..", out)
	}
	files, err := generateBookVectors()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		path := filepath.Join(out, f.Name)
		if _, err := os.Stat(path); err == nil {
			t.Logf("kept %s", path)
			continue
		}
		if err := os.WriteFile(path, f.Data, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s (%d bytes)", path, len(f.Data))
	}
}

func TestEveryAddressBookKeyVectorHolds(t *testing.T) {
	var f bookKeysFile
	readBookVectors(t, "keys.json", &f)
	if f.Format != bookFormat || f.Version != 1 || f.Kind != "address-book-keys" {
		t.Fatalf("header %q %d %q", f.Format, f.Version, f.Kind)
	}
	for _, c := range f.Cases {
		t.Run(c.Op+"/"+c.Name, func(t *testing.T) {
			grant := platform.BookGrantBinding{Sub: c.Sub, BookID: c.BookID, ProductKeyID: c.ProductKeyID, GrantID: c.GrantID}
			switch c.Op {
			case "keys":
				sk, pub, err := platform.BookKey(b64(t, c.Root), c.Sub, c.BookID)
				if !outcome(t, err, c.Error) {
					return
				}
				same(t, "sk_b", platform.EncodeB64(sk), c.SKB)
				same(t, "pk_b", platform.EncodeB64(pub), c.PKB)
				again, err := platform.BookPublicKey(sk)
				if err != nil || !bytes.Equal(again, pub) {
					t.Fatal("BookPublicKey is not BookKey's public key")
				}
				feed, err := platform.BookFeedKey(sk, c.Sub, c.BookID)
				if err != nil {
					t.Fatal(err)
				}
				same(t, "K_feed", platform.EncodeB64(feed), c.KFeed)
				for _, k := range []struct {
					name   string
					derive func([]byte, string, string) ([]byte, error)
					from   []byte
					want   string
				}{
					{"K_rec", platform.BookRecordsKey, sk, c.KRec},
					{"K_ref", platform.BookRefKey, sk, c.KRef},
					{"K_tag", platform.BookTagKey, feed, c.KTag},
				} {
					got, err := k.derive(k.from, c.Sub, c.BookID)
					if err != nil {
						t.Fatal(err)
					}
					same(t, k.name, platform.EncodeB64(got), k.want)
				}
				// The spec's formulas, written apart from the profile.
				same(t, "sk_b by the spec's formula", platform.EncodeB64(specHKDF(b64(t, c.Root), "book-key", c.Sub, c.BookID)), c.SKB)
				same(t, "K_feed by the spec's formula", platform.EncodeB64(specHKDF(sk, "feed", c.Sub, c.BookID)), c.KFeed)
				same(t, "K_rec by the spec's formula", platform.EncodeB64(specHKDF(sk, "records", c.Sub, c.BookID)), c.KRec)
				same(t, "K_ref by the spec's formula", platform.EncodeB64(specHKDF(sk, "ref", c.Sub, c.BookID)), c.KRef)
				same(t, "K_tag by the spec's formula", platform.EncodeB64(specHKDF(feed, "feed-tag", c.Sub, c.BookID)), c.KTag)
			case "grant":
				sealed, err := platform.SealBookGrant(bytes.NewReader(b64(t, c.Nonce)), b64(t, c.SKP), b64(t, c.SKB), grant)
				if !outcome(t, err, c.Error) {
					return
				}
				same(t, "the grant", platform.EncodeB64(sealed), c.Grant)
				aad, err := platform.BookGrantAAD(grant)
				if err != nil {
					t.Fatal(err)
				}
				same(t, "the AAD", string(aad), c.AAD)
				same(t, "the grant by the spec's formula", platform.EncodeB64(specGCM(b64(t, c.KGrant), b64(t, c.Nonce), c.AAD, b64(t, c.SKB))), c.Grant)
				opened, err := platform.OpenBookGrant(b64(t, c.SKP), b64(t, c.Grant), grant)
				if err != nil {
					t.Fatal(err)
				}
				same(t, "the opened key", platform.EncodeB64(opened), c.SKB)
			case "seal-grant":
				_, err := platform.SealBookGrant(nil, b64(t, c.SKP), b64(t, c.SKB), grant)
				if outcome(t, err, c.Error) {
					t.Fatal("a seal-grant case with no error")
				}
			case "open-grant":
				_, err := platform.OpenBookGrant(b64(t, c.SKP), b64(t, c.Grant), grant)
				if outcome(t, err, c.Error) {
					t.Fatal("an open-grant case with no error")
				}
			case "accept":
				accept, err := platform.FeedAccept(b64(t, c.Challenge), b64(t, c.PKB), b64(t, c.KFeed), c.Sub, c.BookID)
				if !outcome(t, err, c.Error) {
					return
				}
				same(t, "the answer", platform.EncodeB64(accept), c.Accept)
				same(t, "the answer by the spec's formula", platform.EncodeB64(specHMAC(b64(t, c.Challenge), c.Message)), c.Accept)
				if err := platform.CheckFeedAccept(b64(t, c.Challenge), accept, b64(t, c.PKB), b64(t, c.KFeed), c.Sub, c.BookID); err != nil {
					t.Fatal(err)
				}
			case "check-accept":
				err := platform.CheckFeedAccept(b64(t, c.Challenge), b64(t, c.Accept), b64(t, c.PKB), b64(t, c.KFeed), c.Sub, c.BookID)
				if outcome(t, err, c.Error) {
					t.Fatal("a check-accept case with no error")
				}
			default:
				t.Fatalf("op %q is not handled", c.Op)
			}
		})
	}
}

// plaintextOf is a text case's plaintext.
func plaintextOf(t *testing.T, c bookContentsCase) []byte {
	t.Helper()
	if c.TextB64 != "" {
		return specPad(string(b64(t, c.TextB64)))
	}
	if c.Text == nil {
		t.Fatal("no text")
	}
	if c.Pad != nil {
		return append([]byte(*c.Text), bytes.Repeat([]byte{' '}, *c.Pad)...)
	}
	return specPad(*c.Text)
}

// jsonCards reads a chunk's cards with encoding/json, apart from the
// profile's reader.
func jsonCards(t *testing.T, text string) []platform.BookCard {
	t.Helper()
	var v struct {
		Cards []struct {
			ID, Name, Given, Family, Company string
			Phones                           []struct{ E164, Raw string }
			Emails                           []string
		}
	}
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatal(err)
	}
	out := []platform.BookCard{}
	for _, c := range v.Cards {
		card := platform.BookCard{ID: c.ID, Name: c.Name, Given: c.Given, Family: c.Family, Company: c.Company}
		for _, p := range c.Phones {
			card.Phones = append(card.Phones, platform.BookPhone{E164: p.E164, Raw: p.Raw})
		}
		card.Emails = append(card.Emails, c.Emails...)
		out = append(out, card)
	}
	return out
}

func TestEveryAddressBookContentsVectorHolds(t *testing.T) {
	var f bookContentsFile
	readBookVectors(t, "contents.json", &f)
	if f.Format != bookFormat || f.Version != 1 || f.Kind != "address-book-contents" {
		t.Fatalf("header %q %d %q", f.Format, f.Version, f.Kind)
	}
	used := map[string]bool{}
	// blob is a blob of the file, with the case's flip when it is the one
	// flipped.
	blob := func(t *testing.T, name string, flip *int) []byte {
		t.Helper()
		text, ok := f.Blobs[name]
		if !ok {
			t.Fatalf("no blob %q", name)
		}
		used[name] = true
		b := b64(t, text)
		if flip != nil {
			b = flipped(b, *flip)
		}
		return b
	}
	for _, c := range f.Cases {
		t.Run(c.Op+"/"+c.Name, func(t *testing.T) {
			snapshot := platform.SnapshotBinding{Sub: c.Sub, BookID: c.BookID, SourceID: c.SourceID, Seq: c.Seq}
			record := platform.BookRecordBinding{Sub: c.Sub, BookID: c.BookID, RecordID: c.RecordID, Version: c.Version, Sources: c.Sources}
			served := func() platform.Snapshot {
				s := platform.Snapshot{Tag: b64(t, c.Tag)}
				for i, name := range c.Chunks {
					flip := c.Flip
					if i > 0 {
						flip = nil
					}
					s.Chunks = append(s.Chunks, blob(t, name, flip))
				}
				for _, h := range c.Hashes {
					s.Hashes = append(s.Hashes, b64(t, h))
				}
				return s
			}
			canonical := func() string {
				if c.Canonical != "" {
					return c.Canonical
				}
				return *c.Text
			}
			switch c.Op {
			case "chunk-text":
				cards, err := platform.DecodeBookChunk(plaintextOf(t, c))
				if !outcome(t, err, c.Error) {
					return
				}
				if !reflect.DeepEqual(cards, jsonCards(t, canonical())) {
					t.Fatal("the cards are not the text's")
				}
				again, err := platform.EncodeBookChunk(cards)
				if err != nil || !bytes.Equal(again, specPad(canonical())) {
					t.Fatalf("the text written back differs: %v", err)
				}
			case "record-text":
				r, err := platform.DecodeBookRecord(plaintextOf(t, c))
				if !outcome(t, err, c.Error) {
					return
				}
				again, err := platform.EncodeBookRecord(r)
				if err != nil || !bytes.Equal(again, specPad(canonical())) {
					t.Fatalf("the text written back differs: %v", err)
				}
			case "snapshot":
				s := served()
				cards, err := platform.OpenSnapshot(b64(t, c.SKB), snapshot, s)
				if !outcome(t, err, c.Error) {
					return
				}
				pub, err := platform.BookPublicKey(b64(t, c.SKB))
				if err != nil {
					t.Fatal(err)
				}
				want := []platform.BookCard{}
				for i, text := range c.Texts {
					want = append(want, jsonCards(t, text)...)
					aad, err := platform.SnapshotChunkAAD(snapshot, i+1, len(c.Texts))
					if err != nil {
						t.Fatal(err)
					}
					same(t, "a chunk's AAD", string(aad), c.AADs[i])
					again, err := forge.SealBase(pub, b64(t, c.EphPrivs[i]), []byte(platform.SnapshotInfo), aad, specPad(text))
					if err != nil || !bytes.Equal(again, s.Chunks[i]) {
						t.Fatal("a chunk sealed again differs")
					}
					same(t, "a chunk's hash", platform.EncodeB64(sum(s.Chunks[i])), c.Hashes[i])
				}
				if !reflect.DeepEqual(cards, want) {
					t.Fatal("the cards are not the texts'")
				}
				manifest, err := platform.SnapshotManifest(snapshot, s.Hashes)
				if err != nil {
					t.Fatal(err)
				}
				same(t, "the manifest", string(manifest), c.Manifest)
				same(t, "the tag by the spec's formula", platform.EncodeB64(specHMAC(b64(t, c.KTag), c.Manifest)), c.Tag)
				if err := platform.CheckSnapshot(b64(t, c.KTag), snapshot, s); err != nil {
					t.Fatal(err)
				}
			case "open-snapshot":
				cards, err := platform.OpenSnapshot(b64(t, c.SKB), snapshot, served())
				if outcome(t, err, c.Error) || cards != nil {
					t.Fatal("an open-snapshot case with no error, or with cards")
				}
			case "record":
				value, err := platform.DecodeBookRecord(specPad(*c.Text))
				if err != nil {
					t.Fatal(err)
				}
				sealed, err := platform.SealBookRecord(bytes.NewReader(b64(t, c.Nonce)), b64(t, c.KRec), record, value)
				if !outcome(t, err, c.Error) {
					return
				}
				if !bytes.Equal(sealed, blob(t, c.Record, nil)) {
					t.Fatal("the record sealed again differs")
				}
				aad, err := platform.BookRecordAAD(record)
				if err != nil {
					t.Fatal(err)
				}
				same(t, "the AAD", string(aad), c.AAD)
				if !bytes.Equal(sealed, specGCM(b64(t, c.KRec), b64(t, c.Nonce), c.AAD, specPad(*c.Text))) {
					t.Fatal("the record by the spec's formula differs")
				}
				opened, err := platform.OpenBookRecord(b64(t, c.KRec), sealed, record)
				if err != nil || !reflect.DeepEqual(opened, value) {
					t.Fatalf("the record does not open to itself: %v", err)
				}
			case "open-record":
				_, err := platform.OpenBookRecord(b64(t, c.KRec), blob(t, c.Record, c.Flip), record)
				if outcome(t, err, c.Error) {
					t.Fatal("an open-record case with no error")
				}
			case "ref":
				ref, err := platform.BookRef(b64(t, c.KRef), c.In, *c.CardID)
				if !outcome(t, err, c.Error) {
					return
				}
				same(t, "the ref", ref, c.Ref)
				msg := specArray(c.In, platform.EncodeB64(sum([]byte(*c.CardID))))
				same(t, "the ref by the spec's formula", platform.EncodeB64(specHMAC(b64(t, c.KRef), msg)[:16]), c.Ref)
				if !platform.ValidBookRef(ref) {
					t.Fatal("ValidBookRef refuses a ref")
				}
			default:
				t.Fatalf("op %q is not handled", c.Op)
			}
		})
	}
	for name := range f.Blobs {
		if !used[name] {
			t.Errorf("no case uses the blob %q", name)
		}
	}
}

func testBook(t testing.TB) (sk, pub, feed []byte) {
	t.Helper()
	sk, pub, err := platform.BookKey(testBytes(32, 7), bookSub, bookIDOne)
	if err != nil {
		t.Fatal(err)
	}
	feed, err = platform.BookFeedKey(sk, bookSub, bookIDOne)
	if err != nil {
		t.Fatal(err)
	}
	return sk, pub, feed
}

func TestALargeSourceIsPackedWithoutSplittingACard(t *testing.T) {
	sk, pub, feed := testBook(t)
	b := platform.SnapshotBinding{Sub: bookSub, BookID: bookIDOne, SourceID: bookSrcA, Seq: 1}
	var cards []platform.BookCard
	for i := range 400 {
		cards = append(cards, platform.BookCard{ID: string(rune('a'+i%26)) + strings.Repeat("x", i), Name: strings.Repeat("é", 2000)})
	}
	s, err := platform.SealSnapshot(pub, feed, b, cards)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Chunks) < 2 {
		t.Fatalf("%d chunks", len(s.Chunks))
	}
	for _, c := range s.Chunks {
		if len(c) > platform.MaxBookPlaintext+48 || (len(c)-48)%platform.BookStep != 0 {
			t.Fatalf("a chunk of %d bytes", len(c))
		}
	}
	got, err := platform.OpenSnapshot(sk, b, s)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, cards) {
		t.Fatal("the cards came back changed")
	}
	if _, err := platform.EncodeBookChunk(cards); !errors.Is(err, platform.ErrBookPlaintext) {
		t.Fatalf("one chunk took them all: %v", err)
	}
}

func TestAnEmptySourceIsOneChunkWithNoCard(t *testing.T) {
	sk, pub, feed := testBook(t)
	b := platform.SnapshotBinding{Sub: bookSub, BookID: bookIDOne, SourceID: bookSrcA, Seq: 1}
	s, err := platform.SealSnapshot(pub, feed, b, nil)
	if err != nil || len(s.Chunks) != 1 || len(s.Chunks[0]) != platform.BookStep+48 {
		t.Fatalf("%d chunks, %v", len(s.Chunks), err)
	}
	cards, err := platform.OpenSnapshot(sk, b, s)
	if err != nil || cards == nil || len(cards) != 0 {
		t.Fatalf("%v, %v", cards, err)
	}
}

// A chunk may be exactly 512 KiB, and one byte more is refused.
func TestAPlaintextHoldsAtMost512KiB(t *testing.T) {
	text := func(extra int) []platform.BookCard {
		c := platform.BookCard{ID: "x"}
		for range platform.MaxCardEntries {
			c.Emails = append(c.Emails, strings.Repeat("a", platform.MaxCardAddressLen))
		}
		c.Phones = []platform.BookPhone{{Raw: "y"}}
		// The rest of the text, in names and then in raw phones.
		one, err := platform.EncodeBookChunk([]platform.BookCard{c})
		if err != nil {
			t.Fatal(err)
		}
		left := platform.MaxBookPlaintext - len(bytes.TrimRight(one, " ")) + extra
		for _, f := range []*string{&c.Name, &c.Given, &c.Family, &c.Company} {
			n := min(left, platform.MaxCardTextLen)
			*f = strings.Repeat("b", n)
			left -= n
		}
		if left > 0 {
			t.Fatalf("%d bytes left over", left)
		}
		return []platform.BookCard{c}
	}
	full, err := platform.EncodeBookChunk(text(0))
	if err != nil || len(full) != platform.MaxBookPlaintext || full[len(full)-1] != '}' {
		t.Fatalf("%d bytes, %v", len(full), err)
	}
	if _, err := platform.DecodeBookChunk(full); err != nil {
		t.Fatal(err)
	}
	_, pub, feed := testBook(t)
	b := platform.SnapshotBinding{Sub: bookSub, BookID: bookIDOne, SourceID: bookSrcA, Seq: 1}
	for _, refuse := range []func() error{
		func() error { _, err := platform.EncodeBookChunk(text(1)); return err },
		func() error { _, err := platform.SealSnapshot(pub, feed, b, text(1)); return err },
		func() error {
			_, err := platform.EncodeBookRecord(platform.BookRecord{App: "mailie", Kind: "cards", Cards: text(0)})
			return err
		},
	} {
		if err := refuse(); !errors.Is(err, platform.ErrBookPlaintext) {
			t.Errorf("want ErrBookPlaintext, got %v", err)
		}
	}
}

func TestAWriterRefusesWhatAReaderWould(t *testing.T) {
	good := platform.BookCard{ID: "x", Emails: slices.Repeat([]string{"a"}, 500), Phones: slices.Repeat([]platform.BookPhone{{Raw: "a"}}, 500)}
	if _, err := platform.EncodeBookChunk([]platform.BookCard{good}); err != nil {
		t.Fatalf("the card every other is made of: %v", err)
	}
	card := func(change func(*platform.BookCard)) platform.BookCard {
		c := good
		change(&c)
		return c
	}
	for name, c := range map[string]platform.BookCard{
		"no id":               {},
		"an id not UTF-8":     card(func(c *platform.BookCard) { c.ID = "\xff" }),
		"a name too long":     card(func(c *platform.BookCard) { c.Name = strings.Repeat("a", 4097) }),
		"a company not UTF-8": card(func(c *platform.BookCard) { c.Company = "\xed\xa0\x80" }),
		"a phone of neither":  card(func(c *platform.BookCard) { c.Phones = []platform.BookPhone{{}} }),
		"a phone of both":     card(func(c *platform.BookCard) { c.Phones = []platform.BookPhone{{E164: "+12", Raw: "12"}} }),
		"a phone not e164":    card(func(c *platform.BookCard) { c.Phones = []platform.BookPhone{{E164: "+1"}} }),
		"an empty email":      card(func(c *platform.BookCard) { c.Emails = []string{""} }),
		"501 emails":          card(func(c *platform.BookCard) { c.Emails = slices.Repeat([]string{"a"}, 501) }),
		"501 phones":          card(func(c *platform.BookCard) { c.Phones = slices.Repeat([]platform.BookPhone{{Raw: "a"}}, 501) }),
	} {
		// Alone: beside another of its id, it would be refused for that.
		if _, err := platform.EncodeBookChunk([]platform.BookCard{c}); !errors.Is(err, platform.ErrBookPlaintext) {
			t.Errorf("a card with %s: %v", name, err)
		}
	}
	wa, in := platform.CardRef{WA: "+12025550123"}, platform.CardRef{In: bookSrcA, ID: "x"}
	for name, r := range map[string]platform.BookRecord{
		"nothing":                      {},
		"an unknown app":               {App: "console", Kind: "cards"},
		"an unknown kind":              {App: "mailie", Kind: "group"},
		"cards with a name":            {App: "mailie", Kind: "cards", Name: "a"},
		"cards with a ref":             {App: "mailie", Kind: "cards", A: wa},
		"cards, one without an id":     {App: "mailie", Kind: "cards", Cards: []platform.BookCard{{}}},
		"a link of one":                {App: "mailie", Kind: "same", A: wa},
		"a link with cards":            {App: "mailie", Kind: "same", A: wa, B: in, Cards: []platform.BookCard{good}},
		"an edit with a link":          {App: "mailie", Kind: "edit", Of: in, B: wa},
		"an edit of nobody":            {App: "mailie", Kind: "edit", Name: "a"},
		"an edit with a long name":     {App: "mailie", Kind: "edit", Of: in, Name: strings.Repeat("a", 4097)},
		"a ref of two kinds":           {App: "mailie", Kind: "edit", Of: platform.CardRef{WA: "+12", Mail: "a"}},
		"a ref with an id alone":       {App: "mailie", Kind: "edit", Of: platform.CardRef{ID: "x"}},
		"a ref in no UUID":             {App: "mailie", Kind: "edit", Of: platform.CardRef{In: "x", ID: "x"}},
		"a ref to a long mail address": {App: "mailie", Kind: "edit", Of: platform.CardRef{Mail: strings.Repeat("a", 1025)}},
	} {
		if _, err := platform.EncodeBookRecord(r); !errors.Is(err, platform.ErrBookPlaintext) {
			t.Errorf("a record of %s: %v", name, err)
		}
	}
}

// The two bounds no vector can hold: a manifest of 1024 chunks, and a public
// key a sealer must refuse before it seals to it.
func TestASnapshotHasAtMost1024ChunksAndACheckedPublicKey(t *testing.T) {
	b := platform.SnapshotBinding{Sub: bookSub, BookID: bookIDOne, SourceID: bookSrcA, Seq: 1}
	hashes := slices.Repeat([][]byte{make([]byte, 32)}, platform.MaxSnapshotChunks+1)
	if _, err := platform.SnapshotManifest(b, hashes[1:]); err != nil {
		t.Errorf("1024 hashes: %v", err)
	}
	if _, err := platform.SnapshotManifest(b, hashes); !errors.Is(err, platform.ErrAddressBook) {
		t.Errorf("1025 hashes: %v", err)
	}
	_, pub, err := platform.BookKey(bytes.Repeat([]byte{7}, 32), bookSub, bookIDOne)
	if err != nil {
		t.Fatal(err)
	}
	pub[31] |= 0x80
	if _, err := platform.SealSnapshot(pub, bytes.Repeat([]byte{1}, 32), b, nil); !errors.Is(err, platform.ErrAddressBook) {
		t.Errorf("a pk_b with bit 255 set: %v", err)
	}
}

func TestARefusedSourceLeavesNoPlaintextBehind(t *testing.T) {
	_, pub, err := platform.BookKey(bytes.Repeat([]byte{7}, 32), bookSub, bookIDOne)
	if err != nil {
		t.Fatal(err)
	}
	texts := platform.KeepBookTexts(t)
	b := platform.SnapshotBinding{Sub: bookSub, BookID: bookIDOne, SourceID: bookSrcA, Seq: 1}
	var cards []platform.BookCard
	for i := range 300 {
		cards = append(cards, platform.BookCard{ID: fmt.Sprint(i), Name: strings.Repeat("SECRET", 600)})
	}
	for name, bad := range map[string]platform.BookCard{
		"a card outside its bounds": {ID: strings.Repeat("a", 1025)},
		"a card over a chunk":       {ID: "big", Emails: slices.Repeat([]string{strings.Repeat("a", 1024)}, 500), Phones: slices.Repeat([]platform.BookPhone{{Raw: strings.Repeat("b", 1024)}}, 500)},
	} {
		*texts = nil
		if _, err := platform.SealSnapshot(pub, bytes.Repeat([]byte{1}, 32), b, append(slices.Clone(cards), bad)); !errors.Is(err, platform.ErrBookPlaintext) {
			t.Fatalf("%s: %v", name, err)
		}
		if len(*texts) < 2 {
			t.Fatalf("%s: %d chunks begun", name, len(*texts))
		}
		for i, text := range *texts {
			if bytes.Contains(text[:cap(text)], []byte("SECRET")) {
				t.Errorf("%s: chunk %d still holds its text", name, i)
			}
		}
	}
}

func TestARecordRestsOnAtMostSixteenSources(t *testing.T) {
	b := platform.BookRecordBinding{Sub: bookSub, BookID: bookIDOne, RecordID: bookRecOne, Version: 1}
	for i := range platform.MaxRecordSources + 1 {
		b.Sources = append(b.Sources, bookSrcA[:34]+string("0123456789abcdef"[i/16])+string("0123456789abcdef"[i%16]))
	}
	if _, err := platform.BookRecordAAD(b); !errors.Is(err, platform.ErrAddressBook) {
		t.Errorf("17 sources: %v", err)
	}
	b.Sources = b.Sources[:platform.MaxRecordSources]
	if _, err := platform.BookRecordAAD(b); err != nil {
		t.Errorf("16 sources: %v", err)
	}
	for _, v := range []int{-1, 0, 1 << 31} {
		b.Version = v
		if _, err := platform.BookRecordAAD(b); !errors.Is(err, platform.ErrAddressBook) {
			t.Errorf("version %d: %v", v, err)
		}
	}
}

func TestAChunksPlaceIsWithinItsSnapshot(t *testing.T) {
	b := platform.SnapshotBinding{Sub: bookSub, BookID: bookIDOne, SourceID: bookSrcA, Seq: 1}
	for _, p := range [][2]int{{0, 1}, {2, 1}, {1, 0}, {-1, 1}, {1, platform.MaxSnapshotChunks + 1}} {
		if _, err := platform.SnapshotChunkAAD(b, p[0], p[1]); !errors.Is(err, platform.ErrAddressBook) {
			t.Errorf("chunk %d of %d: %v", p[0], p[1], err)
		}
	}
	if _, err := platform.SnapshotChunkAAD(b, platform.MaxSnapshotChunks, platform.MaxSnapshotChunks); err != nil {
		t.Error(err)
	}
	for _, seq := range []int{-1, 0, 1 << 31} {
		b.Seq = seq
		if _, err := platform.SnapshotChunkAAD(b, 1, 1); !errors.Is(err, platform.ErrAddressBook) {
			t.Errorf("seq %d: %v", seq, err)
		}
	}
}

// A snapshot sealed by anyone who knows pk_b opens chunk by chunk, so only
// the tag refuses it: here every chunk is honest and the tag is made without
// K_tag.
func TestASnapshotNobodyTaggedIsRefusedThoughItsChunksOpen(t *testing.T) {
	sk, pub, _ := testBook(t)
	b := platform.SnapshotBinding{Sub: bookSub, BookID: bookIDOne, SourceID: bookSrcA, Seq: 1}
	s, err := platform.SealSnapshot(pub, testBytes(32, 9), b, []platform.BookCard{{ID: "planted"}})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := hpke.ParsePrivateKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := platform.SnapshotChunkAAD(b, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hpke.Open(priv, s.Chunks[0][:32], []byte(platform.SnapshotInfo), aad, s.Chunks[0][32:]); err != nil {
		t.Fatalf("the planted chunk does not open, so this test proves nothing: %v", err)
	}
	if cards, err := platform.OpenSnapshot(sk, b, s); !errors.Is(err, platform.ErrAddressBook) || cards != nil {
		t.Fatalf("%v, %v", cards, err)
	}
}

func TestTwoSealsOfARecordOrGrantShareNoNonce(t *testing.T) {
	sk, _, _ := testBook(t)
	key, err := platform.BookRecordsKey(sk, bookSub, bookIDOne)
	if err != nil {
		t.Fatal(err)
	}
	b := platform.BookRecordBinding{Sub: bookSub, BookID: bookIDOne, RecordID: bookRecOne, Version: 1}
	r := platform.BookRecord{App: "mailie", Kind: "cards"}
	one, err1 := platform.SealBookRecord(nil, key, b, r)
	two, err2 := platform.SealBookRecord(nil, key, b, r)
	if err1 != nil || err2 != nil || bytes.Equal(one[1:13], two[1:13]) {
		t.Fatalf("%v, %v, or one nonce twice", err1, err2)
	}
	if _, err := platform.SealBookRecord(io.LimitReader(bytes.NewReader(nil), 0), key, b, r); err == nil || platform.ErrorCode(err) != "" {
		t.Fatalf("no random bytes: %v", err)
	}
}

func TestValidBookRefTakesOneSpelling(t *testing.T) {
	for s, want := range map[string]bool{
		"AAAAAAAAAAAAAAAAAAAAAA": true, "AAAAAAAAAAAAAAAAAAAAAB": false, "": false,
		"AAAAAAAAAAAAAAAAAAAAA": false, "AAAAAAAAAAAAAAAAAAAAAA==": false, "AAAAAAAAAAAAAAAAAAAA+A": false,
	} {
		if platform.ValidBookRef(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}

// FuzzDecodeBookChunk: no input panics; what is accepted is written back to
// a text that reads as the same cards and is its own canonical form.
func FuzzDecodeBookChunk(f *testing.F) {
	for _, s := range []string{
		chunkText(), chunkText(bookCardAna, bookCardBare), chunkText(bookCardOdd), `{"v":1,"cards":null}`, "", "{", `{"v":1,"cards":[{}]}`,
		`{"v":1,"cards":[]}{}`, chunkText(strings.Replace(bookCardAna, "Ana", `\ud83d\ude00\ud800`, 1)), "\ufeff{}", `{"v":1,"cards":[[[[]]]]}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		cards, err := platform.DecodeBookChunk(specPad(string(text)))
		if err != nil {
			if platform.ErrorCode(err) != "book_plaintext" {
				t.Fatalf("unclassified error: %v", err)
			}
			return
		}
		// A writer repeats no card id, and a reader keeps the first.
		if unique := platform.UniqueBookCards(cards); len(unique) != len(cards) {
			if _, err := platform.EncodeBookChunk(cards); !errors.Is(err, platform.ErrBookPlaintext) {
				t.Fatalf("a card id repeated was written: %v", err)
			}
			cards = unique
		}
		again, err := platform.EncodeBookChunk(cards)
		if err != nil {
			t.Fatalf("a chunk that reads does not write: %v", err)
		}
		back, err := platform.DecodeBookChunk(again)
		if err != nil || !reflect.DeepEqual(back, cards) {
			t.Fatalf("the cards came back changed: %v", err)
		}
	})
}

// FuzzDecodeBookRecord is FuzzDecodeBookChunk for a record.
func FuzzDecodeBookRecord(f *testing.F) {
	ref := bookCardRef(bookSrcA, "x")
	for _, s := range []string{
		recordText("mailie", "cards", `"cards":[`+bookCardAna+`]`), recordText("wappie", "same", `"a":`+ref+`,"b":{"wa":"+12025550123"}`),
		recordText("mailie", "different", `"a":`+ref+`,"b":{"mail":"a@example.com"}`), recordText("mailie", "edit", `"of":`+ref+`,"name":"a","company":""`),
		chunkText(), recordText("mailie", "edit", `"of":{},"name":"a","company":""`), "", "{}",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		r, err := platform.DecodeBookRecord(specPad(string(text)))
		if err != nil {
			if platform.ErrorCode(err) != "book_plaintext" {
				t.Fatalf("unclassified error: %v", err)
			}
			return
		}
		if r.Kind == platform.BookRecordCards {
			r.Cards = platform.UniqueBookCards(r.Cards)
		}
		again, err := platform.EncodeBookRecord(r)
		if err != nil {
			t.Fatalf("a record that reads does not write: %v", err)
		}
		back, err := platform.DecodeBookRecord(again)
		if err != nil || !reflect.DeepEqual(back, r) {
			t.Fatalf("the record came back changed: %v", err)
		}
	})
}

// FuzzOpenBookGrant: whatever an app is served as a grant, nothing but the
// grant that was sealed opens, and every refusal is address_book.
func FuzzOpenBookGrant(f *testing.F) {
	b := platform.BookGrantBinding{Sub: bookSub, BookID: bookIDOne, ProductKeyID: "mailie:1", GrantID: bookGrantA}
	skP, skB := testBytes(32, 3), testBytes(32, 5)
	good, err := platform.SealBookGrant(bytes.NewReader(testBytes(12, 1)), skP, skB, b)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good, bookGrantA)
	f.Add(good[:60], bookGrantB)
	f.Add([]byte{}, "")
	f.Fuzz(func(t *testing.T, grant []byte, id string) {
		b := b
		b.GrantID = id
		got, err := platform.OpenBookGrant(skP, grant, b)
		if err != nil {
			if platform.ErrorCode(err) != "address_book" {
				t.Fatalf("unclassified error: %v", err)
			}
			return
		}
		if id != bookGrantA || !bytes.Equal(grant, good) || !bytes.Equal(got, skB) {
			t.Fatal("another grant opened")
		}
	})
}
