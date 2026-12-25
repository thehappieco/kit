package platform_test

// The generator of the address book's vector files (SPEC sections 11.21 and
// 12.2, vectors/platform/address-book-v1). Nothing in it is random: every
// key, nonce and ephemeral key is a hash of its name, so the files are a
// function of the kit's code, and TestTheKitWritesTheAddressBookVectorsAgain
// writes them again byte for byte in every run. Every value is made up.
//
// What an attacker or a broken writer makes (a grant sealed to a public key,
// a chunk under another place, a text outside the rules) is written here
// with the standard library and package forge, never with the profile, whose
// functions refuse to make it.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/thehappieco/kit/internal/forge"
	"github.com/thehappieco/kit/profiles/platform"
)

const (
	bookFormat = "thehappie-id/vectors"
	bookL      = "thehappie-id/v1/address-book"

	bookSub      = "01a0f755-f200-7671-800b-c6c819225920"
	bookSubOther = "01a0f755-f200-7483-b338-dd34e337afe9"
	bookIDOne    = "01a3c0de-5a00-7b0c-8a11-5f0e2d9c4b71"
	bookIDTwo    = "01a3c0df-0100-7b0c-9a11-5f0e2d9c4b72"
	bookGrantA   = "6a1f0d52-3c7e-4b19-9d20-77e1c4a05b83"
	bookGrantB   = "f3b2c1d0-9e8f-4a7b-8c6d-5e4f3a2b1c0d"
	bookSrcA     = "1c9e4f70-8a2b-4d3c-9e5f-0a1b2c3d4e5f"
	bookSrcB     = "b7d6e5f4-0c1b-4a29-8f3e-2d1c0b9a8f7e"
	bookSrcC     = "d0e1f2a3-b4c5-4d6e-9f70-8192a3b4c5d6"
	bookRecOne   = "01a3c0e0-0200-7aaa-8bbb-0c0d0e0f1011"
	bookRecTwo   = "01a3c0e1-0300-7aaa-9bbb-0c0d0e0f1012"
)

// bookKeysCase is a case of keys.json. Op says what to run:
//
//	keys          BookKey and the four keys under it
//	grant         SealBookGrant with nonce, and OpenBookGrant back
//	seal-grant    SealBookGrant, which must refuse
//	open-grant    OpenBookGrant, which must refuse
//	accept        FeedAccept, and CheckFeedAccept on its answer
//	check-accept  CheckFeedAccept, which must refuse
type bookKeysCase struct {
	Name         string `json:"name"`
	Op           string `json:"op"`
	Root         string `json:"root,omitempty"`
	Sub          string `json:"sub"`
	BookID       string `json:"book_id"`
	SKB          string `json:"sk_b,omitempty"`
	PKB          string `json:"pk_b,omitempty"`
	KFeed        string `json:"k_feed,omitempty"`
	KRec         string `json:"k_rec,omitempty"`
	KRef         string `json:"k_ref,omitempty"`
	KTag         string `json:"k_tag,omitempty"`
	SKP          string `json:"sk_p,omitempty"`
	ProductKeyID string `json:"product_key_id,omitempty"`
	GrantID      string `json:"grant_id,omitempty"`
	Nonce        string `json:"nonce,omitempty"`
	KGrant       string `json:"k_grant,omitempty"`
	AAD          string `json:"aad,omitempty"`
	Grant        string `json:"grant,omitempty"`
	Challenge    string `json:"challenge,omitempty"`
	Message      string `json:"message,omitempty"`
	Accept       string `json:"accept,omitempty"`
	Error        string `json:"error,omitempty"`
}

type bookKeysFile struct {
	Format  string         `json:"format"`
	Version int            `json:"version"`
	Kind    string         `json:"kind"`
	Cases   []bookKeysCase `json:"cases"`
}

// bookContentsCase is a case of contents.json. Op says what to run:
//
//	chunk-text     DecodeBookChunk, and EncodeBookChunk back
//	record-text    DecodeBookRecord, and EncodeBookRecord back
//	snapshot       OpenSnapshot, and each chunk sealed again
//	open-snapshot  OpenSnapshot, which must refuse
//	record         SealBookRecord with nonce, and OpenBookRecord back
//	open-record    OpenBookRecord, which must refuse
//	ref            BookRef
//
// A text's padding is spaces to the next 16 KiB step unless Pad says how
// many. TextB64 is a text that is not UTF-8. Canonical is what a writer
// writes for what Text holds, when that is not Text itself. Chunks and Record
// name blobs of the file. Flip is the offset of the byte whose lowest bit is
// flipped, in the first chunk or in the record, before it is opened.
type bookContentsCase struct {
	Name      string   `json:"name"`
	Op        string   `json:"op"`
	Text      *string  `json:"text,omitempty"`
	TextB64   string   `json:"text_b64url,omitempty"`
	Pad       *int     `json:"pad,omitempty"`
	Canonical string   `json:"canonical,omitempty"`
	SKB       string   `json:"sk_b,omitempty"`
	KRec      string   `json:"k_rec,omitempty"`
	KRef      string   `json:"k_ref,omitempty"`
	Sub       string   `json:"sub,omitempty"`
	BookID    string   `json:"book_id,omitempty"`
	SourceID  string   `json:"source_id,omitempty"`
	Seq       int      `json:"seq,omitempty"`
	RecordID  string   `json:"record_id,omitempty"`
	Version   int      `json:"version,omitempty"`
	Sources   []string `json:"sources,omitempty"`
	Texts     []string `json:"texts,omitempty"`
	EphPrivs  []string `json:"eph_privs,omitempty"`
	Nonce     string   `json:"nonce,omitempty"`
	AAD       string   `json:"aad,omitempty"`
	AADs      []string `json:"aads,omitempty"`
	Chunks    []string `json:"chunks,omitempty"`
	Hashes    []string `json:"hashes,omitempty"`
	Manifest  string   `json:"manifest,omitempty"`
	KTag      string   `json:"k_tag,omitempty"`
	Tag       string   `json:"tag,omitempty"`
	Record    string   `json:"record,omitempty"`
	Flip      *int     `json:"flip,omitempty"`
	In        string   `json:"in,omitempty"`
	CardID    *string  `json:"card_id,omitempty"`
	Ref       string   `json:"ref,omitempty"`
	Error     string   `json:"error,omitempty"`
}

type bookContentsFile struct {
	Format  string             `json:"format"`
	Version int                `json:"version"`
	Kind    string             `json:"kind"`
	Blobs   map[string]string  `json:"blobs"`
	Cases   []bookContentsCase `json:"cases"`
}

const (
	bookRefused = "address_book"
	bookNoText  = "book_plaintext"
)

// bookSeed is n made-up bytes named by what they are for.
func bookSeed(n int, name string) []byte {
	var out []byte
	for i := 0; len(out) < n; i++ {
		h := sha256.Sum256(fmt.Appendf(nil, "kit address-book-v1 vectors|%s|%d", name, i))
		out = append(out, h[:]...)
	}
	return out[:n]
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// specArray writes the spec's arrays by hand, apart from the profile's code.
func specArray(elems ...any) string {
	parts := make([]string, len(elems))
	for i, e := range elems {
		switch v := e.(type) {
		case string:
			parts[i] = `"` + v + `"`
		case int:
			parts[i] = strconv.Itoa(v)
		default:
			panic("neither a string nor an int")
		}
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func specHKDF(ikm []byte, elems ...any) []byte {
	return must(hkdf.Key(sha256.New, ikm, []byte(bookL), specArray(elems...), 32))
}

func specHMAC(key []byte, text string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(text))
	return h.Sum(nil)
}

func specGCM(key, nonce []byte, aad string, plaintext []byte) []byte {
	aead := must(cipher.NewGCM(must(aes.NewCipher(key))))
	return aead.Seal(append([]byte{0x01}, nonce...), nonce, plaintext, []byte(aad))
}

func sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func flipped(b []byte, at int) []byte {
	out := bytes.Clone(b)
	out[at] ^= 1
	return out
}

// specPad pads a text as section 11.21 says, by hand.
func specPad(text string) []byte {
	return []byte(text + strings.Repeat(" ", (16384-len(text)%16384)%16384))
}

// unclampedRoot is a root whose sk_b for the first book has the three low
// bits and bit 255 set and bit 254 clear: nothing of it is as X25519 clamps
// a scalar.
func unclampedRoot() []byte {
	for i := 0; ; i++ {
		root := bookSeed(32, "unclamped root "+strconv.Itoa(i))
		sk := specHKDF(root, "book-key", bookSub, bookIDOne)
		if sk[0]&7 == 7 && sk[31]&0xc0 == 0x80 {
			return root
		}
	}
}

func generateBookKeys() bookKeysFile {
	e := platform.EncodeB64
	f := bookKeysFile{Format: bookFormat, Version: 1, Kind: "address-book-keys"}
	add := func(c bookKeysCase) { f.Cases = append(f.Cases, c) }

	root := bookSeed(32, "root")
	keys := func(name string, root []byte, sub, book string) {
		sk, pub, err := platform.BookKey(root, sub, book)
		if err != nil {
			panic(err)
		}
		feed := must(platform.BookFeedKey(sk, sub, book))
		add(bookKeysCase{
			Name: name, Op: "keys", Root: e(root), Sub: sub, BookID: book,
			SKB: e(sk), PKB: e(pub), KFeed: e(feed),
			KRec: e(must(platform.BookRecordsKey(sk, sub, book))),
			KRef: e(must(platform.BookRefKey(sk, sub, book))),
			KTag: e(must(platform.BookTagKey(feed, sub, book))),
		})
	}
	keys("an account's book", root, bookSub, bookIDOne)
	keys("a new book after the first was deleted", root, bookSub, bookIDTwo)
	keys("another account", bookSeed(32, "other root"), bookSubOther, bookIDOne)
	keys("an sk_b that is not clamped", unclampedRoot(), bookSub, bookIDOne)
	badKeys := func(name string, root []byte, sub, book string) {
		add(bookKeysCase{Name: name, Op: "keys", Root: e(root), Sub: sub, BookID: book, Error: bookRefused})
	}
	badKeys("a 31-byte root", root[:31], bookSub, bookIDOne)
	badKeys("a 33-byte root", append(bytes.Clone(root), 0), bookSub, bookIDOne)
	badKeys("a sub in upper case", root, strings.ToUpper(bookSub), bookIDOne)
	badKeys("a book id in upper case", root, bookSub, strings.ToUpper(bookIDOne))
	badKeys("a book id without hyphens", root, bookSub, strings.ReplaceAll(bookIDOne, "-", ""))
	badKeys("a book id that is a UUIDv4", root, bookSub, bookGrantA)
	badKeys("a book id of version 7 and another variant", root, bookSub, "01a3c0de-5a00-7b0c-ca11-5f0e2d9c4b71")
	badKeys("an empty book id", root, bookSub, "")

	// The grant.
	skB, pkB, err := platform.BookKey(root, bookSub, bookIDOne)
	if err != nil {
		panic(err)
	}
	product := func(root []byte, id string, epoch int) (sk, pub []byte) {
		sk, pub, err := platform.ProductKey(root, id, epoch)
		if err != nil {
			panic(err)
		}
		return sk, pub
	}
	mailie, mailiePub := product(root, "mailie", 1)
	wappie, _ := product(root, "wappie", 1)
	base := platform.BookGrantBinding{Sub: bookSub, BookID: bookIDOne, ProductKeyID: "mailie:1", GrantID: bookGrantA}
	specGrantKey := func(ikm []byte, b platform.BookGrantBinding) []byte {
		return specHKDF(ikm, "grant", b.Sub, b.BookID, b.ProductKeyID, b.GrantID)
	}
	grantAAD := func(b platform.BookGrantBinding) string {
		return specArray(bookL, 1, "grant", b.Sub, b.BookID, b.ProductKeyID, b.GrantID)
	}
	grant := func(name string, skP, skB []byte, b platform.BookGrantBinding) []byte {
		nonce := bookSeed(12, "grant nonce "+name)
		sealed := must(platform.SealBookGrant(bytes.NewReader(nonce), skP, skB, b))
		add(bookKeysCase{
			Name: name, Op: "grant", Sub: b.Sub, BookID: b.BookID, SKP: e(skP), ProductKeyID: b.ProductKeyID, GrantID: b.GrantID,
			SKB: e(skB), Nonce: e(nonce), KGrant: e(specGrantKey(skP, b)), AAD: string(must(platform.BookGrantAAD(b))), Grant: e(sealed),
		})
		return sealed
	}
	good := grant("Mailie, allowed", mailie, skB, base)
	b := base
	b.ProductKeyID = "wappie:1"
	grant("Wappie, allowed", wappie, skB, b)
	b = base
	b.GrantID = bookGrantB
	grant("Mailie, allowed again after a stop", mailie, skB, b)
	b = base
	b.ProductKeyID = "mailie:2147483647"
	last, _ := product(root, "mailie", 2147483647)
	grant("the largest epoch", last, skB, b)
	free, _, err := platform.BookKey(unclampedRoot(), bookSub, bookIDOne)
	if err != nil {
		panic(err)
	}
	grant("an sk_b that is not clamped", mailie, free, base)

	seal := func(name string, skP, skB []byte, change func(*platform.BookGrantBinding)) {
		b := base
		if change != nil {
			change(&b)
		}
		add(bookKeysCase{Name: name, Op: "seal-grant", Sub: b.Sub, BookID: b.BookID, SKP: e(skP), ProductKeyID: b.ProductKeyID,
			GrantID: b.GrantID, SKB: e(skB), Error: bookRefused})
	}
	seal("a 31-byte sk_b", mailie, skB[:31], nil)
	seal("a 31-byte sk_p", mailie[:31], skB, nil)
	seal("a sub in upper case", mailie, skB, func(b *platform.BookGrantBinding) { b.Sub = strings.ToUpper(b.Sub) })
	seal("a book id that is a UUIDv4", mailie, skB, func(b *platform.BookGrantBinding) { b.BookID = bookGrantB })
	seal("a product key id with a leading zero", mailie, skB, func(b *platform.BookGrantBinding) { b.ProductKeyID = "mailie:01" })
	seal("a product key id without an epoch", mailie, skB, func(b *platform.BookGrantBinding) { b.ProductKeyID = "mailie" })
	seal("a grant id in upper case", mailie, skB, func(b *platform.BookGrantBinding) { b.GrantID = strings.ToUpper(b.GrantID) })

	open := func(name string, skP, grant []byte, change func(*platform.BookGrantBinding)) {
		b := base
		if change != nil {
			change(&b)
		}
		add(bookKeysCase{Name: name, Op: "open-grant", Sub: b.Sub, BookID: b.BookID, SKP: e(skP), ProductKeyID: b.ProductKeyID,
			GrantID: b.GrantID, Grant: e(grant), Error: bookRefused})
	}
	open("another sub", mailie, good, func(b *platform.BookGrantBinding) { b.Sub = bookSubOther })
	open("another book", mailie, good, func(b *platform.BookGrantBinding) { b.BookID = bookIDTwo })
	open("another product", mailie, good, func(b *platform.BookGrantBinding) { b.ProductKeyID = "wappie:1" })
	open("another epoch of the product key", mailie, good, func(b *platform.BookGrantBinding) { b.ProductKeyID = "mailie:2" })
	open("another grant id", mailie, good, func(b *platform.BookGrantBinding) { b.GrantID = bookGrantB })
	open("the other app's private key", wappie, good, nil)
	open("a 31-byte sk_p", mailie[:31], good, nil)
	nonce := bookSeed(12, "forged grant nonce")
	forged := func(ikm []byte, aad string) []byte { return specGCM(specGrantKey(ikm, base), nonce, aad, skB) }
	open("the right key with the AAD of another grant id", mailie, forged(mailie, grantAAD(platform.BookGrantBinding{
		Sub: base.Sub, BookID: base.BookID, ProductKeyID: base.ProductKeyID, GrantID: bookGrantB})), nil)
	open("the right key with an AAD of the kind record", mailie,
		forged(mailie, specArray(bookL, 1, "record", base.Sub, base.BookID, base.ProductKeyID, base.GrantID)), nil)
	open("the right key with an AAD of version 2", mailie,
		forged(mailie, specArray(bookL, 2, "grant", base.Sub, base.BookID, base.ProductKeyID, base.GrantID)), nil)
	open("sealed under a key derived from pk_p", mailie, forged(mailiePub, grantAAD(base)), nil)
	open("sealed under the book's records key", mailie,
		specGCM(must(platform.BookRecordsKey(skB, bookSub, bookIDOne)), nonce, grantAAD(base), skB), nil)
	toPublic := func(pub []byte, name string) []byte {
		return must(forge.SealBase(pub, bookSeed(32, name), []byte(bookL), []byte(grantAAD(base)), skB))
	}
	open("sealed to pk_p", mailie, toPublic(mailiePub, "grant to pk_p"), nil)
	_, accountPub := product(bookSeed(32, "an app's account key"), "mailie", 1)
	open("sealed to an account's public key", mailie, toPublic(accountPub, "grant to an account key"), nil)
	open("sk_b in clear", mailie, slices.Concat([]byte{0x01}, nonce, skB, make([]byte, 16)), nil)
	open("a flipped nonce bit", mailie, flipped(good, 1), nil)
	open("a flipped ciphertext bit", mailie, flipped(good, 13), nil)
	open("a flipped tag bit", mailie, flipped(good, 60), nil)
	open("version byte 0x02", mailie, append([]byte{0x02}, good[1:]...), nil)
	open("truncated to 60 bytes", mailie, good[:60], nil)
	open("a trailing byte", mailie, append(bytes.Clone(good), 0), nil)
	open("empty", mailie, nil, nil)

	// The feeder's challenge.
	challenge := bookSeed(32, "challenge")
	feed := must(platform.BookFeedKey(skB, bookSub, bookIDOne))
	message := func(pub, feed []byte, sub, book string) string {
		return specArray(bookL, 1, "feed-accept", sub, book, e(pub), e(sum(feed)))
	}
	accept := func(name string, c, pub, feed []byte, sub, book string) {
		add(bookKeysCase{Name: name, Op: "accept", Sub: sub, BookID: book, PKB: e(pub), KFeed: e(feed), Challenge: e(c),
			Message: message(pub, feed, sub, book), Accept: e(must(platform.FeedAccept(c, pub, feed, sub, book)))})
	}
	accept("the page's answer", challenge, pkB, feed, bookSub, bookIDOne)
	accept("the answer to another challenge", bookSeed(32, "challenge two"), pkB, feed, bookSub, bookIDOne)
	ok := must(platform.FeedAccept(challenge, pkB, feed, bookSub, bookIDOne))
	check := func(name string, c, answer, pub, feed []byte, sub, book string) {
		add(bookKeysCase{Name: name, Op: "check-accept", Sub: sub, BookID: book, PKB: e(pub), KFeed: e(feed), Challenge: e(c),
			Accept: e(answer), Error: bookRefused})
	}
	_, planted, err := platform.BookKey(bookSeed(32, "a planted root"), bookSub, bookIDOne)
	if err != nil {
		panic(err)
	}
	check("another pk_b", challenge, ok, planted, feed, bookSub, bookIDOne)
	check("another K_feed", challenge, ok, pkB, bookSeed(32, "a planted feed key"), bookSub, bookIDOne)
	check("another book", challenge, ok, pkB, feed, bookSub, bookIDTwo)
	check("another sub", challenge, ok, pkB, feed, bookSubOther, bookIDOne)
	check("another challenge", bookSeed(32, "challenge two"), ok, pkB, feed, bookSub, bookIDOne)
	check("an answer over K_feed itself rather than its hash", challenge,
		specHMAC(challenge, specArray(bookL, 1, "feed-accept", bookSub, bookIDOne, e(pkB), e(feed))), pkB, feed, bookSub, bookIDOne)
	check("an answer of the kind grant", challenge,
		specHMAC(challenge, specArray(bookL, 1, "grant", bookSub, bookIDOne, e(pkB), e(sum(feed)))), pkB, feed, bookSub, bookIDOne)
	check("a flipped bit", challenge, flipped(ok, 31), pkB, feed, bookSub, bookIDOne)
	check("an answer of 31 bytes", challenge, ok[:31], pkB, feed, bookSub, bookIDOne)
	check("no answer", challenge, nil, pkB, feed, bookSub, bookIDOne)
	for _, p := range []struct {
		name string
		pub  []byte
	}{
		{"a pk_b that is the low-order point 0", make([]byte, 32)},
		{"a pk_b with bit 255 set", append(bytes.Clone(pkB[:31]), pkB[31]|0x80)},
		{"a 31-byte pk_b", pkB[:31]},
	} {
		check(p.name, challenge, specHMAC(challenge, message(p.pub, feed, bookSub, bookIDOne)), p.pub, feed, bookSub, bookIDOne)
	}
	check("a 31-byte challenge", challenge[:31], specHMAC(challenge[:31], message(pkB, feed, bookSub, bookIDOne)), pkB, feed, bookSub, bookIDOne)
	check("a 31-byte K_feed", challenge, specHMAC(challenge, message(pkB, feed[:31], bookSub, bookIDOne)), pkB, feed[:31], bookSub, bookIDOne)
	return f
}

// The texts of the good cases. The people are made up.
const (
	bookCardAna = `{"id":"people/c1001","name":"Ana Exemplo","given":"Ana","family":"Exemplo",` +
		`"phones":[{"e164":"+12025550123"},{"raw":"ramal 23"}],"emails":["ana@example.com","ana.exemplo@example.org"],"company":"Loja Exemplo"}`
	bookCardBare = `{"id":"people/c1002","name":"","given":"","family":"","phones":[],"emails":[],"company":""}`
	bookCardOdd  = `{"id":"uid=\"1\"\\ação 😀","name":"José \"Zé\" <&>\u2028\u007f\n","given":"José","family":"",` +
		`"phones":[],"emails":[],"company":"Ünï & Co"}`
)

func chunkText(cards ...string) string { return `{"v":1,"cards":[` + strings.Join(cards, ",") + `]}` }

func recordText(app, kind, rest string) string {
	return `{"v":1,"app":"` + app + `","kind":"` + kind + `",` + rest + `}`
}

func bookCardRef(in, id string) string { return `{"in":"` + in + `","id":"` + id + `"}` }

func generateBookContents() bookContentsFile {
	e := platform.EncodeB64
	f := bookContentsFile{Format: bookFormat, Version: 1, Kind: "address-book-contents", Blobs: map[string]string{}}
	add := func(c bookContentsCase) { f.Cases = append(f.Cases, c) }
	blobs := map[string][]byte{}
	blob := func(name string, b []byte) string {
		if _, ok := blobs[name]; ok {
			panic("a blob twice: " + name)
		}
		blobs[name] = b
		f.Blobs[name] = e(b)
		return name
	}

	// U+2028 and U+007F are written as they are; the constants spell them as
	// escapes so that this file shows them.
	odd := strings.NewReplacer(`\u2028`, "\u2028", `\u007f`, "\u007f").Replace(bookCardOdd)

	// The plaintext.
	text := func(op, name, text, code string) {
		add(bookContentsCase{Name: name, Op: op, Text: &text, Error: code})
	}
	padded := func(op, name, text string, pad int, code string) {
		add(bookContentsCase{Name: name, Op: op, Text: &text, Pad: &pad, Error: code})
	}
	respelt := func(op, name, text, canonical string) {
		add(bookContentsCase{Name: name, Op: op, Text: &text, Canonical: canonical})
	}
	chunk := func(name, t string) { text("chunk-text", name, t, "") }
	noChunk := func(name, t string) { text("chunk-text", name, t, bookNoText) }
	record := func(name, t string) { text("record-text", name, t, "") }
	noRecord := func(name, t string) { text("record-text", name, t, bookNoText) }

	chunk("an empty source", chunkText())
	chunk("two cards", chunkText(bookCardAna, bookCardBare))
	chunk("a card id and names outside the JCS alphabet", chunkText(odd))
	respelt("chunk-text", "members in another order, spaced and escaped",
		"{ \"cards\" : [ {\"company\":\"\",\"emails\":[],\"phones\":[{\"e164\":\"\\u002b12025550123\"}],\r\n\t\"family\":\"\",\"given\":\"\",\"name\":\"\\uD83D\\uDE00\\/\",\"id\":\"x\"} ], \"v\" : 1 }",
		chunkText(`{"id":"x","name":"😀/","given":"","family":"","phones":[{"e164":"+12025550123"}],"emails":[],"company":""}`))
	card := func(from, to string) string {
		if !strings.Contains(bookCardAna, from) {
			panic("the card holds no " + from)
		}
		return strings.Replace(bookCardAna, from, to, 1)
	}
	card500 := card(`{"raw":"ramal 23"}`, `{"raw":"a"}`+strings.Repeat(`,{"raw":"a"}`, 498))
	card500 = strings.Replace(card500, `"ana@example.com"`, `"a"`+strings.Repeat(`,"a"`, 498), 1)
	full := chunkText(card(`"Loja Exemplo"`, `""`))
	full = strings.Replace(full, `"emails":[`, `"emails":["`+strings.Repeat("a", 1000)+`",`, 1)
	for len(full)+1003 <= 16384 {
		full = strings.Replace(full, `"emails":[`, `"emails":["`+strings.Repeat("a", 1000)+`",`, 1)
	}
	full = strings.Replace(full, `"company":""`, `"company":"`+strings.Repeat("b", 16384-len(full))+`"`, 1)
	chunk("a card with an id and an email of 1024 bytes in 512 letters, and a name of 4096 bytes in 2048",
		chunkText(strings.NewReplacer(`people/c1001`, strings.Repeat("é", 512), `ana@example.com`, strings.Repeat("é", 512), `Ana Exemplo`, strings.Repeat("é", 2048)).Replace(bookCardAna)))
	chunk("a card with 500 phones and 500 emails", chunkText(card500))
	padded("chunk-text", "a text of exactly 16 KiB, which takes no padding", full, 0, "")
	padded("chunk-text", "a text of exactly 16 KiB with a step of padding", full, 16384, bookNoText)
	noChunk("an unknown member", `{"v":1,"cards":[],"seq":1}`)
	noChunk("no cards member", `{"v":1}`)
	noChunk("no version", `{"cards":[]}`)
	noChunk("version 2", `{"v":2,"cards":[]}`)
	noChunk("a version with a fraction", `{"v":1.0,"cards":[]}`)
	noChunk("a version that is a string", `{"v":"1","cards":[]}`)
	noChunk("a repeated member", `{"v":1,"cards":[],"cards":[]}`)
	noChunk("a member in another case", `{"v":1,"Cards":[]}`)
	noChunk("cards null", `{"v":1,"cards":null}`)
	noChunk("cards an object", `{"v":1,"cards":{}}`)
	noChunk("a card null", chunkText("null"))
	noChunk("a card without an id", chunkText(card(`"id":"people/c1001",`, ``)))
	noChunk("a card with an empty id", chunkText(card(`people/c1001`, ``)))
	noChunk("a card with an id of 1025 bytes", chunkText(card(`people/c1001`, strings.Repeat("a", 1025))))
	noChunk("a card with an id that is a number", chunkText(card(`"people/c1001"`, `1001`)))
	noChunk("a card without a company", chunkText(card(`,"company":"Loja Exemplo"`, ``)))
	noChunk("a card with an unknown member", chunkText(card(`,"company":`, `,"photo":"","company":`)))
	noChunk("a card with a repeated member spelled with an escape", chunkText(card(`"given":"Ana"`, `"given":"Ana","n\u0061me":"Eva"`)))
	noChunk("a card with a name of 4097 bytes", chunkText(card(`Ana Exemplo`, strings.Repeat("a", 4097))))
	noChunk("a card with 501 phones", chunkText(card(`{"raw":"ramal 23"}`, `{"raw":"a"}`+strings.Repeat(`,{"raw":"a"}`, 499))))
	noChunk("a card with 501 emails", chunkText(card(`"ana@example.com"`, `"a"`+strings.Repeat(`,"a"`, 500))))
	// The bounds count UTF-8 bytes, two to each of these letters.
	noChunk("a card with an id of 1026 bytes in 513 letters", chunkText(card(`people/c1001`, strings.Repeat("é", 513))))
	noChunk("a card with a name of 4098 bytes in 2049 letters", chunkText(card(`Ana Exemplo`, strings.Repeat("é", 2049))))
	noChunk("a card with an email of 1026 bytes in 513 letters", chunkText(card(`ana@example.com`, strings.Repeat("é", 513))))
	noChunk("a phone without its plus", chunkText(card(`+12025550123`, `12025550123`)))
	noChunk("a phone of 16 digits", chunkText(card(`+12025550123`, `+1202555012345678`)))
	noChunk("a phone starting with a zero", chunkText(card(`+12025550123`, `+02025550123`)))
	noChunk("a phone both e164 and raw", chunkText(card(`{"raw":"ramal 23"}`, `{"e164":"+12025550123","raw":"ramal 23"}`)))
	noChunk("a phone neither e164 nor raw", chunkText(card(`{"raw":"ramal 23"}`, `{}`)))
	noChunk("an empty raw phone", chunkText(card(`ramal 23`, ``)))
	noChunk("an empty email", chunkText(card(`ana@example.com`, ``)))
	noChunk("an email null", chunkText(card(`"ana@example.com"`, `null`)))
	noChunk("a name with a lone surrogate", chunkText(card(`Ana Exemplo`, `Ana \ud83d`)))
	noChunk("a name with a pair of surrogates the wrong way round", chunkText(card(`Ana Exemplo`, `\ude00\ud83d`)))
	noChunk("a raw line feed in a name", chunkText(card(`Ana Exemplo`, "Ana\nExemplo")))
	noChunk("a record's text", recordText("mailie", "cards", `"cards":[]`))
	noChunk("two objects", chunkText()+chunkText())
	noChunk("an array", `[]`)
	noChunk("a trailing comma", `{"v":1,"cards":[],}`)
	noChunk("a byte order mark", "\ufeff"+chunkText())
	noChunk("a space before the text", " "+chunkText())
	noChunk("a line feed after the text", chunkText()+"\n")
	add(bookContentsCase{Name: "a name that is not UTF-8", Op: "chunk-text", Error: bookNoText,
		TextB64: e([]byte(chunkText(card(`Ana Exemplo`, "Ana \xff"))))})
	padded("chunk-text", "no padding", chunkText(), 0, bookNoText)
	padded("chunk-text", "padded one space short", chunkText(), 16384-len(chunkText())-1, bookNoText)
	padded("chunk-text", "padded a step too far", chunkText(), 32768-len(chunkText()), bookNoText)
	padded("chunk-text", "spaces alone", "", 16384, bookNoText)

	cardRefA, cardRefB := bookCardRef(bookSrcA, "people/c1001"), bookCardRef(bookSrcB, "people/c2001")
	own := recordText("mailie", "cards", `"cards":[`+bookCardAna+`]`)
	same := recordText("wappie", "same", `"a":`+cardRefA+`,"b":{"wa":"+12025550123"}`)
	joined := recordText("mailie", "same", `"a":`+cardRefA+`,"b":`+cardRefB)
	differ := recordText("mailie", "different", `"a":`+cardRefA+`,"b":{"mail":"ana@example.com"}`)
	edit := recordText("wappie", "edit", `"of":`+cardRefA+`,"name":"Ana E.","company":""`)
	record("own cards", own)
	record("a link to a WhatsApp number", same)
	record("a link between two cards", joined)
	record("two contacts that are not the same", differ)
	record("a correction", edit)
	respelt("record-text", "a kind after its members", `{"b":{"mail":"a@example.com"},"a":{"wa":"+12025550123"},"kind":"same","app":"mailie","v":1}`,
		recordText("mailie", "same", `"a":{"wa":"+12025550123"},"b":{"mail":"a@example.com"}`))
	noRecord("an unknown member", recordText("mailie", "cards", `"cards":[],"note":""`))
	noRecord("an unknown kind", recordText("mailie", "group", `"cards":[]`))
	noRecord("an unknown app", recordText("console", "cards", `"cards":[]`))
	noRecord("no app", `{"v":1,"kind":"cards","cards":[]}`)
	noRecord("no kind", `{"v":1,"app":"mailie","cards":[]}`)
	noRecord("version 2", `{"v":2,"app":"mailie","kind":"cards","cards":[]}`)
	noRecord("a link without its second contact", recordText("mailie", "same", `"a":`+cardRefA))
	noRecord("a link with a member of another kind", recordText("mailie", "same", `"a":`+cardRefA+`,"b":`+cardRefB+`,"name":""`))
	noRecord("a correction without its company", recordText("mailie", "edit", `"of":`+cardRefA+`,"name":"Ana"`))
	noRecord("cards in a correction's place", recordText("mailie", "edit", `"cards":[]`))
	noRecord("own cards, one without an id", recordText("mailie", "cards", `"cards":[`+card(`"id":"people/c1001",`, ``)+`]`))
	noRecord("a ref without its card id", recordText("mailie", "edit", `"of":{"in":"`+bookSrcA+`"},"name":"","company":""`))
	noRecord("a ref in an id that is no lowercase UUID", recordText("mailie", "edit", `"of":`+bookCardRef(strings.ToUpper(bookSrcA), "x")+`,"name":"","company":""`))
	noRecord("a ref both a number and an address", recordText("mailie", "edit", `"of":{"wa":"+12025550123","mail":"a@example.com"},"name":"","company":""`))
	noRecord("an empty ref", recordText("mailie", "edit", `"of":{},"name":"","company":""`))
	noRecord("a ref to a number without its plus", recordText("mailie", "edit", `"of":{"wa":"12025550123"},"name":"","company":""`))
	noRecord("a chunk's text", chunkText())

	// The snapshots.
	root := bookSeed(32, "root")
	skB, pkB, err := platform.BookKey(root, bookSub, bookIDOne)
	if err != nil {
		panic(err)
	}
	base := platform.SnapshotBinding{Sub: bookSub, BookID: bookIDOne, SourceID: bookSrcA, Seq: 7}
	chunkAAD := func(b platform.SnapshotBinding, i, n int) string {
		return specArray(bookL, 1, "snapshot", b.Sub, b.BookID, b.SourceID, b.Seq, i, n)
	}
	tagKey := func(skB []byte, b platform.SnapshotBinding) []byte {
		return specHKDF(specHKDF(skB, "feed", b.Sub, b.BookID), "feed-tag", b.Sub, b.BookID)
	}
	manifest := func(b platform.SnapshotBinding, hashes [][]byte) string {
		elems := []any{bookL, 1, "manifest", b.Sub, b.BookID, b.SourceID, b.Seq, len(hashes)}
		for _, h := range hashes {
			elems = append(elems, e(h))
		}
		return specArray(elems...)
	}
	encodeAll := func(bs [][]byte) []string {
		var out []string
		for _, b := range bs {
			out = append(out, e(b))
		}
		return out
	}
	hashesOf := func(chunks []string) [][]byte {
		var out [][]byte
		for _, c := range chunks {
			out = append(out, sum(blobs[c]))
		}
		return out
	}
	snapshot := func(name, key string, skB, pkB []byte, b platform.SnapshotBinding, texts ...string) []string {
		c := bookContentsCase{Name: name, Op: "snapshot", SKB: e(skB), Sub: b.Sub, BookID: b.BookID, SourceID: b.SourceID, Seq: b.Seq, Texts: texts}
		for i, t := range texts {
			place := fmt.Sprintf("%s-%d", key, i+1)
			eph := bookSeed(32, "ephemeral "+place)
			aad := chunkAAD(b, i+1, len(texts))
			sealed := must(forge.SealBase(pkB, eph, []byte(bookL+"/snapshot"), []byte(aad), specPad(t)))
			c.EphPrivs = append(c.EphPrivs, e(eph))
			c.AADs = append(c.AADs, aad)
			c.Chunks = append(c.Chunks, blob(place, sealed))
		}
		hashes := hashesOf(c.Chunks)
		c.Hashes = encodeAll(hashes)
		c.KTag = e(tagKey(skB, b))
		c.Manifest = manifest(b, hashes)
		c.Tag = e(specHMAC(tagKey(skB, b), c.Manifest))
		add(c)
		return c.Chunks
	}
	b := base
	b.Seq = 1
	snapshot("an empty source's first snapshot", "empty", skB, pkB, b, chunkText())
	three := snapshot("three chunks", "three", skB, pkB, base, chunkText(bookCardAna), chunkText(bookCardBare), chunkText(odd))
	freeSK, freePK, err := platform.BookKey(unclampedRoot(), bookSub, bookIDOne)
	if err != nil {
		panic(err)
	}
	b = base
	b.Seq = 2147483647
	snapshot("an sk_b that is not clamped, at the largest seq", "unclamped", freeSK, freePK, b, chunkText(bookCardAna))

	// A served snapshot, as it stands (its hashes and tag those of three
	// chunks) or tagged again, as the feeder's server could, so that only the
	// chunks themselves refuse.
	type served struct {
		sk     []byte
		b      platform.SnapshotBinding
		chunks []string
		hashes [][]byte
		tag    []byte
		flip   *int
	}
	threeHashes := hashesOf(three)
	threeTag := specHMAC(tagKey(skB, base), manifest(base, threeHashes))
	asIs := func() served {
		return served{sk: skB, b: base, chunks: slices.Clone(three), hashes: slices.Clone(threeHashes), tag: threeTag}
	}
	refuse := func(name string, s served, code string) {
		add(bookContentsCase{Name: name, Op: "open-snapshot", SKB: e(s.sk), Sub: s.b.Sub, BookID: s.b.BookID, SourceID: s.b.SourceID, Seq: s.b.Seq,
			Chunks: s.chunks, Hashes: encodeAll(s.hashes), Tag: e(s.tag), Flip: s.flip, Error: code})
	}
	retag := func(s served) served {
		s.tag = specHMAC(tagKey(s.sk, s.b), manifest(s.b, s.hashes))
		return s
	}
	both := func(name string, change func(*served)) {
		s := asIs()
		change(&s)
		refuse(name, s, bookRefused)
		refuse(name+", tagged again", retag(s), bookRefused)
	}
	both("another sub", func(s *served) { s.b.Sub = bookSubOther })
	both("another book", func(s *served) { s.b.BookID = bookIDTwo })
	both("another source", func(s *served) { s.b.SourceID = bookSrcB })
	both("another seq", func(s *served) { s.b.Seq = 8 })
	both("the first two chunks the other way round", func(s *served) {
		s.chunks[0], s.chunks[1] = s.chunks[1], s.chunks[0]
		s.hashes[0], s.hashes[1] = s.hashes[1], s.hashes[0]
	})
	both("the last chunk and its hash dropped", func(s *served) { s.chunks, s.hashes = s.chunks[:2], s.hashes[:2] })
	both("the last chunk and its hash repeated", func(s *served) {
		s.chunks, s.hashes = append(s.chunks, s.chunks[2]), append(s.hashes, s.hashes[2])
	})
	both("a flipped bit in a chunk and its hash", func(s *served) {
		at := 40
		s.flip = &at
		s.hashes[0] = sum(flipped(blobs[three[0]], at))
	})
	one := func(name string, change func(*served)) {
		s := asIs()
		change(&s)
		refuse(name, s, bookRefused)
	}
	one("a chunk missing", func(s *served) { s.chunks = s.chunks[:2] })
	one("a chunk to spare", func(s *served) { s.chunks = append(s.chunks, s.chunks[0]) })
	one("no chunk", func(s *served) { s.chunks, s.hashes = nil, nil; *s = retag(*s) })
	one("the chunks the other way round under the hashes as they were", func(s *served) { slices.Reverse(s.chunks) })
	one("a flipped bit in a chunk", func(s *served) { at := 16431; s.flip = &at })
	one("a changed hash", func(s *served) { s.hashes[1] = flipped(s.hashes[1], 0) })
	one("a changed tag", func(s *served) { s.tag = flipped(s.tag, 0) })
	one("a tag of 31 bytes", func(s *served) { s.tag = s.tag[:31] })
	one("no tag", func(s *served) { s.tag = nil })
	one("a tag made under K_feed itself", func(s *served) {
		s.tag = specHMAC(specHKDF(skB, "feed", bookSub, bookIDOne), manifest(base, s.hashes))
	})
	one("a tag over an array of the kind snapshot", func(s *served) {
		s.tag = specHMAC(tagKey(skB, base), strings.Replace(manifest(base, s.hashes), `"manifest"`, `"snapshot"`, 1))
	})
	one("another account's book key", func(s *served) { s.sk = freeSK })
	one("a 31-byte sk_b", func(s *served) { s.sk = s.sk[:31] })

	// One chunk of the feeder's own making, tagged as it should be.
	alone := func(name, key, code string, sealed []byte) {
		s := served{sk: skB, b: base, chunks: []string{blob(key, sealed)}}
		s.hashes = hashesOf(s.chunks)
		refuse(name, retag(s), code)
	}
	aad := []byte(chunkAAD(base, 1, 1))
	sealTo := func(pub []byte, key, info string, aad, plaintext []byte) []byte {
		return must(forge.SealBase(pub, bookSeed(32, "ephemeral "+key), []byte(info), aad, plaintext))
	}
	plain := specPad(chunkText(bookCardBare))
	// Whoever learned pk_b can seal a chunk that opens in the first one's
	// place, so only its hash refuses it.
	one("a chunk another party sealed for the same place", func(s *served) {
		s.chunks[0] = blob("planted", sealTo(pkB, "planted", bookL+"/snapshot", []byte(chunkAAD(base, 1, 3)), plain))
	})
	// Bindings outside their spelling, sealed and tagged so: what refuses them
	// is the spelling alone.
	for _, x := range []struct {
		name, key string
		change    func(*platform.SnapshotBinding)
	}{
		{"a source id in upper case, sealed and tagged so", "source-upper", func(b *platform.SnapshotBinding) { b.SourceID = strings.ToUpper(b.SourceID) }},
		{"a book id that is a UUIDv4, sealed and tagged so", "book-v4", func(b *platform.SnapshotBinding) { b.BookID = bookGrantA }},
		{"a seq of 2^31, sealed and tagged so", "seq-high", func(b *platform.SnapshotBinding) { b.Seq = 1 << 31 }},
	} {
		s := served{sk: skB, b: base}
		x.change(&s.b)
		s.chunks = []string{blob(x.key, sealTo(pkB, x.key, bookL+"/snapshot", []byte(chunkAAD(s.b, 1, 1)), plain))}
		s.hashes = hashesOf(s.chunks)
		refuse(x.name, retag(s), bookRefused)
	}
	alone("sealed to another book's public key", "other-key", bookRefused, sealTo(freePK, "other-key", bookL+"/snapshot", aad, plain))
	alone("sealed under the info of a key delivery", "other-info", bookRefused, sealTo(pkB, "other-info", platform.KeyDeliveryInfo, aad, plain))
	alone("sealed with an AAD of the kind record", "kind-record", bookRefused,
		sealTo(pkB, "kind-record", bookL+"/snapshot", []byte(strings.Replace(string(aad), `"snapshot"`, `"record"`, 1)), plain))
	alone("an enc that is the low-order point 0", "low-order", bookRefused,
		append(make([]byte, 32), forge.Seal(make([]byte, 32), make([]byte, 32), pkB, []byte(bookL+"/snapshot"), aad, plain)...))
	alone("an enc spelled with bit 255 set by the sealer", "enc-bit-255", bookRefused, bit255Seal(pkB, bookSeed(32, "ephemeral enc-bit-255"), aad, plain))
	alone("a text sealed without its padding", "unpadded", bookRefused, sealTo(pkB, "unpadded", bookL+"/snapshot", aad, []byte(chunkText())))
	alone("a chunk that holds a card without an id", "no-id", bookNoText,
		sealTo(pkB, "no-id", bookL+"/snapshot", aad, specPad(chunkText(card(`"id":"people/c1001",`, ``)))))
	alone("a chunk that holds a record", "holds-record", bookNoText, sealTo(pkB, "holds-record", bookL+"/snapshot", aad, specPad(own)))

	// The records.
	kRec := must(platform.BookRecordsKey(skB, bookSub, bookIDOne))
	recBase := platform.BookRecordBinding{Sub: bookSub, BookID: bookIDOne, RecordID: bookRecOne, Version: 1}
	recAAD := func(b platform.BookRecordBinding) string {
		elems := []any{bookL, 1, "record", b.Sub, b.BookID, b.RecordID, b.Version}
		for _, s := range b.Sources {
			elems = append(elems, s)
		}
		return specArray(elems...)
	}
	seal := func(name, key, t string, change func(*platform.BookRecordBinding)) (string, platform.BookRecordBinding) {
		b := recBase
		change(&b)
		nonce := bookSeed(12, "record nonce "+key)
		value := must(platform.DecodeBookRecord(specPad(t)))
		sealed := must(platform.SealBookRecord(bytes.NewReader(nonce), kRec, b, value))
		add(bookContentsCase{Name: name, Op: "record", KRec: e(kRec), Sub: b.Sub, BookID: b.BookID, RecordID: b.RecordID, Version: b.Version,
			Sources: b.Sources, Text: &t, Nonce: e(nonce), AAD: string(must(platform.BookRecordAAD(b))), Record: blob(key, sealed)})
		return key, b
	}
	seal("own cards, resting on no source", "own", own, func(*platform.BookRecordBinding) {})
	link, linkB := seal("a link resting on two sources", "link", joined, func(b *platform.BookRecordBinding) {
		b.RecordID, b.Version, b.Sources = bookRecTwo, 3, []string{bookSrcA, bookSrcB}
	})
	seal("a correction at the largest version", "edit", edit, func(b *platform.BookRecordBinding) {
		b.Version, b.Sources = 2147483647, []string{bookSrcA}
	})
	openRecord := func(name, key string, kRec []byte, b platform.BookRecordBinding, flip *int, code string) {
		add(bookContentsCase{Name: name, Op: "open-record", KRec: e(kRec), Sub: b.Sub, BookID: b.BookID, RecordID: b.RecordID, Version: b.Version,
			Sources: b.Sources, Record: key, Flip: flip, Error: code})
	}
	bound := func(name string, change func(*platform.BookRecordBinding)) {
		b := linkB
		b.Sources = slices.Clone(b.Sources)
		change(&b)
		openRecord(name, link, kRec, b, nil, bookRefused)
	}
	bound("another sub", func(b *platform.BookRecordBinding) { b.Sub = bookSubOther })
	bound("another book", func(b *platform.BookRecordBinding) { b.BookID = bookIDTwo })
	bound("another record id", func(b *platform.BookRecordBinding) { b.RecordID = bookRecOne })
	bound("another version", func(b *platform.BookRecordBinding) { b.Version = 2 })
	bound("another source", func(b *platform.BookRecordBinding) { b.Sources[1] = bookSrcC })
	bound("a source left out", func(b *platform.BookRecordBinding) { b.Sources = b.Sources[:1] })
	bound("no source", func(b *platform.BookRecordBinding) { b.Sources = nil })
	bound("a source added", func(b *platform.BookRecordBinding) { b.Sources = append(b.Sources, bookSrcC) })
	openRecord("another book's records key", link, must(platform.BookRecordsKey(freeSK, bookSub, bookIDOne)), linkB, nil, bookRefused)
	openRecord("a 31-byte records key", link, kRec[:31], linkB, nil, bookRefused)
	for _, x := range []struct {
		name string
		at   int
	}{{"another first byte", 0}, {"a flipped nonce bit", 1}, {"a flipped ciphertext bit", 13}, {"a flipped tag bit", 16412}} {
		openRecord(x.name, link, kRec, linkB, &x.at, bookRefused)
	}
	openRecord("a snapshot chunk", three[0], kRec, linkB, nil, bookRefused)
	forged := func(name, key, code string, b platform.BookRecordBinding, aad string, plaintext []byte) {
		openRecord(name, blob(key, specGCM(kRec, bookSeed(12, "record nonce "+key), aad, plaintext)), kRec, b, nil, code)
	}
	forged("sealed with an AAD of the kind grant", "record-kind-grant", bookRefused, linkB,
		strings.Replace(recAAD(linkB), `"record"`, `"grant"`, 1), specPad(joined))
	for _, x := range []struct {
		name, key string
		change    func(*platform.BookRecordBinding)
	}{
		{"sources out of order, sealed so", "record-unsorted", func(b *platform.BookRecordBinding) { b.Sources = []string{bookSrcB, bookSrcA} }},
		{"a source repeated, sealed so", "record-repeated", func(b *platform.BookRecordBinding) { b.Sources = []string{bookSrcA, bookSrcA} }},
		{"a source in upper case, sealed so", "record-upper", func(b *platform.BookRecordBinding) { b.Sources = []string{strings.ToUpper(bookSrcA)} }},
		{"a record id that is a UUIDv4, sealed so", "record-v4", func(b *platform.BookRecordBinding) { b.RecordID = bookGrantA }},
		{"a version of 2^31, sealed so", "record-version-high", func(b *platform.BookRecordBinding) { b.Version = 1 << 31 }},
	} {
		b := linkB
		x.change(&b)
		forged(x.name, x.key, bookRefused, b, recAAD(b), specPad(joined))
	}
	forged("a book's grant", "record-grant", bookRefused, linkB, recAAD(linkB), skB)
	forged("a record that holds an unknown member", "record-unknown", bookNoText, linkB, recAAD(linkB),
		specPad(strings.Replace(joined, `"kind"`, `"note":"","kind"`, 1)))
	forged("a record that holds a snapshot chunk", "record-chunk", bookNoText, linkB, recAAD(linkB), specPad(chunkText(bookCardAna)))

	// The refs.
	kRef := must(platform.BookRefKey(skB, bookSub, bookIDOne))
	ref := func(name string, key []byte, in, id, code string) {
		c := bookContentsCase{Name: name, Op: "ref", KRef: e(key), In: in, CardID: &id, Error: code}
		if code == "" {
			c.Ref = must(platform.BookRef(key, in, id))
		}
		add(c)
	}
	ref("a card of a source", kRef, bookSrcA, "people/c1001", "")
	ref("the same card id in another source", kRef, bookSrcB, "people/c1001", "")
	ref("a card of a record", kRef, bookRecOne, "3f0c2b1a-9d8e-4f7a-8b6c-5d4e3f2a1b0c", "")
	ref("a card id outside the JCS alphabet", kRef, bookSrcA, "uid=\"1\"\\ação 😀", "")
	ref("a card id of 1024 bytes", kRef, bookSrcA, strings.Repeat("a", 1024), "")
	ref("another book's ref key", must(platform.BookRefKey(freeSK, bookSub, bookIDOne)), bookSrcA, "people/c1001", "")
	ref("a card id of 1024 bytes in 512 letters", kRef, bookSrcA, strings.Repeat("é", 512), "")
	ref("a card id of 1026 bytes in 513 letters", kRef, bookSrcA, strings.Repeat("é", 513), bookRefused)
	ref("a card id of 1025 bytes", kRef, bookSrcA, strings.Repeat("a", 1025), bookRefused)
	ref("an empty card id", kRef, bookSrcA, "", bookRefused)
	ref("a source id in upper case", kRef, strings.ToUpper(bookSrcA), "people/c1001", bookRefused)
	ref("a 31-byte ref key", kRef[:31], bookSrcA, "people/c1001", bookRefused)
	return f
}

// bit255Seal seals as a sealer would that writes its enc with bit 255 set,
// in the blob and in the KEM context alike, which RFC 9180 lets open.
func bit255Seal(pkR, eph, aad, plaintext []byte) []byte {
	sk := must(ecdh.X25519().NewPrivateKey(eph))
	dh := must(sk.ECDH(must(ecdh.X25519().NewPublicKey(pkR))))
	enc := sk.PublicKey().Bytes()
	enc[31] |= 0x80
	return append(enc, forge.Seal(dh, enc, pkR, []byte(bookL+"/snapshot"), aad, plaintext)...)
}

// bookVectorFile is one file of the generator.
type bookVectorFile struct {
	Name string
	Data []byte
}

func generateBookVectors() ([]bookVectorFile, error) {
	keys, err := bookJSON(generateBookKeys())
	if err != nil {
		return nil, err
	}
	contents, err := bookJSON(generateBookContents())
	if err != nil {
		return nil, err
	}
	reading, err := bookJSON(generateBookReading())
	if err != nil {
		return nil, err
	}
	sources, err := bookJSON(generateBookSources())
	if err != nil {
		return nil, err
	}
	return []bookVectorFile{{"keys.json", keys}, {"contents.json", contents}, {"reading.json", reading}, {"sources.json", sources}}, nil
}

// bookJSON is the platform's format: two spaces, ASCII only, one final
// newline.
func bookJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	var out []byte
	for _, r := range b.String() {
		switch {
		case r == 0xfffd:
			return nil, errors.New("a text that is not UTF-8")
		case r < 0x80:
			out = append(out, byte(r))
		case r > 0xffff:
			r -= 0x10000
			out = fmt.Appendf(out, `\u%04x\u%04x`, 0xd800+r>>10, 0xdc00+r&0x3ff)
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
	}
	return out, nil
}
