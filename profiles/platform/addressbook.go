package platform

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"

	"github.com/thehappieco/kit/hpke"
)

// The address book (section 11.21): one book of contacts per account, which
// the person's own pages read and write and no server can read. This file
// holds its keys, the grant that gives an app the book's key, the answer to
// the feeder's challenge, and the name of a contact between the apps;
// addressbook_seal.go holds the snapshots and records, and
// addressbook_text.go what is inside them.
//
//	L      = "thehappie-id/v1/address-book"
//	sk_b   = HKDF(root, L, JCS(["book-key", sub, book_id]))      an X25519 private key
//	pk_b   = X25519(sk_b, 9)
//	K_feed = HKDF(sk_b, L, JCS(["feed", sub, book_id]))          the feeder's server
//	K_rec  = HKDF(sk_b, L, JCS(["records", sub, book_id]))       what the person writes
//	K_ref  = HKDF(sk_b, L, JCS(["ref", sub, book_id]))           naming a contact
//	K_tag  = HKDF(K_feed, L, JCS(["feed-tag", sub, book_id]))    a snapshot's tag
//
// HKDF(ikm, salt, info) is HKDF-SHA256 with 32 bytes out. sk_b enters it as
// the 32 bytes derived, unclamped.
//
// The rule it enforces: whoever writes into the book proves a key only the
// person's pages hold. A grant opens only with the product's private key
// sk_p, never with a public one, so nobody can plant a book of their own; a
// snapshot counts only under a tag its feeder made; a record only under
// K_rec. Everything is bound to the account and the book.
//
// What it does not do: nothing here tells an old snapshot, record or grant
// from the current one. The page remembers the highest seq and version it
// has seen, and the servers keep their pins.

const (
	// BookLabel is L: the HKDF salt of every key of the book, and the first
	// element of every array it seals or signs under.
	BookLabel = "thehappie-id/v1/address-book"
	// BookGrantLen is the length of every grant: 0x01, the 12-byte nonce,
	// the 32-byte ciphertext of sk_b and the 16-byte tag.
	BookGrantLen = 61
	// FeedChallengeLen is the length of the feeder's challenge c.
	FeedChallengeLen = 32
	// FeedAcceptLen is the length of the answer to it, and of a snapshot's
	// tag: an HMAC-SHA256.
	FeedAcceptLen = 32
	// BookRefLen is the length of a contact's ref, base64url of 16 bytes.
	BookRefLen = 22

	bookVersion = 1
	bookGCM     = 0x01 // the first byte of a grant and of a record
	bookNonce   = 12
	bookGCMOver = 1 + bookNonce + 16
	bookRefSize = 16
)

// BookKey derives the book's X25519 key pair from the account root. It
// refuses, wrapping ErrAddressBook, a root that is not 32 bytes, a sub that
// is not a lowercase UUID and a book id that is not a lowercase UUIDv7. The
// caller clears sk. The platform must never be sent pub.
func BookKey(root []byte, sub, bookID string) (sk, pub []byte, err error) {
	sk, err = bookSubkey(root, "book-key", sub, bookID)
	if err != nil {
		return nil, nil, err
	}
	pub, err = BookPublicKey(sk)
	if err != nil {
		clear(sk)
		return nil, nil, err
	}
	return sk, pub, nil
}

// BookPublicKey is pk_b, the public half of sk_b, for a page that opened
// its grant. Any 32 bytes are a private key.
func BookPublicKey(sk []byte) ([]byte, error) {
	if len(sk) != KeyLen {
		return nil, fmt.Errorf("%w: a %d-byte book key", ErrAddressBook, len(sk))
	}
	priv, err := hpke.ParsePrivateKey(sk)
	if err != nil {
		return nil, fmt.Errorf("%w: not an X25519 private key", ErrAddressBook)
	}
	pub, err := priv.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("%w: not an X25519 private key", ErrAddressBook)
	}
	return pub.Bytes(), nil
}

// BookFeedKey is K_feed, which the feeder's server keeps to tag what it
// seals. It opens nothing.
func BookFeedKey(sk []byte, sub, bookID string) ([]byte, error) {
	return bookSubkey(sk, "feed", sub, bookID)
}

// BookRecordsKey is K_rec, under which the person's records are sealed.
func BookRecordsKey(sk []byte, sub, bookID string) ([]byte, error) {
	return bookSubkey(sk, "records", sub, bookID)
}

// BookRefKey is K_ref, which names a contact between the apps (BookRef).
func BookRefKey(sk []byte, sub, bookID string) ([]byte, error) {
	return bookSubkey(sk, "ref", sub, bookID)
}

// BookTagKey is K_tag, derived from K_feed: the key of a snapshot's tag.
func BookTagKey(feedKey []byte, sub, bookID string) ([]byte, error) {
	return bookSubkey(feedKey, "feed-tag", sub, bookID)
}

func bookSubkey(ikm []byte, use, sub, bookID string) ([]byte, error) {
	if len(ikm) != KeyLen {
		return nil, fmt.Errorf("%w: a %d-byte key", ErrAddressBook, len(ikm))
	}
	if err := checkBook(sub, bookID); err != nil {
		return nil, err
	}
	return bookHKDF(ikm, use, sub, bookID)
}

// bookHKDF is HKDF(ikm, L, JCS(elems)).
func bookHKDF(ikm []byte, elems ...any) ([]byte, error) {
	info, err := JCSArray(elems...)
	if err != nil {
		return nil, fmt.Errorf("%w: the key has no info", ErrAddressBook)
	}
	k, err := hkdf32(ikm, []byte(BookLabel), string(info))
	if err != nil {
		return nil, fmt.Errorf("%w: hkdf", ErrAddressBook)
	}
	return k, nil
}

// bookArray is JCS([L, 1, kind, ...]), the text the book's GCM and HPKE seals
// carry as additional data and its MACs cover. Every caller has checked each
// element; a refusal here keeps the address_book name.
func bookArray(kind string, elems ...any) ([]byte, error) {
	out, err := JCSArray(append([]any{BookLabel, bookVersion, kind}, elems...)...)
	if err != nil {
		return nil, fmt.Errorf("%w: a value outside the AAD alphabet", ErrAddressBook)
	}
	return out, nil
}

func checkBook(sub, bookID string) error {
	if !ValidSub(sub) {
		return fmt.Errorf("%w: the sub is not a lowercase UUID", ErrAddressBook)
	}
	if !validUUIDv7(bookID) {
		return fmt.Errorf("%w: the book id is not a lowercase UUIDv7", ErrAddressBook)
	}
	return nil
}

// validUUIDv7 reports whether s is a UUIDv7 as lowercase hyphenated text.
// The feeder orders book ids by their time, so the version and the variant
// are checked where the protocol says UUIDv7; other ids are checked for
// their spelling alone (ValidSub).
func validUUIDv7(s string) bool {
	return ValidSub(s) && s[14] == '7' && (s[19] == '8' || s[19] == '9' || s[19] == 'a' || s[19] == 'b')
}

// The grant (section 11.21): the book's key, given to one app by the id.
// page inside that app's own sign-in.
//
//	K_grant = HKDF(sk_p, L, JCS(["grant", sub, book_id, product_key_id, grant_id]))
//	aad     = JCS([L, 1, "grant", sub, book_id, product_key_id, grant_id])
//	grant   = 0x01 || nonce (12) || AES-256-GCM(K_grant, nonce, sk_b, aad)      61 bytes

// BookGrantBinding is what a grant is bound to, through its key and its AAD
// alike.
type BookGrantBinding struct {
	Sub    string // lowercase hyphenated UUID
	BookID string // lowercase hyphenated UUIDv7
	// ProductKeyID is product + ":" + decimal(epoch), for example "wappie:1".
	ProductKeyID string
	GrantID      string // lowercase hyphenated UUID, new each time the app is allowed
}

func (b BookGrantBinding) check() error {
	if err := checkBook(b.Sub, b.BookID); err != nil {
		return err
	}
	if !ValidProductKeyID(b.ProductKeyID) {
		return fmt.Errorf("%w: the product key id is not product:epoch", ErrAddressBook)
	}
	if !ValidSub(b.GrantID) {
		return fmt.Errorf("%w: the grant id is not a lowercase UUID", ErrAddressBook)
	}
	return nil
}

// BookGrantAAD returns the restricted JSON array a grant is sealed under. It
// refuses, wrapping ErrAddressBook, a binding outside its spelling.
func BookGrantAAD(b BookGrantBinding) ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	return bookArray("grant", b.Sub, b.BookID, b.ProductKeyID, b.GrantID)
}

func bookGrantKey(skP []byte, b BookGrantBinding) ([]byte, error) {
	if len(skP) != KeyLen {
		return nil, fmt.Errorf("%w: a %d-byte product private key", ErrAddressBook, len(skP))
	}
	return bookHKDF(skP, "grant", b.Sub, b.BookID, b.ProductKeyID, b.GrantID)
}

// SealBookGrant is the id. page's: it seals sk_b, the book's private key,
// for the app whose product private key is skP, with a nonce read from r
// (crypto/rand when r is nil; a fixed reader replays a vector). Before it
// returns, it opens the grant again and compares: the self-test, since a
// grant sealed wrong stores and travels fine and is found out only by the
// app.
func SealBookGrant(r io.Reader, skP, skB []byte, b BookGrantBinding) ([]byte, error) {
	if len(skB) != KeyLen {
		return nil, fmt.Errorf("%w: a %d-byte book key", ErrAddressBook, len(skB))
	}
	aad, err := BookGrantAAD(b)
	if err != nil {
		return nil, err
	}
	key, err := bookGrantKey(skP, b)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	grant, err := sealBookGCM(r, key, aad, skB)
	if err != nil {
		return nil, err
	}
	again, err := OpenBookGrant(skP, grant, b)
	if err != nil {
		return nil, fmt.Errorf("%w: the new grant failed its self-test", ErrAddressBook)
	}
	defer clear(again)
	if subtle.ConstantTimeCompare(again, skB) != 1 {
		return nil, fmt.Errorf("%w: the new grant failed its self-test", ErrAddressBook)
	}
	return grant, nil
}

// OpenBookGrant is the app's page's: it opens a grant with the product
// private key it was delivered (OpenProductKey) and returns sk_b, which the
// caller clears once it has kept it. Another account, book, product key,
// grant id or key, another length and altered bytes are all ErrAddressBook
// and say no more.
func OpenBookGrant(skP, grant []byte, b BookGrantBinding) ([]byte, error) {
	if len(grant) != BookGrantLen {
		return nil, fmt.Errorf("%w: a grant of %d bytes, not %d", ErrAddressBook, len(grant), BookGrantLen)
	}
	aad, err := BookGrantAAD(b)
	if err != nil {
		return nil, err
	}
	key, err := bookGrantKey(skP, b)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return openBookGCM(key, aad, grant)
}

// sealBookGCM is GCM(key, aad, plaintext): 0x01 || nonce || AES-256-GCM.
func sealBookGCM(r io.Reader, key, aad, plaintext []byte) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, fmt.Errorf("%w: not an AES-256 key", ErrAddressBook)
	}
	nonce, err := readRandom(r, bookNonce)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, bookGCMOver+len(plaintext))
	out = append(out, bookGCM)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, aad), nil
}

func openBookGCM(key, aad, sealed []byte) ([]byte, error) {
	if len(sealed) < bookGCMOver || sealed[0] != bookGCM {
		return nil, fmt.Errorf("%w: too short, or an unknown version", ErrAddressBook)
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, fmt.Errorf("%w: not an AES-256 key", ErrAddressBook)
	}
	out, err := aead.Open(nil, sealed[1:1+bookNonce], sealed[1+bookNonce:], aad)
	if err != nil {
		return nil, fmt.Errorf("%w: it did not open", ErrAddressBook)
	}
	return out, nil
}

// The feeder's challenge (section 11.21). The feeder's page gives its server
// pk_b and K_feed, which the server cannot judge alone, so it sends the page
// 32 random bytes c sealed to the account key it already pinned. That seal is
// the feeder's own profile; what is fixed here is the answer:
//
//	accept = HMAC-SHA256(c, JCS([L, 1, "feed-accept", sub, book_id,
//	                             b64url(pk_b), b64url(SHA-256(K_feed))]))

// FeedAccept is the page's answer to the challenge. It refuses, wrapping
// ErrAddressBook, a challenge or feed key that is not 32 bytes, an account
// or book outside its spelling, and a public key CheckPublicKey refuses.
func FeedAccept(challenge, pub, feedKey []byte, sub, bookID string) ([]byte, error) {
	if len(challenge) != FeedChallengeLen {
		return nil, fmt.Errorf("%w: a %d-byte challenge", ErrAddressBook, len(challenge))
	}
	if len(feedKey) != KeyLen {
		return nil, fmt.Errorf("%w: a %d-byte feed key", ErrAddressBook, len(feedKey))
	}
	if err := checkBook(sub, bookID); err != nil {
		return nil, err
	}
	if err := checkBookPublicKey(pub); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(feedKey)
	msg, err := bookArray("feed-accept", sub, bookID, EncodeB64(pub), EncodeB64(digest[:]))
	if err != nil {
		return nil, err
	}
	return bookMAC(challenge, msg), nil
}

// CheckFeedAccept is the server's check of an answer, in constant time. Only
// an answer that passes lets it pin (book_id, pub, feedKey), and it still
// refuses other values for the same book, a book the platform does not name
// now and one older than the pinned one.
func CheckFeedAccept(challenge, accept, pub, feedKey []byte, sub, bookID string) error {
	want, err := FeedAccept(challenge, pub, feedKey, sub, bookID)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(want, accept) != 1 {
		return fmt.Errorf("%w: the answer is not this challenge's", ErrAddressBook)
	}
	return nil
}

func bookMAC(key, msg []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	return h.Sum(nil)
}

// checkBookPublicKey is CheckPublicKey under the address_book name.
func checkBookPublicKey(pub []byte) error {
	err := CheckPublicKey(pub)
	if errors.Is(err, ErrProductKey) {
		// Not wrapped: pk_b is no product key.
		return fmt.Errorf("%w: the book's public key is not an acceptable X25519 key", ErrAddressBook)
	}
	return err
}

// BookRef names a contact in a link from one app to the other (section
// 11.21): the base64url of the first 16 bytes of
//
//	HMAC-SHA256(K_ref, JCS([in, b64url(SHA-256(UTF-8(card id)))]))
//
// in is the source_id or record_id that holds the card. The other app
// computes the refs of its own open book and looks for this one. It refuses,
// wrapping ErrAddressBook, a key that is not 32 bytes, an id that is not a
// lowercase UUID, and a card id a card cannot have (MaxCardIDLen).
func BookRef(refKey []byte, in, cardID string) (string, error) {
	if len(refKey) != KeyLen {
		return "", fmt.Errorf("%w: a %d-byte ref key", ErrAddressBook, len(refKey))
	}
	if !ValidSub(in) {
		return "", fmt.Errorf("%w: the source or record id is not a lowercase UUID", ErrAddressBook)
	}
	if !bookText(cardID, 1, MaxCardIDLen) {
		return "", fmt.Errorf("%w: not a card id", ErrAddressBook)
	}
	digest := sha256.Sum256([]byte(cardID))
	msg, err := JCSArray(in, EncodeB64(digest[:]))
	if err != nil {
		return "", fmt.Errorf("%w: the ref has no text", ErrAddressBook)
	}
	return EncodeB64(bookMAC(refKey, msg)[:bookRefSize]), nil
}

// ValidBookRef reports whether s is spelled as a ref: the strict base64url
// of 16 bytes. An app checks it on a link before it looks for the card.
func ValidBookRef(s string) bool {
	_, err := DecodeB64(s, bookRefSize)
	return err == nil
}
