package platform

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"io"

	"github.com/thehappieco/kit/hpke"
)

// The sealed contents of the address book (section 11.21): the snapshots
// that feed it and the records the person writes.
//
//	aad(i)   = JCS([L, 1, "snapshot", sub, book_id, source_id, seq, i, n])
//	chunk(i) = enc (32) || ct || tag (16) = HPKE.SealBase(pk_b, L + "/snapshot", aad(i), plaintext(i))
//	manifest = JCS([L, 1, "manifest", sub, book_id, source_id, seq, n,
//	                b64url(SHA-256(chunk(1))), ..., b64url(SHA-256(chunk(n)))])
//	tag      = HMAC-SHA256(K_tag, manifest)
//
//	record   = 0x01 || nonce (12) || AES-256-GCM(K_rec, nonce, plaintext,
//	               JCS([L, 1, "record", sub, book_id, record_id, version, dep(1), ..., dep(k)]))
//
// The suite is package hpke's, fixed, and an enc is taken only in its
// canonical spelling, as in key delivery (section 11.12). Every plaintext is
// a padded text of addressbook_text.go, so sizes come in 16 KiB steps.
//
// Base mode does not authenticate the sender: whoever holds pk_b can seal a
// chunk that opens. The tag is what makes a snapshot the feeder's, so a
// reader checks it, the count and every hash before it opens anything, and
// OpenSnapshot is the only function here that opens a chunk.

const (
	// SnapshotInfo is the HPKE info of every snapshot chunk.
	SnapshotInfo = BookLabel + "/snapshot"
	// MaxSnapshotChunks is the most chunks one snapshot may have here. The
	// platform's own cap is lower.
	MaxSnapshotChunks = 1024
	// MaxRecordSources is the most sources one record may rest on.
	MaxRecordSources = 16

	snapshotOver = hpke.EncLen + 16
)

// SnapshotBinding names one snapshot: everything one source holds, at seq.
type SnapshotBinding struct {
	Sub      string // lowercase hyphenated UUID
	BookID   string // lowercase hyphenated UUIDv7
	SourceID string // lowercase hyphenated UUID
	Seq      int    // from 1 to 2^31 - 1, only rising per source
}

func (b SnapshotBinding) check() error {
	if err := checkBook(b.Sub, b.BookID); err != nil {
		return err
	}
	if !ValidSub(b.SourceID) {
		return fmt.Errorf("%w: the source id is not a lowercase UUID", ErrAddressBook)
	}
	if !checkEpoch(b.Seq) {
		return fmt.Errorf("%w: seq out of range", ErrAddressBook)
	}
	return nil
}

// Snapshot is one sealed snapshot, as the platform stores and serves it: its
// chunks in order, the SHA-256 of each, and the tag of the manifest that
// lists them.
type Snapshot struct {
	Chunks [][]byte
	Hashes [][]byte
	Tag    []byte
}

// SnapshotChunkAAD returns the array chunk i of n is sealed under. i counts
// from 1. It refuses, wrapping ErrAddressBook, a binding outside its
// spelling, an n outside 1 to MaxSnapshotChunks and an i outside 1 to n.
func SnapshotChunkAAD(b SnapshotBinding, i, n int) ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	if n < 1 || n > MaxSnapshotChunks || i < 1 || i > n {
		return nil, fmt.Errorf("%w: a chunk's place out of range", ErrAddressBook)
	}
	return bookArray("snapshot", b.Sub, b.BookID, b.SourceID, b.Seq, i, n)
}

// SnapshotManifest returns the array a snapshot's tag covers, from the
// SHA-256 of each chunk, in order. n is the number of hashes.
func SnapshotManifest(b SnapshotBinding, hashes [][]byte) ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	if len(hashes) < 1 || len(hashes) > MaxSnapshotChunks {
		return nil, fmt.Errorf("%w: a snapshot of %d chunks", ErrAddressBook, len(hashes))
	}
	elems := make([]any, 0, 5+len(hashes))
	elems = append(elems, b.Sub, b.BookID, b.SourceID, b.Seq, len(hashes))
	for _, h := range hashes {
		if len(h) != sha256.Size {
			return nil, fmt.Errorf("%w: a chunk hash of %d bytes", ErrAddressBook, len(h))
		}
		elems = append(elems, EncodeB64(h))
	}
	return bookArray("manifest", elems...)
}

// SnapshotTag is the tag of a snapshot under K_tag (BookTagKey).
func SnapshotTag(tagKey []byte, b SnapshotBinding, hashes [][]byte) ([]byte, error) {
	if len(tagKey) != KeyLen {
		return nil, fmt.Errorf("%w: a %d-byte tag key", ErrAddressBook, len(tagKey))
	}
	manifest, err := SnapshotManifest(b, hashes)
	if err != nil {
		return nil, err
	}
	return bookMAC(tagKey, manifest), nil
}

// SealSnapshot is the feeder's server's: it packs the cards into chunks in
// their order, never splitting one (an empty source is one chunk with no
// card), seals each to the book's public key pub and tags them under a key
// derived from feedKey (BookFeedKey). The server cannot open what this
// returns; the plaintexts it built are cleared, and the cards are the
// caller's to drop.
//
// It refuses, wrapping ErrAddressBook, keys and a binding outside their
// spelling and a source of over MaxSnapshotChunks chunks, and, wrapping
// ErrBookPlaintext, a card section 11.21 does not allow, a card id repeated or
// a card too large for a chunk of its own.
func SealSnapshot(pub, feedKey []byte, b SnapshotBinding, cards []BookCard) (Snapshot, error) {
	if err := b.check(); err != nil {
		return Snapshot{}, err
	}
	if err := checkBookPublicKey(pub); err != nil {
		return Snapshot{}, err
	}
	to, err := hpke.ParsePublicKey(pub)
	if err != nil {
		return Snapshot{}, fmt.Errorf("%w: not an X25519 public key", ErrAddressBook)
	}
	tagKey, err := BookTagKey(feedKey, b.Sub, b.BookID)
	if err != nil {
		return Snapshot{}, err
	}
	defer clear(tagKey)
	texts, err := packCards(cards)
	defer func() {
		for _, t := range texts {
			clear(t)
		}
	}()
	if err != nil {
		return Snapshot{}, err
	}
	if len(texts) > MaxSnapshotChunks {
		return Snapshot{}, fmt.Errorf("%w: a source of over %d chunks", ErrAddressBook, MaxSnapshotChunks)
	}
	var s Snapshot
	for i, text := range texts {
		aad, err := SnapshotChunkAAD(b, i+1, len(texts))
		if err != nil {
			return Snapshot{}, err
		}
		enc, ct, err := hpke.Seal(to, []byte(SnapshotInfo), aad, text)
		if err != nil {
			return Snapshot{}, fmt.Errorf("%w: the book's public key gives no shared secret", ErrAddressBook)
		}
		chunk := append(enc, ct...)
		hash := sha256.Sum256(chunk)
		s.Chunks = append(s.Chunks, chunk)
		s.Hashes = append(s.Hashes, hash[:])
	}
	if s.Tag, err = SnapshotTag(tagKey, b, s.Hashes); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}

// CheckSnapshot is the check a reader makes before it opens anything: as
// many chunks as hashes, the tag over the manifest of those hashes under
// K_tag, in constant time, and each chunk's length and hash. Every refusal
// wraps ErrAddressBook, and a snapshot it refuses is dropped whole.
func CheckSnapshot(tagKey []byte, b SnapshotBinding, s Snapshot) error {
	if len(s.Chunks) != len(s.Hashes) {
		return fmt.Errorf("%w: a snapshot with a chunk missing or to spare", ErrAddressBook)
	}
	want, err := SnapshotTag(tagKey, b, s.Hashes)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(want, s.Tag) != 1 {
		return fmt.Errorf("%w: the snapshot's tag does not hold", ErrAddressBook)
	}
	for i, chunk := range s.Chunks {
		if !paddedLen(len(chunk) - snapshotOver) {
			return fmt.Errorf("%w: a chunk of a length no chunk has", ErrAddressBook)
		}
		hash := sha256.Sum256(chunk)
		if subtle.ConstantTimeCompare(hash[:], s.Hashes[i]) != 1 {
			return fmt.Errorf("%w: a chunk is not the manifest's", ErrAddressBook)
		}
	}
	return nil
}

// OpenSnapshot is the reader: it runs CheckSnapshot under the tag key it
// derives from sk_b, and only then opens the chunks with sk_b, in order, and
// reads their cards. One chunk that does not open or read drops the whole
// snapshot: the first wraps ErrAddressBook, the second ErrBookPlaintext, and
// no card is returned. Of a card id repeated anywhere in the source, the
// first card is returned.
func OpenSnapshot(sk []byte, b SnapshotBinding, s Snapshot) ([]BookCard, error) {
	feedKey, err := BookFeedKey(sk, b.Sub, b.BookID)
	if err != nil {
		return nil, err
	}
	defer clear(feedKey)
	tagKey, err := BookTagKey(feedKey, b.Sub, b.BookID)
	if err != nil {
		return nil, err
	}
	defer clear(tagKey)
	if err := CheckSnapshot(tagKey, b, s); err != nil {
		return nil, err
	}
	priv, err := hpke.ParsePrivateKey(sk)
	if err != nil {
		return nil, fmt.Errorf("%w: not an X25519 private key", ErrAddressBook)
	}
	cards := []BookCard{}
	for i, chunk := range s.Chunks {
		aad, err := SnapshotChunkAAD(b, i+1, len(s.Chunks))
		if err != nil {
			return nil, err
		}
		enc := chunk[:hpke.EncLen]
		if !canonicalX25519(enc) {
			return nil, fmt.Errorf("%w: enc is not a canonical X25519 encoding", ErrAddressBook)
		}
		text, err := hpke.Open(priv, enc, []byte(SnapshotInfo), aad, chunk[hpke.EncLen:])
		if err != nil {
			return nil, fmt.Errorf("%w: a chunk did not open", ErrAddressBook)
		}
		some, err := DecodeBookChunk(text)
		clear(text)
		if err != nil {
			return nil, err
		}
		cards = append(cards, some...)
	}
	return UniqueBookCards(cards), nil
}

// BookRecordBinding names one version of one record, and the sources it
// rests on.
type BookRecordBinding struct {
	Sub      string // lowercase hyphenated UUID
	BookID   string // lowercase hyphenated UUIDv7
	RecordID string // lowercase hyphenated UUIDv7
	Version  int    // from 1 to 2^31 - 1
	// Sources are the source ids the record rests on, sorted and without
	// repeats: none for the person's own cards. The platform deletes the
	// record with any of them. They must name every source the record's refs
	// are in, and every source an address or a number was taken from: a
	// writer takes them from BookRecordSources, or BookRecordSourcesFrom for
	// the second, never by hand.
	Sources []string
}

// BookRecordAAD returns the array a record is sealed under. It refuses,
// wrapping ErrAddressBook, a binding outside its spelling, over
// MaxRecordSources sources, and sources that are not in ascending order or
// repeat: it never sorts them, since the platform stores them as given.
func BookRecordAAD(b BookRecordBinding) ([]byte, error) {
	if err := checkBook(b.Sub, b.BookID); err != nil {
		return nil, err
	}
	if !validUUIDv7(b.RecordID) {
		return nil, fmt.Errorf("%w: the record id is not a lowercase UUIDv7", ErrAddressBook)
	}
	if !checkEpoch(b.Version) {
		return nil, fmt.Errorf("%w: version out of range", ErrAddressBook)
	}
	if len(b.Sources) > MaxRecordSources {
		return nil, fmt.Errorf("%w: a record on %d sources", ErrAddressBook, len(b.Sources))
	}
	elems := make([]any, 0, 4+len(b.Sources))
	elems = append(elems, b.Sub, b.BookID, b.RecordID, b.Version)
	for i, s := range b.Sources {
		if !ValidSub(s) {
			return nil, fmt.Errorf("%w: a source id is not a lowercase UUID", ErrAddressBook)
		}
		if i > 0 && b.Sources[i-1] >= s {
			return nil, fmt.Errorf("%w: the sources are not sorted, or repeat", ErrAddressBook)
		}
		elems = append(elems, s)
	}
	return bookArray("record", elems...)
}

// SealBookRecord seals one version of a record under K_rec (BookRecordsKey),
// with a nonce read from r (crypto/rand when r is nil). It refuses, wrapping
// ErrBookPlaintext, a record section 11.21 does not allow, and, wrapping
// ErrAddressBook, a key that is not 32 bytes, a binding with no AAD, and a
// ref in a source the binding does not name, as far as an id shows it
// (BookRecordSources and BookRecordSourcesFrom give the list). Nothing here
// can tell that an address or a number was taken from a source left unnamed.
func SealBookRecord(r io.Reader, recordsKey []byte, b BookRecordBinding, record BookRecord) ([]byte, error) {
	if len(recordsKey) != KeyLen {
		return nil, fmt.Errorf("%w: a %d-byte records key", ErrAddressBook, len(recordsKey))
	}
	aad, err := BookRecordAAD(b)
	if err != nil {
		return nil, err
	}
	text, err := EncodeBookRecord(record)
	if err != nil {
		return nil, err
	}
	defer clear(text)
	if err := record.checkSources(b.Sources); err != nil {
		return nil, err
	}
	return sealBookGCM(r, recordsKey, aad, text)
}

// OpenBookRecord opens one version of a record and reads it. A record that
// does not open wraps ErrAddressBook, one that opens to something else
// ErrBookPlaintext; either is reported to the person, never treated as a
// record that is not there. Of a card id repeated, the first card is returned.
func OpenBookRecord(recordsKey, sealed []byte, b BookRecordBinding) (BookRecord, error) {
	if len(recordsKey) != KeyLen {
		return BookRecord{}, fmt.Errorf("%w: a %d-byte records key", ErrAddressBook, len(recordsKey))
	}
	aad, err := BookRecordAAD(b)
	if err != nil {
		return BookRecord{}, err
	}
	if !paddedLen(len(sealed) - bookGCMOver) {
		return BookRecord{}, fmt.Errorf("%w: a record of a length no record has", ErrAddressBook)
	}
	text, err := openBookGCM(recordsKey, aad, sealed)
	if err != nil {
		return BookRecord{}, err
	}
	defer clear(text)
	r, err := DecodeBookRecord(text)
	if r.Kind == BookRecordCards {
		r.Cards = UniqueBookCards(r.Cards)
	}
	return r, err
}
