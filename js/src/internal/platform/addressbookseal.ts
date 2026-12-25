// The sealed contents of the address book (SPEC section 11.21): the
// snapshots that feed it and the records the person writes.
//
//   aad(i)   = JCS([L, 1, "snapshot", sub, book_id, source_id, seq, i, n])
//   chunk(i) = enc (32) || ct || tag (16) = HPKE.SealBase(pk_b, L + "/snapshot", aad(i), plaintext(i))
//   manifest = JCS([L, 1, "manifest", sub, book_id, source_id, seq, n,
//                   b64url(SHA-256(chunk(1))), ..., b64url(SHA-256(chunk(n)))])
//   tag      = HMAC-SHA256(K_tag, manifest)
//
//   record   = 0x01 || nonce (12) || AES-256-GCM(K_rec, nonce, plaintext,
//                  JCS([L, 1, "record", sub, book_id, record_id, version, dep(1), ..., dep(k)]))
//
// The rule it enforces: base mode does not authenticate the sender, so
// whoever holds pk_b can seal a chunk that opens. The tag is what makes a
// snapshot the feeder's, so a reader checks it, the count and every hash
// before it opens anything, and openSnapshot is the only function here that
// opens a chunk.
//
// A refusal is PlatformError address_book, or book_plaintext for a card or
// record outside its bounds and for a seal that opens to something else. An
// engine without X25519 is the hpke module's HPKEError, as in key delivery.
// The same in Go: profiles/platform addressbook_seal.go.

import { encodeUTF8, equal, toBase64URL, type Bytes } from '../../bytes.js'
import { HPKEError } from '../../errors.js'
import { zero } from '../zero.js'
import {
  bookArray,
  bookFeedKey,
  bookMAC,
  bookTagKey,
  checkBook,
  GCM_OVERHEAD,
  importBookKey,
  isUUIDv7,
  LABEL_ADDRESS_BOOK,
  openBookGCM,
  refuse,
  sealBookGCM,
  sha256,
} from './addressbook.js'
import { checkRecordSources, MAX_RECORD_SOURCES, uniqueBookCards } from './addressbookread.js'
import { decodeBookChunk, decodeBookRecord, encodeBookRecord, isPaddedLen, packCards, type BookCard, type BookRecord } from './addressbooktext.js'
import { ENC_LEN, openBase, sealBase, TAG_LEN } from './hpkebase.js'
import { isEpoch, isSub } from './rootwrap.js'
import { checkX25519PublicKey, engineError, isCanonicalX25519, lacksX25519, x25519PublicFromKey } from './x25519.js'

/** SNAPSHOT_INFO is the HPKE info of every snapshot chunk. */
export const SNAPSHOT_INFO = `${LABEL_ADDRESS_BOOK}/snapshot`

/** MAX_SNAPSHOT_CHUNKS is the most chunks one snapshot may have here; the platform's own cap is lower. */
export const MAX_SNAPSHOT_CHUNKS = 1024

/** SnapshotBinding names one snapshot: everything one source holds, at seq. */
export interface SnapshotBinding {
  /** The account id, lowercase and hyphenated. */
  sub: string
  /** A lowercase UUIDv7. */
  bookId: string
  /** A lowercase UUID. */
  sourceId: string
  /** From 1 to 2^31 - 1, only rising per source. */
  seq: number
}

/** Snapshot is one sealed snapshot, as the platform stores and serves it: its chunks in order, the SHA-256 of each, and the tag. */
export interface Snapshot {
  chunks: Uint8Array[]
  hashes: Uint8Array[]
  tag: Uint8Array
}

function checkSnapshotBinding(b: SnapshotBinding): void {
  if (typeof b !== 'object' || b === null) refuse('no binding')
  checkBook(b.sub, b.bookId)
  if (!isSub(b.sourceId)) refuse('the source id is not a lowercase UUID')
  if (!isEpoch(b.seq)) refuse('seq out of range')
}

/** snapshotChunkAAD is the AAD text of chunk i of n; i counts from 1. */
export function snapshotChunkAAD(b: SnapshotBinding, i: number, n: number): string {
  checkSnapshotBinding(b)
  if (!isEpoch(i) || !isEpoch(n) || n > MAX_SNAPSHOT_CHUNKS || i > n) refuse("a chunk's place out of range")
  return bookArray('snapshot', b.sub, b.bookId, b.sourceId, b.seq, i, n)
}

/** snapshotManifest is the text a snapshot's tag covers, from the SHA-256 of each chunk, in order; n is their number. */
export function snapshotManifest(b: SnapshotBinding, hashes: readonly Uint8Array[]): string {
  checkSnapshotBinding(b)
  if (!Array.isArray(hashes) || hashes.length < 1 || hashes.length > MAX_SNAPSHOT_CHUNKS) refuse('a snapshot of no chunk, or of too many')
  const texts = Array.from(hashes as readonly Uint8Array[], (h) => {
    if (!(h instanceof Uint8Array) || h.length !== 32) refuse('a chunk hash is 32 bytes')
    return toBase64URL(new Uint8Array(h))
  })
  return bookArray('manifest', b.sub, b.bookId, b.sourceId, b.seq, texts.length, ...texts)
}

/** snapshotTag is the tag of a snapshot under K_tag (bookTagKey). */
export async function snapshotTag(tagKey: CryptoKey | Uint8Array, b: SnapshotBinding, hashes: readonly Uint8Array[]): Promise<Bytes> {
  return bookMAC(tagKey, snapshotManifest(b, hashes))
}

/**
 * sealSnapshot is the feeder's: it packs the cards into chunks in their
 * order, never splitting one (an empty source is one chunk with no card),
 * seals each to the book's public key and tags them under a key derived from
 * feedKey (bookFeedKey). The plaintexts it built are zeroed.
 */
export async function sealSnapshot(pub: Uint8Array, feedKey: Uint8Array, b: SnapshotBinding, cards: readonly BookCard[]): Promise<Snapshot> {
  checkSnapshotBinding(b)
  await checkX25519PublicKey(pub, 'address_book')
  const tagKey = await bookTagKey(feedKey, b.sub, b.bookId)
  const texts = packCards(cards)
  try {
    if (texts.length > MAX_SNAPSHOT_CHUNKS) refuse('a source of too many chunks')
    const chunks: Bytes[] = []
    const hashes: Bytes[] = []
    for (const [i, text] of texts.entries()) {
      const aad = encodeUTF8(snapshotChunkAAD(b, i + 1, texts.length))
      let chunk: Bytes
      try {
        chunk = await sealBase(new Uint8Array(pub), encodeUTF8(SNAPSHOT_INFO), aad, text)
      } catch (err) {
        // An HPKEError is the engine's, which made no ephemeral key: not a
        // verdict on pub.
        if (err instanceof HPKEError || lacksX25519(err)) throw engineError(err)
        return refuse("a chunk could not be sealed to the book's public key")
      }
      chunks.push(chunk)
      hashes.push(await sha256(chunk))
    }
    return { chunks, hashes, tag: await snapshotTag(tagKey, b, hashes) }
  } finally {
    zero(...texts)
  }
}

/**
 * checkSnapshot is the check a reader makes before it opens anything: as
 * many chunks as hashes, the tag over the manifest of those hashes under
 * K_tag, in constant time, and each chunk's length and hash. A snapshot it
 * refuses is dropped whole.
 */
export async function checkSnapshot(tagKey: CryptoKey | Uint8Array, b: SnapshotBinding, s: Snapshot): Promise<void> {
  if (typeof s !== 'object' || s === null || !Array.isArray(s.chunks) || !Array.isArray(s.hashes)) refuse('no snapshot')
  if (s.chunks.length !== s.hashes.length) refuse('a snapshot with a chunk missing or to spare')
  const want = await snapshotTag(tagKey, b, s.hashes)
  if (!(s.tag instanceof Uint8Array) || !equal(want, new Uint8Array(s.tag))) refuse("the snapshot's tag does not hold")
  for (let i = 0; i < s.chunks.length; i++) {
    const chunk = s.chunks[i]
    if (!(chunk instanceof Uint8Array) || !isPaddedLen(chunk.length - ENC_LEN - TAG_LEN)) refuse('a chunk of a length no chunk has')
    if (!equal(await sha256(chunk), new Uint8Array(s.hashes[i]))) refuse("a chunk is not the manifest's")
  }
}

function copySnapshot(s: Snapshot): Snapshot {
  if (typeof s !== 'object' || s === null || !Array.isArray(s.chunks) || !Array.isArray(s.hashes)) refuse('no snapshot')
  const copy = (b: unknown): Uint8Array => (b instanceof Uint8Array ? new Uint8Array(b) : refuse('a snapshot of something other than bytes'))
  return { chunks: Array.from(s.chunks, copy), hashes: Array.from(s.hashes, copy), tag: copy(s.tag) }
}

/**
 * openSnapshot is the reader: it runs checkSnapshot under the tag key it
 * derives from sk_b, and only then opens the chunks with sk_b, in order, and
 * reads their cards. One chunk that does not open (address_book) or read
 * (book_plaintext) drops the whole snapshot: no card is returned. Of a card
 * id repeated anywhere in the source, the first card is returned.
 */
export async function openSnapshot(sk: Uint8Array, b: SnapshotBinding, s: Snapshot): Promise<BookCard[]> {
  checkSnapshotBinding(b)
  const feedKey = await bookFeedKey(sk, b.sub, b.bookId)
  let tagKey: CryptoKey
  try {
    tagKey = await bookTagKey(feedKey, b.sub, b.bookId)
  } finally {
    zero(feedKey)
  }
  // What is checked is what is opened, whatever the caller does with its
  // arrays while the checks run.
  const own = copySnapshot(s)
  await checkSnapshot(tagKey, b, own)
  const priv = await importBookKey(sk)
  const pub = await x25519PublicFromKey(priv)
  const out: BookCard[] = []
  for (const [i, chunk] of own.chunks.entries()) {
    const aad = encodeUTF8(snapshotChunkAAD(b, i + 1, own.chunks.length))
    if (!isCanonicalX25519(chunk.subarray(0, ENC_LEN))) refuse('enc is not a canonical X25519 encoding')
    let text: Bytes
    try {
      text = await openBase(priv, pub, chunk as Bytes, encodeUTF8(SNAPSHOT_INFO), aad)
    } catch (err) {
      if (lacksX25519(err)) throw engineError(err)
      return refuse('a chunk did not open')
    }
    try {
      for (const c of decodeBookChunk(text)) out.push(c)
    } finally {
      zero(text)
    }
  }
  return uniqueBookCards(out)
}

/** BookRecordBinding names one version of one record, and the sources it rests on. */
export interface BookRecordBinding {
  /** The account id, lowercase and hyphenated. */
  sub: string
  /** A lowercase UUIDv7. */
  bookId: string
  /** A lowercase UUIDv7. */
  recordId: string
  /** From 1 to 2^31 - 1. */
  version: number
  /**
   * The source ids the record rests on, sorted and without repeats: none for
   * the person's own cards. The platform deletes the record with any of
   * them. They must name every source the record's refs are in, and every
   * source an address or a number was taken from: a writer takes them from
   * bookRecordSources, or bookRecordSourcesFrom for the second, never by
   * hand.
   */
  sources: readonly string[]
}

/**
 * bookRecordAAD is the AAD text of a record. Sources that are not in
 * ascending order or repeat are refused, never sorted, since the platform
 * stores them as given.
 */
export function bookRecordAAD(b: BookRecordBinding): string {
  if (typeof b !== 'object' || b === null) refuse('no binding')
  checkBook(b.sub, b.bookId)
  if (!isUUIDv7(b.recordId)) refuse('the record id is not a lowercase UUIDv7')
  if (!isEpoch(b.version)) refuse('version out of range')
  if (!Array.isArray(b.sources) || b.sources.length > MAX_RECORD_SOURCES) refuse('no sources, or too many')
  const sources = Array.from(b.sources as readonly unknown[], (s) => (isSub(s) ? s : refuse('a source id is not a lowercase UUID')))
  // All are lowercase ASCII, so < is Go's byte order.
  for (let i = 1; i < sources.length; i++) if (!(sources[i - 1] < sources[i])) refuse('the sources are not sorted, or repeat')
  return bookArray('record', b.sub, b.bookId, b.recordId, b.version, ...sources)
}

/**
 * sealBookRecord seals one version of a record under K_rec (bookRecordsKey),
 * with a fresh nonce. A ref in a source the binding does not name is refused,
 * as far as an id shows it: bookRecordSources and bookRecordSourcesFrom give
 * the list. Nothing here can tell that an address or a number was taken from
 * a source left unnamed.
 */
export async function sealBookRecord(recordsKey: CryptoKey | Uint8Array, b: BookRecordBinding, record: BookRecord): Promise<Bytes> {
  const aad = bookRecordAAD(b)
  const text = encodeBookRecord(record)
  try {
    checkRecordSources(record, b.sources)
    return await sealBookGCM(recordsKey, aad, text)
  } finally {
    zero(text)
  }
}

/**
 * openBookRecord opens one version of a record and reads it. One that does
 * not open is address_book, one that opens to something else book_plaintext;
 * either is reported to the person, never treated as a record that is not
 * there. Of a card id repeated, the first card is returned.
 */
export async function openBookRecord(recordsKey: CryptoKey | Uint8Array, sealed: Uint8Array, b: BookRecordBinding): Promise<BookRecord> {
  const aad = bookRecordAAD(b)
  if (!(sealed instanceof Uint8Array) || !isPaddedLen(sealed.length - GCM_OVERHEAD)) refuse('a record of a length no record has')
  const text = await openBookGCM(recordsKey, aad, sealed)
  try {
    const r = decodeBookRecord(text)
    return r.kind === 'cards' ? { ...r, cards: uniqueBookCards(r.cards) } : r
  } finally {
    zero(text)
  }
}
