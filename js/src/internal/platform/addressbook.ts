// The address book (SPEC section 11.21): one book of contacts per account,
// which the person's own pages read and write and no server can read. This
// module holds its keys, the grant that gives an app the book's key, the
// answer to the feeder's challenge, and the name of a contact between the
// apps; addressbookseal.ts holds the snapshots and records, and
// addressbooktext.ts what is inside them.
//
//   L      = "thehappie-id/v1/address-book"
//   sk_b   = HKDF(root, L, JCS(["book-key", sub, book_id]))      an X25519 private key
//   pk_b   = X25519(sk_b, 9)
//   K_feed = HKDF(sk_b, L, JCS(["feed", sub, book_id]))          the feeder's server
//   K_rec  = HKDF(sk_b, L, JCS(["records", sub, book_id]))       what the person writes
//   K_ref  = HKDF(sk_b, L, JCS(["ref", sub, book_id]))           naming a contact
//   K_tag  = HKDF(K_feed, L, JCS(["feed-tag", sub, book_id]))    a snapshot's tag
//
//   K_grant = HKDF(sk_p, L, JCS(["grant", sub, book_id, product_key_id, grant_id]))
//   grant   = 0x01 || nonce (12) || AES-256-GCM(K_grant, nonce, sk_b,
//                 JCS([L, 1, "grant", sub, book_id, product_key_id, grant_id]))     61 bytes
//
//   accept  = HMAC-SHA256(c, JCS([L, 1, "feed-accept", sub, book_id,
//                                 b64url(pk_b), b64url(SHA-256(K_feed))]))
//   ref     = b64url(HMAC-SHA256(K_ref, JCS([in, b64url(SHA-256(UTF-8(card id)))]))[0:16])
//
// The rule it enforces: whoever writes into the book proves a key only the
// person's pages hold. A grant opens only with the product's private key
// sk_p, never with a public one, so nobody can plant a book of their own.
// Everything is bound to the account and the book.
//
// sk_b and K_feed are handed out as raw bytes, because the page must seal
// the first into its vault and give the second to its server; the caller
// zeroes them. K_rec, K_ref and K_tag stay in the page and are
// non-extractable CryptoKeys; the functions that take one also take 32 raw
// bytes. Every buffer that carries a key in between is zeroed.
//
// Every refusal is PlatformError address_book. An engine without X25519 is
// not a verdict on any input: the hpke module's HPKEError invalid_key, its
// cause the engine's error, passes through, as in key delivery. The same in
// Go: profiles/platform addressbook.go.

import { encodeUTF8, equal, fromBase64URL, toBase64URL, type Bytes } from '../../bytes.js'
import { PlatformError } from '../../errors.js'
import { canonicalJSON } from '../../jcs.js'
import { zero } from '../zero.js'
import { isBookText, MAX_CARD_ID_LEN } from './addressbooktext.js'
import { isProductKeyId } from './keydelivery.js'
import { ROOT_LEN } from './profile.js'
import { isSub } from './rootwrap.js'
import { checkX25519PublicKey, engineError, importX25519PrivateKey, lacksX25519, x25519PublicFromKey } from './x25519.js'

/** LABEL_ADDRESS_BOOK is L: the HKDF salt of every key of the book, and the first element of every array it seals or signs under. */
export const LABEL_ADDRESS_BOOK = 'thehappie-id/v1/address-book'

/** BOOK_GRANT_LEN is the length of every grant: 0x01, the nonce, the ciphertext of sk_b and the tag. */
export const BOOK_GRANT_LEN = 61

/** FEED_CHALLENGE_LEN is the length of the feeder's challenge. */
export const FEED_CHALLENGE_LEN = 32

/** FEED_ACCEPT_LEN is the length of the answer to it, and of a snapshot's tag. */
export const FEED_ACCEPT_LEN = 32

/** BOOK_REF_LEN is the length of a contact's ref, base64url of 16 bytes. */
export const BOOK_REF_LEN = 22

const VERSION = 1
const GCM_VERSION = 0x01
const NONCE_LEN = 12
const KEY_LEN = 32
const REF_BYTES = 16

/** GCM_OVERHEAD is what a grant or a record adds to its plaintext. */
export const GCM_OVERHEAD = 1 + NONCE_LEN + 16

const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/

export function refuse(why: string): never {
  throw new PlatformError(why, 'address_book')
}

/**
 * isUUIDv7 says whether s is a UUIDv7 as lowercase hyphenated text. The
 * feeder orders book ids by their time, so the version and the variant are
 * checked where the protocol says UUIDv7; other ids are checked for their
 * spelling alone (isSub).
 */
export function isUUIDv7(s: unknown): s is string {
  return typeof s === 'string' && UUID_V7.test(s)
}

export function checkBook(sub: string, bookId: string): void {
  if (!isSub(sub)) refuse('the sub is not a lowercase UUID')
  if (!isUUIDv7(bookId)) refuse('the book id is not a lowercase UUIDv7')
}

/**
 * bookArray is JCS([L, 1, kind, ...]), the text the book's seals carry as
 * additional data and its MACs cover. Every caller has checked each element,
 * so all are drawn from the restricted alphabet of section 11.1.
 */
export function bookArray(kind: string, ...elems: (string | number)[]): string {
  return canonicalJSON([LABEL_ADDRESS_BOOK, VERSION, kind, ...elems])
}

function keyBytes(key: unknown, what: string): Uint8Array {
  if (!(key instanceof Uint8Array) || key.length !== KEY_LEN) refuse(`${what}: not 32 bytes`)
  return key
}

/** bookHKDF is HKDF(ikm, L, JCS(elems)), 32 bytes for the caller to zero. */
async function bookHKDF(ikm: Uint8Array, ...elems: string[]): Promise<Bytes> {
  const copy = new Uint8Array(ikm) as Bytes
  try {
    const base = await crypto.subtle.importKey('raw', copy, 'HKDF', false, ['deriveBits'])
    return new Uint8Array(
      await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: encodeUTF8(LABEL_ADDRESS_BOOK), info: encodeUTF8(canonicalJSON(elems)) }, base, 256),
    )
  } finally {
    zero(copy)
  }
}

async function subkey(ikm: Uint8Array, use: string, sub: string, bookId: string): Promise<Bytes> {
  keyBytes(ikm, 'the key')
  checkBook(sub, bookId)
  return bookHKDF(ikm, use, sub, bookId)
}

/** BookKey is the book's pair; sk is for the caller to zero. */
export interface BookKey {
  sk: Bytes
  pub: Bytes
}

/**
 * deriveBookKey derives the book's X25519 pair from the account root, on the
 * id. page. It refuses a root that is not 32 bytes, a sub that is not a
 * lowercase UUID and a book id that is not a lowercase UUIDv7. The platform
 * must never be sent pub.
 */
export async function deriveBookKey(root: Uint8Array, sub: string, bookId: string): Promise<BookKey> {
  if (!(root instanceof Uint8Array) || root.length !== ROOT_LEN) refuse('a root is 32 bytes')
  const sk = await subkey(root, 'book-key', sub, bookId)
  try {
    return { sk, pub: await bookPublicKey(sk) }
  } catch (err) {
    zero(sk)
    throw err
  }
}

/** bookPublicKey is pk_b, the public half of sk_b, for a page that opened its grant. Any 32 bytes are a private key. */
export async function bookPublicKey(sk: Uint8Array): Promise<Bytes> {
  return x25519PublicFromKey(await importBookKey(sk))
}

/** importBookKey imports sk_b, non-extractable, for the exchange. */
export async function importBookKey(sk: Uint8Array): Promise<CryptoKey> {
  keyBytes(sk, "the book's key")
  try {
    return await importX25519PrivateKey(sk)
  } catch (err) {
    if (lacksX25519(err)) throw engineError(err)
    // Every engine takes any 32 bytes (x25519.ts).
    return refuse("the engine refuses the book's key")
  }
}

/** bookFeedKey is K_feed, which the page gives its server; the caller zeroes it. It opens nothing. */
export function bookFeedKey(sk: Uint8Array, sub: string, bookId: string): Promise<Bytes> {
  return subkey(sk, 'feed', sub, bookId)
}

/** bookRecordsKey is K_rec, non-extractable: it seals and opens the person's records. */
export async function bookRecordsKey(sk: Uint8Array, sub: string, bookId: string): Promise<CryptoKey> {
  const raw = await subkey(sk, 'records', sub, bookId)
  try {
    return await gcmKey(raw)
  } finally {
    zero(raw)
  }
}

/** bookRefKey is K_ref, non-extractable: it names a contact between the apps (bookRef). */
export async function bookRefKey(sk: Uint8Array, sub: string, bookId: string): Promise<CryptoKey> {
  const raw = await subkey(sk, 'ref', sub, bookId)
  try {
    return await macKey(raw)
  } finally {
    zero(raw)
  }
}

/** bookTagKey is K_tag, derived from K_feed, non-extractable: the key of a snapshot's tag. */
export async function bookTagKey(feedKey: Uint8Array, sub: string, bookId: string): Promise<CryptoKey> {
  const raw = await subkey(feedKey, 'feed-tag', sub, bookId)
  try {
    return await macKey(raw)
  } finally {
    zero(raw)
  }
}

/** importRaw imports 32 raw bytes as a non-extractable key, and zeroes the copy it gives the engine. */
async function importRaw(key: Uint8Array, algorithm: Algorithm | HmacImportParams, usages: KeyUsage[]): Promise<CryptoKey> {
  const raw = new Uint8Array(keyBytes(key, 'the key'))
  try {
    return await crypto.subtle.importKey('raw', raw, algorithm, false, usages)
  } finally {
    zero(raw)
  }
}

/**
 * gcmKey takes a derived CryptoKey as it is, or imports 32 raw bytes as a
 * non-extractable AES-GCM key. A CryptoKey must be 256-bit AES-GCM, as Go's
 * keys are.
 */
export async function gcmKey(key: CryptoKey | Uint8Array): Promise<CryptoKey> {
  if (key instanceof Uint8Array) {
    return importRaw(key, { name: 'AES-GCM' }, ['encrypt', 'decrypt'])
  }
  if (!(key instanceof CryptoKey) || key.algorithm.name !== 'AES-GCM' || (key.algorithm as AesKeyAlgorithm).length !== 256) {
    refuse('not a 256-bit AES-GCM key or 32 bytes')
  }
  return key
}

/** macKey is gcmKey for HMAC-SHA256. */
async function macKey(key: CryptoKey | Uint8Array): Promise<CryptoKey> {
  if (key instanceof Uint8Array) {
    return importRaw(key, { name: 'HMAC', hash: 'SHA-256' }, ['sign'])
  }
  const alg = key instanceof CryptoKey ? (key.algorithm as HmacKeyAlgorithm) : undefined
  if (alg?.name !== 'HMAC' || alg.hash.name !== 'SHA-256' || alg.length !== 256) refuse('not a 256-bit HMAC-SHA256 key or 32 bytes')
  return key as CryptoKey
}

/** bookMAC is HMAC-SHA256 of an array's text. */
export async function bookMAC(key: CryptoKey | Uint8Array, text: string): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.sign('HMAC', await macKey(key), encodeUTF8(text)))
}

export async function sha256(b: Uint8Array): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(b)))
}

/** sealBookGCM is GCM(key, aad, plaintext), 0x01 || nonce || AES-256-GCM, with one 12-byte draw from crypto.getRandomValues. */
export async function sealBookGCM(key: CryptoKey | Uint8Array, aad: string, plaintext: Bytes): Promise<Bytes> {
  const k = await gcmKey(key)
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LEN))
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: encodeUTF8(aad), tagLength: 128 }, k, plaintext))
  const out = new Uint8Array(1 + NONCE_LEN + ct.length)
  out[0] = GCM_VERSION
  out.set(nonce, 1)
  out.set(ct, 1 + NONCE_LEN)
  return out
}

export async function openBookGCM(key: CryptoKey | Uint8Array, aad: string, sealed: Uint8Array): Promise<Bytes> {
  if (sealed.length < GCM_OVERHEAD || sealed[0] !== GCM_VERSION) refuse('too short, or an unknown version')
  const k = await gcmKey(key)
  const s = new Uint8Array(sealed)
  try {
    return new Uint8Array(
      await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: s.subarray(1, 1 + NONCE_LEN), additionalData: encodeUTF8(aad), tagLength: 128 },
        k,
        s.subarray(1 + NONCE_LEN),
      ),
    )
  } catch {
    return refuse('it did not open')
  }
}

/** BookGrantBinding is what a grant is bound to, through its key and its AAD alike. */
export interface BookGrantBinding {
  /** The account id, lowercase and hyphenated. */
  sub: string
  /** A lowercase UUIDv7. */
  bookId: string
  /** product + ":" + decimal(epoch), for example "wappie:1". */
  productKeyId: string
  /** A lowercase UUID, new each time the app is allowed. */
  grantId: string
}

/** bookGrantAAD is the AAD text of a grant. A binding outside its spelling is refused. */
export function bookGrantAAD(b: BookGrantBinding): string {
  if (typeof b !== 'object' || b === null) refuse('no binding')
  checkBook(b.sub, b.bookId)
  if (!isProductKeyId(b.productKeyId)) refuse('the product key id is not product:epoch')
  if (!isSub(b.grantId)) refuse('the grant id is not a lowercase UUID')
  return bookArray('grant', b.sub, b.bookId, b.productKeyId, b.grantId)
}

async function grantKey(skP: Uint8Array, b: BookGrantBinding): Promise<Bytes> {
  keyBytes(skP, "the product's private key")
  return bookHKDF(skP, 'grant', b.sub, b.bookId, b.productKeyId, b.grantId)
}

/**
 * sealBookGrant is the id. page's: it seals sk_b, the book's private key,
 * for the app whose product private key is skP. The new grant is opened
 * again and compared before it is returned (the self-test), since a grant
 * sealed wrong stores and travels fine and is found out only by the app.
 */
export async function sealBookGrant(skP: Uint8Array, skB: Uint8Array, b: BookGrantBinding): Promise<Bytes> {
  keyBytes(skB, "the book's key")
  const aad = bookGrantAAD(b)
  const key = await grantKey(skP, b)
  const plain = new Uint8Array(skB)
  let back: Bytes | undefined
  try {
    const grant = await sealBookGCM(key, aad, plain)
    try {
      back = await openBookGrant(skP, grant, b)
    } catch {
      refuse('the new grant failed its self-test')
    }
    if (!equal(back, plain)) refuse('the new grant failed its self-test')
    return grant
  } finally {
    zero(key, plain, back)
  }
}

/**
 * openBookGrant is the app's page's: it opens a grant with the product
 * private key it was delivered (openProductKey) and returns sk_b, for the
 * caller to zero once its vault holds it. Another account, book, product
 * key, grant id or key, another length and altered bytes are not told apart.
 */
export async function openBookGrant(skP: Uint8Array, grant: Uint8Array, b: BookGrantBinding): Promise<Bytes> {
  if (!(grant instanceof Uint8Array) || grant.length !== BOOK_GRANT_LEN) refuse('a grant is 61 bytes')
  const aad = bookGrantAAD(b)
  const key = await grantKey(skP, b)
  try {
    return await openBookGCM(key, aad, grant)
  } finally {
    zero(key)
  }
}

/**
 * feedAccept is the feeder's page's answer to its server's challenge, the 32
 * bytes the page opened from the seal to its own account key (the feeder's
 * profile, not this one). It proves that the page that gives the server pub
 * and feedKey holds that account key.
 */
export async function feedAccept(challenge: Uint8Array, pub: Uint8Array, feedKey: Uint8Array, sub: string, bookId: string): Promise<Bytes> {
  keyBytes(challenge, 'the challenge')
  keyBytes(feedKey, 'the feed key')
  checkBook(sub, bookId)
  await checkX25519PublicKey(pub, 'address_book')
  const digest = toBase64URL(await sha256(feedKey))
  return bookMAC(challenge, bookArray('feed-accept', sub, bookId, toBase64URL(new Uint8Array(pub)), digest))
}

/**
 * checkFeedAccept is the server's check of an answer, in constant time.
 * Only an answer that passes lets it pin (bookId, pub, feedKey).
 */
export async function checkFeedAccept(
  challenge: Uint8Array,
  accept: Uint8Array,
  pub: Uint8Array,
  feedKey: Uint8Array,
  sub: string,
  bookId: string,
): Promise<void> {
  const want = await feedAccept(challenge, pub, feedKey, sub, bookId)
  if (!(accept instanceof Uint8Array) || !equal(want, new Uint8Array(accept))) refuse("the answer is not this challenge's")
}

/**
 * bookRef names a contact in a link from one app to the other: 22
 * characters. holder is the source_id or record_id that holds the card. The
 * other app computes the refs of its own open book and looks for this one.
 * It refuses an id that is not a lowercase UUID and a card id a card cannot
 * have.
 */
export async function bookRef(refKey: CryptoKey | Uint8Array, holder: string, cardId: string): Promise<string> {
  if (!isSub(holder)) refuse('the source or record id is not a lowercase UUID')
  if (!isBookText(cardId, 1, MAX_CARD_ID_LEN)) refuse('not a card id')
  const digest = toBase64URL(await sha256(encodeUTF8(cardId)))
  const mac = await bookMAC(refKey, canonicalJSON([holder, digest]))
  return toBase64URL(mac.slice(0, REF_BYTES))
}

/** isBookRef says whether s is spelled as a ref: the strict base64url of 16 bytes. */
export function isBookRef(s: unknown): s is string {
  if (typeof s !== 'string' || s.length !== BOOK_REF_LEN) return false
  try {
    fromBase64URL(s, REF_BYTES)
    return true
  } catch {
    return false
  }
}
