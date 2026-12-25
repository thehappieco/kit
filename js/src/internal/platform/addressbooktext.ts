// The plaintext of the address book (SPEC section 11.21): what is inside a
// snapshot chunk and inside a record.
//
//   chunk   {"v":1,"cards":[card,...]}
//   card    {"id":string,"name":string,"given":string,"family":string,
//            "phones":[phone,...],"emails":[string,...],"company":string}
//   phone   {"e164":"+..."} or {"raw":string}
//   record  {"v":1,"app":"mailie"|"wappie","kind":kind,...}
//     "cards"               "cards":[card,...]
//     "same", "different"   "a":ref,"b":ref
//     "edit"                "of":ref,"name":string,"company":string
//   ref     {"in":source_id or record_id,"id":card id}, {"wa":"+..."} or {"mail":string}
//
// The rule it enforces: strict JSON in UTF-8, every member shown present
// exactly once and no other, every string well-formed Unicode within its
// bound; one object, then ASCII spaces alone up to the next multiple of
// 16 KiB, at most 512 KiB in all. A writer writes the members in the order
// above without spaces, so Go and TypeScript write the same bytes; a reader
// takes any order, any JSON escape and JSON's white space between tokens.
// What is read and what is written pass the same checks here.
//
// Every refusal is PlatformError book_plaintext, whose message never holds
// what was refused. JavaScript cannot clear the strings a text becomes; the
// buffers are the callers' to zero. The same in Go: profiles/platform
// addressbook_text.go.

import { encodeUTF8, type Bytes } from '../../bytes.js'
import { PlatformError } from '../../errors.js'
import { parseStrictJSON, StrictJSONError, utf8Length } from '../strictjson.js'
import { zero } from '../zero.js'
import { normalizeBookEmail } from './addressbooknorm.js'
import { isSub } from './rootwrap.js'

/** BOOK_STEP is the step every plaintext is padded to. */
export const BOOK_STEP = 16 * 1024
/** MAX_BOOK_PLAINTEXT is the length of the largest plaintext, padding included. */
export const MAX_BOOK_PLAINTEXT = 512 * 1024
/** MAX_CARD_ID_LEN bounds a card's id, in UTF-8 bytes; it has at least one. */
export const MAX_CARD_ID_LEN = 1024
/** MAX_CARD_TEXT_LEN bounds a name, given name, family name or company, in UTF-8 bytes; each may be empty. */
export const MAX_CARD_TEXT_LEN = 4096
/** MAX_CARD_ADDRESS_LEN bounds an email address and a raw phone, in UTF-8 bytes; each has at least one. */
export const MAX_CARD_ADDRESS_LEN = 1024
/** MAX_CARD_ENTRIES bounds a card's phones, and its emails. */
export const MAX_CARD_ENTRIES = 500

/**
 * BookPhone is one phone: e164, '+' and 2 to 15 digits, the first not 0, or
 * raw, the source's own text, when no country is known.
 */
export type BookPhone = { e164: string } | { raw: string }

/** BookCard is one contact as its source gives it. */
export interface BookCard {
  /** Its source's own: Google's resourceName, Microsoft's contact id, CardDAV's UID, a random UUID for an own or imported card. It may change, so a record names a card by it only when the card has no address or number that no other card of the book has. */
  id: string
  name: string
  given: string
  family: string
  phones: BookPhone[]
  emails: string[]
  company: string
}

/**
 * CardRef names a contact inside a record: a card by the source or record it
 * is in, a WhatsApp number spelled as e164, or an email address as
 * normalizeBookEmail gives it. A ref to a card that is not found is ignored.
 */
export type CardRef = { in: string; id: string } | { wa: string } | { mail: string }

/** BookApp is the app that wrote a record. */
export type BookApp = 'mailie' | 'wappie'

/**
 * BookRecord is what a record holds: the person's own cards or part of an
 * imported file; a confirmed link; two contacts never to be joined or
 * suggested, which wins over a link of the same pair; or a contact's
 * corrected name and company.
 */
export type BookRecord =
  | { app: BookApp; kind: 'cards'; cards: BookCard[] }
  | { app: BookApp; kind: 'same' | 'different'; a: CardRef; b: CardRef }
  | { app: BookApp; kind: 'edit'; of: CardRef; name: string; company: string }

const E164 = /^\+[1-9][0-9]{1,14}$/
// With the u flag, a surrogate that is half of a pair is not one.
const LONE_SURROGATE = /\p{Surrogate}/u

function refuse(why: string): never {
  throw new PlatformError(why, 'book_plaintext')
}

/** isBookText says whether s is well-formed Unicode of min to max UTF-8 bytes. */
export function isBookText(s: unknown, min: number, max: number): s is string {
  if (typeof s !== 'string' || s.length > max || LONE_SURROGATE.test(s)) return false
  const n = utf8Length(s)
  return n >= min && n <= max
}

/** isPaddedLen says whether n is the length of a plaintext. */
export function isPaddedLen(n: number): boolean {
  return n >= BOOK_STEP && n <= MAX_BOOK_PLAINTEXT && n % BOOK_STEP === 0
}

// ---------------------------------------------------------------------------
// The checks, one per shape, for what is read and what is written.
// ---------------------------------------------------------------------------

/** object takes an object whose members are exactly names. */
function object(v: unknown, what: string, ...names: string[]): Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) refuse(`${what}: not an object`)
  if (Object.keys(v).length !== names.length || !names.every((n) => Object.hasOwn(v, n))) refuse(`${what}: a member missing or unknown`)
  return v as Record<string, unknown>
}

function text(v: unknown, min: number, max: number, what: string): string {
  if (!isBookText(v, min, max)) refuse(what)
  return v
}

function list(v: unknown, max: number, what: string): unknown[] {
  if (!Array.isArray(v) || v.length > max) refuse(what)
  return v
}

function e164(v: unknown, what: string): string {
  if (typeof v !== 'string' || !E164.test(v)) refuse(what)
  return v
}

const has = (v: unknown, name: string): boolean => typeof v === 'object' && v !== null && Object.hasOwn(v, name)

function phone(v: unknown): BookPhone {
  if (has(v, 'e164')) return { e164: e164(object(v, 'a phone', 'e164').e164, "a card's phone") }
  return { raw: text(object(v, 'a phone', 'raw').raw, 1, MAX_CARD_ADDRESS_LEN, "a card's phone") }
}

function card(v: unknown): BookCard {
  const m = object(v, 'a card', 'id', 'name', 'given', 'family', 'phones', 'emails', 'company')
  const name = (s: unknown) => text(s, 0, MAX_CARD_TEXT_LEN, "a card's name or company")
  return {
    id: text(m.id, 1, MAX_CARD_ID_LEN, "a card's id"),
    name: name(m.name),
    given: name(m.given),
    family: name(m.family),
    phones: Array.from(list(m.phones, MAX_CARD_ENTRIES, "a card's phones"), phone),
    emails: Array.from(list(m.emails, MAX_CARD_ENTRIES, "a card's emails"), (e) => text(e, 1, MAX_CARD_ADDRESS_LEN, "a card's email")),
    company: name(m.company),
  }
}

/** checkBookCard gives a card back when it is within its bounds. */
export const checkBookCard = (c: BookCard): BookCard => card(c)

const cards = (v: unknown): BookCard[] => Array.from(list(v, Infinity, 'the cards'), card)

function ref(v: unknown): CardRef {
  if (has(v, 'wa')) return { wa: e164(object(v, 'a ref', 'wa').wa, "a ref's number") }
  if (has(v, 'mail')) {
    const mail = text(object(v, 'a ref', 'mail').mail, 1, MAX_CARD_ADDRESS_LEN, "a ref's address")
    if (normalizeBookEmail(mail) !== mail) refuse("a ref's address")
    return { mail }
  }
  const m = object(v, 'a ref', 'in', 'id')
  if (!isSub(m.in)) refuse("a ref's card")
  return { in: m.in, id: text(m.id, 1, MAX_CARD_ID_LEN, "a ref's card") }
}

/** record takes a record's members, with extra ahead of them ("v" when read). */
function record(v: unknown, ...extra: string[]): BookRecord {
  const kind = has(v, 'kind') ? (v as { kind: unknown }).kind : undefined
  const members = (...own: string[]) => object(v, 'a record', ...extra, 'app', 'kind', ...own)
  const app = (m: Record<string, unknown>): BookApp => (m.app === 'mailie' || m.app === 'wappie' ? m.app : refuse("a record's app"))
  switch (kind) {
    case 'cards': {
      const m = members('cards')
      return { app: app(m), kind, cards: cards(m.cards) }
    }
    case 'same':
    case 'different': {
      const m = members('a', 'b')
      return { app: app(m), kind, a: ref(m.a), b: ref(m.b) }
    }
    case 'edit': {
      const m = members('of', 'name', 'company')
      const name = (s: unknown) => text(s, 0, MAX_CARD_TEXT_LEN, "an edit's name or company")
      return { app: app(m), kind, of: ref(m.of), name: name(m.name), company: name(m.company) }
    }
    default:
      return refuse("a record's kind")
  }
}

/** checkBookRecord gives a record back when it is within its bounds. */
export const checkBookRecord = (r: BookRecord): BookRecord => record(r)

/** writable is a writer's list of cards: each within its bounds, and no id twice. */
function writable(v: unknown): BookCard[] {
  const all = cards(v)
  if (new Set(all.map((c) => c.id)).size !== all.length) refuse('a card id repeated')
  return all
}

// ---------------------------------------------------------------------------
// Writing. JSON.stringify writes a well-formed string as section 10 does, and
// the checks above build every object with its members in the text's order.
// ---------------------------------------------------------------------------

const CHUNK_HEAD = '{"v":1,"cards":['
const CHUNK_TAIL = ']}'

/** pad puts parts one after the other and fills with spaces to the next step. */
function pad(...parts: Bytes[]): Bytes {
  const n = parts.reduce((sum, p) => sum + p.length, 0)
  if (n > MAX_BOOK_PLAINTEXT) refuse('over 512 KiB')
  const out = new Uint8Array(Math.ceil(n / BOOK_STEP) * BOOK_STEP).fill(0x20)
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

/**
 * encodeBookChunk writes the plaintext of one snapshot chunk, padded. A card
 * id repeated is refused, and so are cards that do not fit in 512 KiB:
 * sealSnapshot packs a whole source into as many chunks as it needs.
 */
export function encodeBookChunk(list: readonly BookCard[]): Bytes {
  const chunks = packCards(list)
  if (chunks.length !== 1) {
    zero(...chunks)
    refuse('over 512 KiB')
  }
  return chunks[0]
}

/**
 * packCards writes the plaintexts of a whole source: as many cards in each
 * chunk as fit, in order, and one chunk with no card for an empty source.
 */
export function packCards(list: readonly BookCard[]): Bytes[] {
  const comma = encodeUTF8(',')
  const head = encodeUTF8(CHUNK_HEAD)
  const tail = encodeUTF8(CHUNK_TAIL)
  const fixed = head.length + tail.length
  const out: Bytes[] = []
  let parts: Bytes[] = []
  let size = fixed
  const flush = (): void => {
    out.push(pad(head, ...parts, tail))
    for (const p of parts) if (p !== comma) zero(p)
    parts = []
    size = fixed
  }
  try {
    for (const c of writable(list)) {
      const one = encodeUTF8(JSON.stringify(c))
      if (fixed + one.length > MAX_BOOK_PLAINTEXT) refuse('a card over 512 KiB')
      if (parts.length > 0 && size + 1 + one.length > MAX_BOOK_PLAINTEXT) flush()
      if (parts.length > 0) {
        parts.push(comma)
        size += 1
      }
      parts.push(one)
      size += one.length
    }
    flush()
    return out
  } catch (err) {
    zero(...parts, ...out)
    throw err
  }
}

/**
 * encodeBookRecord writes the plaintext of a record, padded. One that repeats
 * a card id or is over 512 KiB is refused: an imported file is a few records
 * of many cards (splitBookCards).
 */
export function encodeBookRecord(r: BookRecord): Bytes {
  const own = record(r)
  if (own.kind === 'cards') writable(own.cards)
  const whole = encodeUTF8(JSON.stringify({ v: 1, ...own }))
  try {
    return pad(whole)
  } finally {
    zero(whole)
  }
}

/**
 * splitBookCards cuts the cards of an imported file into the lists that each
 * fit one record of kind "cards", as many in each as fit, in order. None for
 * no card.
 */
export function splitBookCards(list: readonly BookCard[]): BookCard[][] {
  const out: BookCard[][] = []
  const fixed = utf8Length(JSON.stringify({ v: 1, app: 'mailie', kind: 'cards', cards: [] }))
  let size = Infinity
  for (const c of writable(list)) {
    const n = utf8Length(JSON.stringify(c))
    if (fixed + n > MAX_BOOK_PLAINTEXT) refuse('a card over 512 KiB')
    if (size + 1 + n > MAX_BOOK_PLAINTEXT) {
      out.push([])
      size = fixed + n
    } else size += 1 + n
    out[out.length - 1].push(c)
  }
  return out
}

// ---------------------------------------------------------------------------
// Reading.
// ---------------------------------------------------------------------------

/** unpad checks a plaintext's length, padding and encoding and parses it. */
function unpad(plaintext: Uint8Array): unknown {
  if (!(plaintext instanceof Uint8Array) || !isPaddedLen(plaintext.length)) refuse('a length that is not a 16 KiB step up to 512 KiB')
  let end = plaintext.length
  while (end > 0 && plaintext[end - 1] === 0x20) end--
  if (plaintext.length - end >= BOOK_STEP) refuse('padded past the next 16 KiB step')
  if (plaintext[0] !== 0x7b || plaintext[end - 1] !== 0x7d) refuse('not one JSON object and spaces')
  let json: string
  try {
    json = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(plaintext.subarray(0, end))
  } catch {
    return refuse('not UTF-8')
  }
  try {
    return parseStrictJSON(json)
  } catch (err) {
    if (err instanceof StrictJSONError) return refuse('not strict JSON')
    throw err
  }
}

/**
 * decodeBookChunk reads the plaintext of one snapshot chunk, padding
 * included, and returns its cards as they are written. A card id repeated is
 * the reader's to drop (uniqueBookCards), as openSnapshot does over the whole
 * source.
 */
export function decodeBookChunk(plaintext: Uint8Array): BookCard[] {
  const m = object(unpad(plaintext), 'a chunk', 'v', 'cards')
  if (m.v !== 1) refuse('an unknown version')
  return cards(m.cards)
}

/** decodeBookRecord reads the plaintext of a record, padding included, as it is written: openBookRecord drops a card id repeated. */
export function decodeBookRecord(plaintext: Uint8Array): BookRecord {
  const m = unpad(plaintext)
  if (!has(m, 'v') || (m as { v: unknown }).v !== 1) refuse('an unknown version')
  return record(m, 'v')
}
