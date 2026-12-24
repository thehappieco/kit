// The files a person brings their contacts in, and takes them out in (SPEC
// section 11.24): vCard 3.0 and 4.0, tolerating 2.1, and the CSV exports of
// Google Contacts and of Outlook in English, read into cards; and cards
// written as vCard 3.0. Pure, but for the random ids of the cards it makes.
//
// What it enforces on a file, whose bytes may be anything:
//
//   - reading never throws. A file is refused whole, with its reason, or
//     gives cards that encodeBookChunk writes; what was left out is counted;
//   - the time is linear in the file's length, and only the fields the book
//     keeps are ever held: a photo or a note is walked past;
//   - only names, phones, addresses and the company are taken (the
//     platform's decision 0077);
//   - no value written to a vCard can end its line.
//
// TypeScript only: a file is read, and written, in the person's browser.

import { encodeUTF8, formatUUID, type Bytes } from '../../bytes.js'
import { PlatformError } from '../../errors.js'
import { utf8Length } from '../strictjson.js'
import { normalizeBookEmail, normalizeBookPhone } from './addressbooknorm.js'
import {
  checkBookCard,
  isBookText,
  MAX_BOOK_PLAINTEXT,
  MAX_CARD_ADDRESS_LEN,
  MAX_CARD_ENTRIES,
  MAX_CARD_TEXT_LEN,
  type BookCard,
  type BookPhone,
} from './addressbooktext.js'

/** MAX_CONTACT_FILE is the size of the largest file read, in bytes, or in UTF-16 units for a text: contacts with their photos. */
export const MAX_CONTACT_FILE = 32 * 1024 * 1024
/**
 * MAX_FILE_CONTACTS is the most contacts a file may hold: well over the
 * 10,000 people of a book (the platform's decision 0077), which the app
 * counts, since a person is several cards and a book's export must read back.
 */
export const MAX_FILE_CONTACTS = 100_000

// The longest value held; a longer one is cut there. Every bound of a card is
// far below it, so what is cut is dropped, and counted, as any other too long.
const MAX_VALUE = 64 * 1024
// The longest name and parameters of a vCard's property that are looked at.
const MAX_HEAD = 1024
// Google's own header has under 200 columns.
const MAX_COLUMNS = 2_000

/** ContactFileFormat is what a file was read as. */
export type ContactFileFormat = 'vcard' | 'google_csv' | 'outlook_csv'

/**
 * ContactFileRefusal says why a file gave nothing: it holds no contact; it is
 * over MAX_CONTACT_FILE; it holds more than MAX_FILE_CONTACTS; it is none of
 * the formats, or a CSV whose header is not Google's or Outlook's in English;
 * or it ends in the middle of a contact, so it is not whole.
 */
export type ContactFileRefusal = 'empty' | 'too_large' | 'too_many' | 'unknown_format' | 'malformed'

export type ContactFile =
  | {
      ok: true
      format: ContactFileFormat
      cards: BookCard[]
      /** The contacts of the file that gave no card: no name, company, phone or address in them, or more than a record holds. */
      skipped: number
      /** The names, companies, phones and addresses left out of the cards: too long, too many, or not an address. */
      dropped: number
    }
  | { ok: false; reason: ContactFileRefusal }

export interface ContactFileOptions {
  /** The country the file's phones were written in, as normalizeBookPhone takes it. */
  country?: string
  /** A caller's own way to E.164, asked for a phone normalizeBookPhone has no answer for. What is not E.164, or throws, is no answer. */
  phone?: (text: string) => string | undefined
}

/** Refused leaves the readers below for parseContactFile, which catches it. */
class Refused extends Error {
  constructor(readonly reason: ContactFileRefusal) {
    super(reason)
  }
}

/**
 * parseContactFile reads a file of contacts, as bytes or already as a text.
 * Each card gets a random UUID as its id, so reading a file twice gives other
 * ids. A phone the rules do not know in E.164 stays as it was written; a fax
 * or a pager is no phone.
 */
export function parseContactFile(file: Uint8Array | string, options: ContactFileOptions = {}): ContactFile {
  try {
    if (file.length > MAX_CONTACT_FILE) throw new Refused('too_large')
    const text = (typeof file === 'string' ? file : decode(file)).replace(/^\ufeff/, '')
    if (!/\S/.test(text)) throw new Refused('empty')
    const maker = new CardMaker(options)
    const format = /^\s*BEGIN[ \t]*:[ \t]*VCARD[ \t]*(?:\r|\n|$)/i.test(text) ? readVCards(text, maker) : readCSV(text, maker)
    if (maker.contacts === 0) throw new Refused('empty')
    return { ok: true, format, cards: maker.cards, skipped: maker.contacts - maker.cards.length, dropped: maker.dropped }
  } catch (err) {
    if (err instanceof Refused) return { ok: false, reason: err.reason }
    throw err
  }
}

// ---------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------

/** decodeAs decodes bytes, or gives undefined when they are not that encoding. */
function decodeAs(encoding: string, bytes: Uint8Array): string | undefined {
  try {
    return new TextDecoder(encoding, { fatal: true, ignoreBOM: true }).decode(bytes)
  } catch {
    return undefined
  }
}

/** decode takes UTF-16 by its byte order mark, else UTF-8; and in a file that is neither, each line that is not UTF-8 in the Windows code page old exports use. */
function decode(b: Uint8Array): string {
  const utf16 = b[0] === 0xff && b[1] === 0xfe ? 'utf-16le' : b[0] === 0xfe && b[1] === 0xff ? 'utf-16be' : undefined
  if (utf16 !== undefined) return new TextDecoder(utf16).decode(b)
  return decodeAs('utf-8', b) ?? new TextDecoder('utf-8', { ignoreBOM: true }).decode(mended(whole(b)))
}

/** whole joins the letters an old phone cut in half where it folded a vCard's line. The other folds are readVCards'. */
function whole(b: Uint8Array): Bytes {
  const out = new Uint8Array(b.length)
  let n = 0
  for (let i = 0; i < b.length; i++) {
    const brk = b[i] === 0x0a ? 1 : b[i] === 0x0d && b[i + 1] === 0x0a ? 2 : 0
    if (brk > 0 && b[i - 1] >= 0x80 && (b[i + brk] === 0x20 || b[i + brk] === 0x09) && b[i + brk + 1] >> 6 === 0b10) i += brk
    else out[n++] = b[i]
  }
  return out.subarray(0, n)
}

/** mended gives the text in UTF-8: a line that is not is taken as windows-1252, which has a letter for every byte, and the others stay as they are. */
function mended(b: Uint8Array): Bytes {
  const letters = Array.from({ length: 128 }, (_, i) => encodeUTF8(new TextDecoder('windows-1252').decode(Uint8Array.of(128 + i))))
  const out = new Uint8Array(3 * b.length)
  let n = 0
  for (let at = 0; at < b.length; ) {
    const next = b.indexOf(0x0a, at)
    const end = next < 0 ? b.length : next + 1
    if (isUTF8(b, at, end)) {
      out.set(b.subarray(at, end), n)
      n += end - at
    } else {
      for (let i = at; i < end; i++) {
        if (b[i] < 0x80) out[n++] = b[i]
        else for (const c of letters[b[i] - 128]) out[n++] = c
      }
    }
    at = end
  }
  return out.subarray(0, n)
}

/** isUTF8 says whether b[at:end] is UTF-8 (RFC 3629, section 4), without a decoder's cost for each of a file's lines. */
function isUTF8(b: Uint8Array, at: number, end: number): boolean {
  const rest = (i: number, low = 0x80, high = 0xbf): boolean => i < end && b[i] >= low && b[i] <= high
  for (let i = at; i < end; ) {
    const c = b[i]
    if (c < 0x80) i++
    else if (c >= 0xc2 && c <= 0xdf && rest(i + 1)) i += 2
    else if (c >= 0xe0 && c <= 0xef && rest(i + 1, c === 0xe0 ? 0xa0 : 0x80, c === 0xed ? 0x9f : 0xbf) && rest(i + 2)) i += 3
    else if (c >= 0xf0 && c <= 0xf4 && rest(i + 1, c === 0xf0 ? 0x90 : 0x80, c === 0xf4 ? 0x8f : 0xbf) && rest(i + 2) && rest(i + 3)) i += 4
    else return false
  }
  return true
}

/** plain gives a value as one line of well-formed Unicode: control characters and white space are one space. */
const plain = (s: string): string =>
  s
    .replace(/\p{Surrogate}/gu, '\ufffd')
    .replace(/[\s\p{Cc}]+/gu, ' ')
    .trim()

// ---------------------------------------------------------------------------
// Cards
// ---------------------------------------------------------------------------

/** Contact is what one contact of a file says, as it is written there. */
interface Contact {
  name: string
  /** The name its parts make, for a contact without one. */
  parts: string
  given: string
  family: string
  company: string
  phones: { text: string; wa?: string }[]
  emails: string[]
}

const newContact = (): Contact => ({ name: '', parts: '', given: '', family: '', company: '', phones: [], emails: [] })
const E164 = /^\+[1-9][0-9]{1,14}$/

class CardMaker {
  readonly cards: BookCard[] = []
  /** The contacts begun, card or not. */
  contacts = 0
  dropped = 0
  readonly #options: ContactFileOptions

  constructor(options: ContactFileOptions) {
    this.#options = options
  }

  /** begin counts one more contact, and refuses the file past its bound. */
  begin(): void {
    if (++this.contacts > MAX_FILE_CONTACTS) throw new Refused('too_many')
  }

  add(c: Contact): void {
    const name = (s: string): string => {
      const text = plain(s)
      if (isBookText(text, 0, MAX_CARD_TEXT_LEN)) return text
      this.dropped++
      return ''
    }
    const card: BookCard = {
      id: formatUUID(randomUUID()),
      name: name(plain(c.name) === '' ? c.parts : c.name),
      given: name(c.given),
      family: name(c.family),
      phones: this.#each(c.phones, (p) => this.#phone(p), (p) => ('e164' in p ? p.e164 : p.raw)),
      emails: this.#each(c.emails, address, normalizeBookEmail),
      company: name(c.company),
    }
    const empty = card.phones.length + card.emails.length === 0 && card.name + card.given + card.family + card.company === ''
    // Every bound above holds and the whole may still not fit in a record.
    if (!empty && utf8Length(JSON.stringify(card)) <= MAX_BOOK_PLAINTEXT - 1024) this.cards.push(card)
  }

  /** #each makes the entries of a card: no blank, none twice, and at most as many as a card may have. */
  #each<T, U>(from: readonly T[], make: (v: T) => U | undefined | '', key: (v: U) => string): U[] {
    const out = new Map<string, U>()
    for (const v of from) {
      const made = make(v)
      if (made === '') continue
      if (made === undefined || (out.size === MAX_CARD_ENTRIES && !out.has(key(made)))) this.dropped++
      else if (!out.has(key(made))) out.set(key(made), made)
    }
    return [...out.values()]
  }

  #phone({ text, wa }: Contact['phones'][number]): BookPhone | undefined | '' {
    const raw = plain(text)
    // An E.164 number as it is written is one, however short: a book may hold it.
    const e164 = normalizeBookPhone(raw, this.#options.country) ?? this.#asked(raw) ?? (E164.test(raw) ? raw : undefined) ?? (wa !== undefined && /^[1-9][0-9]{6,14}$/.test(wa) ? `+${wa}` : undefined)
    if (e164 !== undefined) return { e164 }
    if (raw === '') return ''
    return isBookText(raw, 1, MAX_CARD_ADDRESS_LEN) ? { raw } : undefined
  }

  #asked(raw: string): string | undefined {
    if (raw === '' || this.#options.phone === undefined) return undefined
    try {
      const e164 = this.#options.phone(raw)
      return typeof e164 === 'string' && E164.test(e164) ? e164 : undefined
    } catch {
      return undefined
    }
  }
}

function randomUUID(): Bytes {
  const b = crypto.getRandomValues(new Uint8Array(16)) as Bytes
  b[6] = (b[6] & 0x0f) | 0x40
  b[8] = (b[8] & 0x3f) | 0x80
  return b
}

/** address gives an email address as it was written, undefined for what is not one (Exchange's own spelling, a name). */
function address(text: string): string | undefined | '' {
  const s = plain(text).replace(/^mailto:/i, '')
  if (s === '') return ''
  return isBookText(s, 1, MAX_CARD_ADDRESS_LEN) && /^[^\s@]+@[^\s@]+$/.test(s) ? s : undefined
}

const NOT_A_PHONE = /fax|pager/i

// ---------------------------------------------------------------------------
// vCard (RFC 6350, RFC 2426, and 2.1 where it differs)
// ---------------------------------------------------------------------------

/** Property is one line of a vCard, unfolded. */
interface Property {
  name: string
  /** The parameters, in upper case: "TYPE=HOME", or a bare "HOME" in 2.1. */
  params: string[]
  value: string
}

const KEPT = new Set(['BEGIN', 'END', 'FN', 'N', 'ORG', 'TEL', 'EMAIL'])

/** readVCards walks the lines, joining the folded ones of a property that is kept. */
function readVCards(text: string, maker: CardMaker): 'vcard' {
  let depth = 0
  let contact = newContact()
  let line: string[] = []
  let size = 0
  let kept = false
  // Whether the property is quoted-printable, and goes on in the next line.
  // Known of one that is not kept too: a note's next line may read "TEL:".
  let printable = false
  let soft = false
  // Its text up to the ':', which a fold may cut, or undefined after it.
  let head: string | undefined

  const property = (): void => {
    if (line.length === 0) return
    const p = parseProperty(line.join(''))
    line = []
    if (p.name === 'BEGIN' && /^\s*VCARD\s*$/i.test(p.value)) {
      // A vCard inside another (2.1's AGENT) is somebody else's: walked past.
      if (depth++ === 0) {
        maker.begin()
        contact = newContact()
      }
    } else if (p.name === 'END' && /^\s*VCARD\s*$/i.test(p.value)) {
      if (depth > 0 && --depth === 0) maker.add(contact)
    } else if (depth === 1) take(contact, p, maker)
  }
  for (let at = 0; at <= text.length; ) {
    let end = at
    while (end < text.length && text.charCodeAt(end) !== 0x0a && text.charCodeAt(end) !== 0x0d) end++
    const first = text.charCodeAt(at)
    const folded = first === 0x20 || first === 0x09
    if (!folded && !soft) {
      head = ''
      printable = false
    }
    if (head !== undefined) {
      const colon = text.slice(at, Math.min(end, at + MAX_HEAD)).indexOf(':')
      head += text.slice(folded ? at + 1 : at, colon < 0 ? Math.min(end, at + MAX_HEAD) : at + colon)
      if (colon >= 0) printable = /QUOTED-PRINTABLE/i.test(head)
      if (colon >= 0 || head.length >= MAX_HEAD) head = undefined
    }
    if (folded || soft) {
      // Past the bound, only its length is known: the value is not taken.
      if (kept) {
        size += end - at
        if (size <= MAX_VALUE) line.push(text.slice(folded && !soft ? at + 1 : at, end))
      }
    } else {
      property()
      const name = /^(?:[A-Za-z0-9-]{1,64}\.)?([A-Za-z0-9-]{1,64})[;:]/.exec(text.slice(at, Math.min(end, at + 130)))
      kept = name !== null && KEPT.has(name[1].toUpperCase())
      if (kept) {
        size = end - at
        line = [text.slice(at, Math.min(end, at + MAX_VALUE))]
      }
    }
    // Quoted-printable goes on after a line that ends with "=".
    soft = printable && end > at && text[end - 1] === '='
    if (soft && kept && size <= MAX_VALUE) line.push((line.pop() as string).slice(0, -1))
    at = end + (text.charCodeAt(end) === 0x0d && text.charCodeAt(end + 1) === 0x0a ? 2 : 1)
  }
  property()
  if (depth !== 0) throw new Refused('malformed')
  return 'vcard'
}

/** parseProperty splits a line into its name, its parameters and its value; a quoted parameter may hold ':' and ';'. */
function parseProperty(line: string): Property {
  const parts: string[] = []
  let from = 0
  let quoted = false
  let i = 0
  for (; i < line.length; i++) {
    const c = line[i]
    if (c === '"') quoted = !quoted
    if (quoted || (c !== ':' && c !== ';')) continue
    parts.push(line.slice(from, i))
    from = i + 1
    if (c === ':') break
  }
  const [name = '', ...params] = parts
  return {
    name: name.slice(name.lastIndexOf('.') + 1).toUpperCase(),
    params: params.map((p) => p.trim().toUpperCase()),
    // Without a ':' outside quotes there is no value.
    value: i < line.length ? line.slice(from) : '',
  }
}

/** take puts a property in its contact: the first name and company, and every phone and address. */
function take(contact: Contact, p: Property, maker: CardMaker): void {
  let value = p.value
  if (p.params.some((x) => /^(?:ENCODING=)?QUOTED-PRINTABLE$/.test(x))) value = quotedPrintable(value)
  else if (p.params.some((x) => /^(?:ENCODING=)?(?:B|BASE64)$/.test(x))) {
    maker.dropped++
    return
  }
  switch (p.name) {
    case 'FN':
      if (plain(contact.name) === '') contact.name = unescaped(value)
      break
    case 'N': {
      const [family = '', given = '', middle = '', prefix = '', suffix = ''] = split(value, ';').map(unescaped)
      if (contact.parts !== '') break
      Object.assign(contact, { given, family, parts: joined(prefix, given, middle, family, suffix) })
      break
    }
    case 'ORG':
      contact.company ||= unescaped(split(value, ';')[0])
      break
    case 'EMAIL':
      contact.emails.push(unescaped(value))
      break
    case 'TEL': {
      if (p.params.some((x) => NOT_A_PHONE.test(x))) break
      const wa = p.params.find((x) => x.startsWith('WAID='))?.slice(5)
      contact.phones.push({ text: unescaped(value).replace(/^\s*tel:/i, ''), ...(wa === undefined ? {} : { wa }) })
    }
  }
}

/** joined puts the parts of a name together, without the empty ones. */
const joined = (...parts: string[]): string =>
  parts
    .map(plain)
    .filter((p) => p !== '')
    .join(' ')

const unescaped = (s: string): string => s.replace(/\\([\s\S])/g, (_, c: string) => (c === 'n' || c === 'N' ? '\n' : c))

/** split cuts a value at each separator no backslash escapes. */
function split(s: string, separator: string): string[] {
  const out: string[] = []
  let from = 0
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '\\') i++
    else if (s[i] === separator) {
      out.push(s.slice(from, i))
      from = i + 1
    }
  }
  return [...out, s.slice(from)]
}

/** quotedPrintable decodes each run of "=XX", as UTF-8 or else as the Windows code page: what a CHARSET says is often not so. */
const quotedPrintable = (s: string): string =>
  s.replace(/(?:=[0-9A-Fa-f]{2})+/g, (run) => {
    const bytes = Uint8Array.from({ length: run.length / 3 }, (_, i) => parseInt(run.slice(3 * i + 1, 3 * i + 3), 16))
    return decodeAs('utf-8', bytes) ?? new TextDecoder('windows-1252').decode(bytes)
  })

// ---------------------------------------------------------------------------
// CSV (RFC 4180), as Google Contacts and Outlook export it
// ---------------------------------------------------------------------------

/** Columns says where a file keeps what the book does, by the index of its columns. */
interface Columns {
  format: ContactFileFormat
  name: number
  /** Prefix, given, middle, family and suffix. */
  parts: number[]
  company: number
  phones: { value: number; label: number }[]
  emails: number[]
}

/** The phones of Outlook's export that somebody answers. */
const OUTLOOK_PHONES = [
  'mobile phone', 'primary phone', 'home phone', 'home phone 2', 'business phone', 'business phone 2', 'company main phone', 'other phone', 'car phone',
]

/** columnsOf knows a header by its names, as Google (its form of 2024 and the one before) or Outlook writes them in English. */
function columnsOf(header: readonly string[]): Columns | undefined {
  const names = header.map((h) => plain(h).toLowerCase())
  const at = (...of: string[]): number => of.map((n) => names.indexOf(n)).find((i) => i >= 0) ?? -1
  const numbered = (what: string): { value: number; label: number }[] =>
    names.flatMap((n, value) => {
      const m = /^(e-mail|phone) ([0-9]{1,4}) - value$/.exec(n)
      return m === null || m[1] !== what ? [] : [{ value, label: at(`${what} ${m[2]} - label`, `${what} ${m[2]} - type`) }]
    })
  const phones = numbered('phone')
  const emails = numbered('e-mail')
  if (phones.length + emails.length > 0 || (at('labels', 'group membership') >= 0 && at('first name', 'given name') >= 0)) {
    return {
      format: 'google_csv',
      name: at('name'),
      parts: [at('name prefix'), at('first name', 'given name'), at('middle name', 'additional name'), at('last name', 'family name'), at('name suffix')],
      company: at('organization name', 'organization 1 - name'),
      phones,
      emails: emails.map((e) => e.value),
    }
  }
  const outlook = {
    phones: OUTLOOK_PHONES.map((n) => ({ value: at(n), label: -1 })).filter((p) => p.value >= 0),
    emails: [at('e-mail address'), at('e-mail 2 address'), at('e-mail 3 address')].filter((i) => i >= 0),
  }
  if (outlook.phones.length + outlook.emails.length === 0 || at('first name', 'last name') < 0) return undefined
  return {
    format: 'outlook_csv',
    name: -1,
    parts: [at('title'), at('first name'), at('middle name'), at('last name'), at('suffix')],
    company: at('company'),
    ...outlook,
  }
}

/** readCSV finds the separator whose header is known: a file written where the comma is decimal has ';'. */
function readCSV(text: string, maker: CardMaker): ContactFileFormat {
  for (const separator of [',', ';', '\t']) {
    const rows = csvRows(text, separator)
    let columns: Columns | undefined
    try {
      columns = columnsOf((rows.next().value as string[] | undefined) ?? [])
    } catch (err) {
      // A header that does not end is not one of ours.
      if (!(err instanceof Refused)) throw err
    }
    if (columns === undefined) continue
    for (const row of rows) {
      if (row.every((f) => f === '')) continue
      maker.begin()
      maker.add(contactOf(row, columns))
    }
    return columns.format
  }
  throw new Refused('unknown_format')
}

function contactOf(row: readonly string[], c: Columns): Contact {
  const field = (i: number): string => row[i] ?? ''
  // Google puts the values of one label in one field.
  const values = (i: number): string[] => field(i).split(' ::: ')
  return {
    name: field(c.name),
    parts: joined(...c.parts.map(field)),
    given: field(c.parts[1]),
    family: field(c.parts[3]),
    company: field(c.company),
    phones: c.phones.filter((p) => !NOT_A_PHONE.test(field(p.label))).flatMap((p) => values(p.value).map((text) => ({ text }))),
    emails: c.emails.flatMap(values),
  }
}

/**
 * csvRows gives the rows of a CSV one by one. A quoted field may hold the
 * separator, line breaks and a doubled quote; what follows its closing quote
 * is kept as it is. A field over MAX_VALUE is cut. A quote that never closes
 * is a file that is not whole.
 */
function* csvRows(text: string, separator: string): Generator<string[]> {
  let i = 0
  while (i < text.length) {
    const row: string[] = []
    for (let end = false; !end; ) {
      let field = ''
      if (text[i] === '"') {
        for (let open = true; open; ) {
          const close = text.indexOf('"', i + 1)
          if (close < 0) throw new Refused('malformed')
          open = text[close + 1] === '"'
          if (field.length <= MAX_VALUE) field += text.slice(i + 1, Math.min(open ? close + 1 : close, i + 2 + MAX_VALUE))
          i = close + 1
        }
      }
      const from = i
      while (i < text.length && text[i] !== separator && text[i] !== '\n' && text[i] !== '\r') i++
      if (i > from && field.length <= MAX_VALUE) field += text.slice(from, Math.min(i, from + 1 + MAX_VALUE))
      if (row.length < MAX_COLUMNS) row.push(field)
      end = text[i] !== separator
      i += end && text[i] === '\r' && text[i + 1] === '\n' ? 2 : 1
    }
    yield row
  }
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

/**
 * exportVCard writes cards as one vCard 3.0 file, the version every address
 * book reads: each with its name, parts, company, phones and addresses, and
 * nothing else, not its id. A card without a name is written under its
 * company, or none. A card outside its bounds is refused, book_plaintext, as
 * wherever one is written.
 */
export function exportVCard(cards: readonly BookCard[]): string {
  if (!Array.isArray(cards)) throw new PlatformError('the cards', 'book_plaintext')
  let out = ''
  const line = (name: string, ...values: string[]): void => {
    out += folded(`${name}:${values.map(escaped).join(';')}`)
  }
  for (const c of cards.map(checkBookCard)) {
    line('BEGIN', 'VCARD')
    line('VERSION', '3.0')
    line('FN', plain(c.name) || joined(c.given, c.family) || c.company)
    line('N', c.family, c.given, '', '', '')
    if (c.company !== '') line('ORG', c.company)
    for (const p of c.phones) line('TEL', 'e164' in p ? p.e164 : p.raw)
    for (const e of c.emails) line('EMAIL', e)
    line('END', 'VCARD')
  }
  return out
}

/** escaped writes a value so that no character of it ends the line or splits the value. */
const escaped = (s: string): string =>
  s
    .replace(/[\\,;]/g, '\\$&')
    .replace(/\r\n|[\n\r\v\f\u0085\u2028\u2029]/g, '\\n')
    .replace(/\p{Cc}/gu, ' ')

/** folded breaks a line after at most 75 octets, never inside a letter. */
function folded(line: string): string {
  let out = ''
  let size = 0
  for (const c of line) {
    const n = utf8Length(c)
    if (size + n > 75) {
      out += '\r\n '
      size = 1
    }
    out += c
    size += n
  }
  return `${out}\r\n`
}
