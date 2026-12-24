// The one spelling the address book compares an address and a phone in (SPEC
// section 11.21), for the feeder that makes a card's e164, the page that
// matches, and a ref's mail. Nothing here throws. The same in Go:
// profiles/platform addressbook_reading.go, held to the same vectors
// (vectors/platform/address-book-v1/reading.json).

import { utf8Length } from '../strictjson.js'

const MAX_PHONE_TEXT = 1024

/**
 * normalizeBookEmail gives an address as the book compares it and as a ref's
 * mail holds it: without ASCII spaces, tabs and line breaks at both ends, and
 * with ASCII letters in lower case. Nothing else changes, so a dot or a
 * "+tag" stays, and so does a letter outside ASCII, whose case mapping the
 * two languages do not agree on. It does not say whether the text is an
 * address.
 */
export function normalizeBookEmail(text: string): string {
  let start = 0
  let end = text.length
  const blank = (i: number): boolean => ' \t\r\n'.includes(text[i])
  while (start < end && blank(start)) start++
  while (end > start && blank(end - 1)) end--
  return text.slice(start, end).replace(/[A-Z]+/g, (s) => s.toLowerCase())
}

// What people and phones write between a number's digits: spaces, dashes,
// dots, brackets, and the invisible direction marks a phone's own address
// book adds. A slash is not one: "3222-1234/35" is two numbers.
const SEPARATORS = new Set(
  ' \t-.()' +
    '\u00a0\u2007\u2009\u200a\u202f' +
    '\u2010\u2011\u2012\u2013\u2014\u2212' +
    '\u200b\u200e\u200f\u202a\u202b\u202c\u202d\u2060\ufeff',
)

/** digitsOf gives the digits of a part of a phone's text, and whether a '+' stands before them, which only the first part may have. */
function digitsOf(text: string, first: boolean): { digits: string; plus: boolean } | undefined {
  let digits = ''
  let plus = false
  for (const c of text) {
    if (c >= '0' && c <= '9') digits += c
    else if (c === '+' && first && !plus && digits === '') plus = true
    else if (!SEPARATORS.has(c)) return undefined
  }
  return { digits, plus }
}

/** isBrazilian says whether d is an area code and a number: 9 digits starting with 9, or 8 starting with 2 to 9. */
const isBrazilian = (d: string): boolean => /^[1-9][1-9](9[0-9]{8}|[2-9][0-9]{7})$/.test(d)

/**
 * normalizeBookPhone gives a phone in E.164, or undefined when the text does
 * not say one number for certain; the card then keeps it as raw.
 *
 * - A text starting with '+' is international: 7 to 15 digits, the first not
 *   0. After +55 the trunk 0 of a Brazilian number is dropped.
 * - Any other text needs country, the ISO 3166-1 code of the country it was
 *   written in. Only "BR" has rules here: an area code and 8 or 9 digits,
 *   alone or after 55, 0, or 0 and a carrier's two digits. Without an area
 *   code, or for another country, there is no answer: a caller that knows
 *   better gives the e164 itself.
 * - One "(0)" is dropped where a trunk 0 stands: after the 1 to 3 digits of a
 *   country code, or first in a national text. Anywhere else, or twice, it
 *   means no answer.
 * - Separators are ignored. Any other character, such as an extension's
 *   letters, a pause or a second number, means no answer.
 */
export function normalizeBookPhone(text: string, country = ''): string | undefined {
  if (typeof text !== 'string' || text.length > MAX_PHONE_TEXT || utf8Length(text) > MAX_PHONE_TEXT) return undefined
  const [before, after = '', ...more] = text.split('(0)')
  const trunk = after !== '' || text.includes('(0)')
  const head = digitsOf(before, true)
  const tail = digitsOf(after, false)
  if (more.length > 0 || head === undefined || tail === undefined) return undefined
  let d = head.digits + tail.digits
  if (head.plus) {
    if (trunk && (head.digits.length < 1 || head.digits.length > 3)) return undefined
    if (d.startsWith('550')) {
      if (!isBrazilian(d.slice(3))) return undefined
      d = `55${d.slice(3)}`
    }
    return /^[1-9][0-9]{6,14}$/.test(d) ? `+${d}` : undefined
  }
  if (country !== 'BR' || (trunk && head.digits !== '' && head.digits !== '55')) return undefined
  const n = d.length
  if ((n === 12 || n === 13) && d.startsWith('55')) d = d.slice(2)
  else if ((n === 11 || n === 12) && d[0] === '0') d = d.slice(1)
  else if ((n === 13 || n === 14) && d[0] === '0' && d[1] !== '0') d = d.slice(3)
  return isBrazilian(d) ? `+55${d}` : undefined
}
