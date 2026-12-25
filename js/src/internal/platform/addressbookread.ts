// The rules of the address book that need the open book (SPEC section 11.21):
// which sources a record rests on, a card id repeated, and a contact linked
// to itself. The same in Go: profiles/platform addressbook_reading.go.

import { isUUIDv7, refuse } from './addressbook.js'
import { checkBookRecord, type BookCard, type BookRecord, type CardRef } from './addressbooktext.js'
import { isSub } from './rootwrap.js'

/** MAX_RECORD_SOURCES is the most sources one record may rest on. */
export const MAX_RECORD_SOURCES = 16

/** refsIn lists the id of the source or record that each of a record's refs to a card is in. */
function refsIn(r: BookRecord): string[] {
  const refs: CardRef[] = r.kind === 'edit' ? [r.of] : r.kind === 'cards' ? [] : [r.a, r.b]
  return refs.flatMap((ref) => ('in' in ref ? [ref.in] : []))
}

/**
 * bookRecordSources gives the ids of the sources a record's refs are in,
 * sorted and without repeats, ready for BookRecordBinding.sources. sourceIds
 * are the ids of every source of the open book. A record that rests on none
 * (the person's own cards, a link of a number to an address) gives an empty
 * list.
 *
 * A ref's in that is no known source is a record's id, which is a UUIDv7. One
 * that is neither names a source this book does not hold, so the record would
 * outlive what it rests on: it is refused, address_book, as a source id
 * outside its spelling is. A record outside its bounds is book_plaintext.
 *
 * A ref by mail or by wa names no source, so this gives none for it. When the
 * writer took the address or the number from a card in a source, the record
 * rests on that source too: bookRecordSourcesFrom.
 */
export function bookRecordSources(r: BookRecord, sourceIds: Iterable<string>): string[] {
  const refs = refsIn(checkBookRecord(r))
  const known = new Set<string>()
  for (const id of sourceIds) {
    if (!isSub(id)) refuse('a source id is not a lowercase UUID')
    known.add(id)
  }
  const out = new Set<string>()
  for (const id of refs) {
    if (known.has(id)) out.add(id)
    else if (!isUUIDv7(id)) refuse('a ref in a source the open book does not hold')
  }
  // All are lowercase ASCII, so the default order is Go's.
  return [...out].sort()
}

/**
 * bookRecordSourcesFrom is bookRecordSources for a record with a ref by mail
 * or by wa that the writer took from a card in a source: from are the ids of
 * the sources it took them from, in any order. It gives the union of both
 * lists, sorted and without repeats, ready for BookRecordBinding.sources. A
 * writer must use it for every such record: a record that did not name the
 * source would keep the address after the person switched the source off.
 * With no from it is bookRecordSources, right for a number or an address the
 * writer had by itself.
 *
 * Each of from must be a source of the open book, and never a record's id:
 * anything else is refused, address_book, and so are a from for a record with
 * no ref by mail or by wa, which nothing was taken for, and a union over
 * MAX_RECORD_SOURCES.
 */
export function bookRecordSourcesFrom(r: BookRecord, sourceIds: Iterable<string>, from: Iterable<string>): string[] {
  const known = [...sourceIds]
  const out = new Set(bookRecordSources(r, known))
  const taken = [...from]
  if (taken.length > 0 && !refsNoSource(checkBookRecord(r))) refuse('a source for a record with no ref by an address or a number')
  for (const id of taken) {
    // bookRecordSources checked every id of sourceIds.
    if (!known.includes(id)) refuse('an address or a number from a source the open book does not hold')
    out.add(id)
  }
  if (out.size > MAX_RECORD_SOURCES) refuse('a record on too many sources')
  return [...out].sort()
}

/** refsNoSource says whether a record has a ref by mail or by wa, which names no source. */
function refsNoSource(r: BookRecord): boolean {
  const refs: CardRef[] = r.kind === 'edit' ? [r.of] : r.kind === 'cards' ? [] : [r.a, r.b]
  return refs.some((ref) => !('in' in ref))
}

/**
 * checkRecordSources refuses, for a writer, a record with a ref in a source
 * its binding does not name. An in that is a UUIDv7 may be a record's id,
 * which this cannot tell from a source's: bookRecordSources can. Nor can it
 * tell that a ref by mail or by wa was taken from a source: only the writer
 * knows.
 */
export function checkRecordSources(r: BookRecord, sources: readonly string[]): void {
  for (const id of refsIn(r)) {
    if (!isUUIDv7(id) && !sources.includes(id)) refuse('a record with a ref in a source it does not name')
  }
}

/**
 * uniqueBookCards keeps the first card of each id, in order: a reader's rule
 * for a source, or a record, that repeats one. openSnapshot, over all the
 * chunks, and openBookRecord apply it already.
 */
export function uniqueBookCards(cards: readonly BookCard[]): BookCard[] {
  const seen = new Set<string>()
  return cards.filter((c) => !seen.has(c.id) && seen.add(c.id))
}

/** isSelfLink says whether a record links a contact to itself, or keeps it apart from itself. A reader ignores such a record. */
export function isSelfLink(r: BookRecord): boolean {
  if (r.kind !== 'same' && r.kind !== 'different') return false
  const { a, b } = r
  if ('in' in a) return 'in' in b && a.in === b.in && a.id === b.id
  if ('wa' in a) return 'wa' in b && a.wa === b.wa
  return 'mail' in b && a.mail === b.mail
}
