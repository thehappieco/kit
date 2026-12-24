// The rules of the address book that need the open book (SPEC section 11.21):
// which sources a record rests on, a card id repeated, and a contact linked
// to itself. The same in Go: profiles/platform addressbook_reading.go.

import { isUUIDv7, refuse } from './addressbook.js'
import { checkBookRecord, type BookCard, type BookRecord, type CardRef } from './addressbooktext.js'
import { isSub } from './rootwrap.js'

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
 * checkRecordSources refuses, for a writer, a record with a ref in a source
 * its binding does not name. An in that is a UUIDv7 may be a record's id,
 * which this cannot tell from a source's: bookRecordSources can.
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
