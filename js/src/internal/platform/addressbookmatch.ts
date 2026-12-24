// Which of an open book's cards, WhatsApp numbers and email addresses are one
// person (SPEC section 11.23; the platform's decision 0077). Pure: no key, no
// clock and no network, and the same input gives the same answer in the same
// order. TypeScript only, since it runs in the person's browser alone; the
// normalizers it compares with exist in Go too (addressbooknorm.ts).
//
// The rule it enforces: a join nobody confirmed needs an exact phone or
// address. In particular:
//
//   - a number or an address joins a person when a card of theirs, and of
//     nobody else, holds exactly it;
//   - two cards of different sources are one person when they share exactly a
//     phone or an address, no source has it on two people, and their names
//     agree (bookNamesAgree);
//   - automatic joins never chain: of three cards, each must match the other
//     two, else none is joined and each match is a suggestion;
//   - "different" wins over everything, and what it keeps apart is not
//     suggested either; then what the person confirmed; then these rules;
//   - Brazil's ninth digit is a second try for a number no card holds, and a
//     suggestion unless the app asks for the join (joinNinthDigit);
//   - everything else is a suggestion with its reason, and a name alone is
//     never more than that.
//
// In doubt it suggests: two people shown as one is worse than one shown twice.
//
// The person's own cards and imported files count as one source. A raw phone
// takes no part: no country is known for it, so it equals nothing for sure.

import { isSelfLink } from './addressbookread.js'
import { normalizeBookEmail } from './addressbooknorm.js'
import type { BookCard, BookRecord, CardRef } from './addressbooktext.js'

/** OpenBook is what the app read of a book, and the contacts it knows itself. */
export interface OpenBook {
  /** Every source, with openSnapshot's cards. */
  sources: readonly { id: string; cards: readonly BookCard[] }[]
  /** Every record, with openBookRecord's value. */
  records: readonly { id: string; record: BookRecord }[]
  /** The WhatsApp numbers the app knows, in E.164. One not in E.164 is ignored. */
  numbers?: readonly string[]
  /** The email addresses the app knows, in any spelling normalizeBookEmail takes. */
  addresses?: readonly string[]
}

/** JoinReason says why two contacts are one person; ninth_digit only when the app asked for it (MatchOptions). */
export type JoinReason = 'confirmed' | 'phone' | 'email' | 'ninth_digit'

/**
 * SuggestionReason says why two contacts may be one person: a phone or an
 * address shared under names that do not agree; one that several people of a
 * source hold, or that a number has several people for; two numbers or
 * addresses the person told apart, both on one card; a match that would
 * chain; a phone that differs by Brazil's ninth digit; an address that
 * differs by Gmail's dots or "+tag"; or the name alone.
 */
export type SuggestionReason = 'shared_phone' | 'shared_email' | 'several_people' | 'several_contacts' | 'chain' | 'ninth_digit' | 'gmail_variant' | 'name'

/** BookJoin is one link inside a person: undoing it is writing a "different" of a and b, or deleting record when it was confirmed. */
export interface BookJoin {
  a: CardRef
  b: CardRef
  reason: JoinReason
  /** The id of the record that confirmed it. */
  record?: string
}

/** BookPerson is one person: their cards, and the numbers and addresses joined to them. */
export interface BookPerson {
  cards: { in: string; id: string }[]
  numbers: string[]
  addresses: string[]
  /** The person's correction, else the first card that has one; "" when none has. */
  name: string
  company: string
  joins: BookJoin[]
}

/** BookSuggestion is two contacts the person may confirm, by a record "same" of a and b, or refuse, by a "different". */
export interface BookSuggestion {
  a: CardRef
  b: CardRef
  reason: SuggestionReason
}

/**
 * SharedContact is a phone or an address on several people, for the person to
 * review. A number or address the app knows is joined to none of them, so it
 * shows no name of its own; name is set when they all have the same one.
 */
export interface SharedContact {
  contact: { wa: string } | { mail: string }
  /** Indexes into BookMatch.people, ascending. */
  people: number[]
  name?: string
}

export interface BookMatch {
  people: BookPerson[]
  suggestions: BookSuggestion[]
  shared: SharedContact[]
  /** The ids of the records "same" that a "different" keeps from applying. */
  unapplied: string[]
}

/** MAX_SUGGESTED_PEOPLE is the most people of one phone, address or name that are suggested pair by pair; more (a switchboard) are listed as shared alone. */
export const MAX_SUGGESTED_PEOPLE = 4

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

const words = (s: string): Set<string> => new Set(s.split(' '))
const PARTICLES = words('a da das de del della den der di do dos du e el la las le los of the van von y')
// A title says nothing of who it is, but Mr. and Mrs. Smith are two. "Sr." is
// a title in front of a name alone: after it, it is English for the father.
const HIS = words('dom don dr mr prof sr')
const HERS = words('dona dra miss mrs ms profa sra srta')
const TITLES = new Set([...HIS, ...HERS, 'eng'])
// A company's legal form. "SA" and "ME" are not here: Sá is a surname.
const LEGAL_FORMS = words('cia corp eireli epp gmbh inc lda llc ltd ltda srl')
// Words that tell a father from a son: two names that differ by one do not
// agree. "Pai" is one only at the end, and "mãe" none: Mae is a given name.
const GENERATIONS = words('filha filho ii iii iv jr junior neta neto senior sobrinha sobrinho sr')
const ONE_GENERATION = new Map([
  ['jr', 'junior'],
  ['sr', 'senior'],
])
// Between two given names, "Ana e João Silva". "E." with its period is an initial.
const AND = words('& and e y')

/**
 * tokens gives a text's words: letters and digits in lower case, without
 * accents. Only the marks of the Latin, Greek and Cyrillic accents go: in
 * other scripts a mark is a vowel, and tells one name from another.
 */
function tokens(text: string): string[] {
  return (
    text
      .normalize('NFKD')
      .replace(/[\u0300-\u036f]/g, '')
      .toLowerCase()
      .match(/[\p{L}\p{N}][\p{L}\p{N}\p{M}]*/gu) ?? []
  )
}

/** fullName is the name a card shows: its name, else its given and family names. */
const fullName = (c: BookCard): string => c.name.trim() || `${c.given} ${c.family}`.trim()

interface Name {
  /** The words that count, the given name first. */
  words: string[]
  /** The same without the card's company at either end, unless nothing would be left. */
  person: string[]
  /** What tells two people of one name apart: "junior", and that the name is a couple's. */
  generation: string
  /** Whose the titles are: "his", "hers", both or neither. */
  title: string
}

const NO_NAME: Name = { words: [], person: [], generation: '', title: '' }

function nameOf(c: BookCard): Name {
  let text = fullName(c)
  // An address for a name is one word: joao@a.example is not joao@b.example.
  if (isAddress(text)) {
    const address = [normalizeBookEmail(text)]
    return { ...NO_NAME, words: address, person: address }
  }
  // "Silva, Ana" is Ana Silva, and "Ana Silva, Jr." is as it stands.
  const parts = text.split(',')
  if (parts.length === 2 && !tokens(parts[1]).every((w) => GENERATIONS.has(w) || TITLES.has(w) || w === 'pai')) text = `${parts[1]} ${parts[0]}`
  const all = tokens(text)
  const isTitle = (w: string, i: number): boolean => TITLES.has(w) && (w !== 'sr' || i === 0)
  const named = all
    .filter((w, i) => !isTitle(w, i))
    // The first word is never a particle: "E. Silva" is not "Silva".
    .filter((w, i) => i === 0 || !PARTICLES.has(w))
  const isGeneration = (w: string, i: number): boolean => i > 0 && (GENERATIONS.has(w) || (w === 'pai' && i === named.length - 1))
  const generation = named.filter(isGeneration).map((w) => ONE_GENERATION.get(w) ?? w)
  if (isCouple(text)) generation.push('&')
  const own = withoutLegalForm(named.filter((w, i) => !isGeneration(w, i)))
  return {
    words: own,
    person: withoutCompany(own, tokens(c.company)),
    generation: generation.sort().join(' '),
    title: [HIS, HERS].map((of, k) => (all.some((w, i) => isTitle(w, i) && of.has(w)) ? ['his', 'hers'][k] : '')).join(''),
  }
}

/** isCouple says whether a name is two people's: "Ana e João Silva", "Sr. & Sra. Silva". "Costa e Silva" after a given name is a surname. */
function isCouple(text: string): boolean {
  const parts = text.toLowerCase().replaceAll('&', ' & ').trim().split(/\s+/)
  const isTitle = (part?: string): boolean => part !== undefined && TITLES.has(part.replace(/\.$/, ''))
  const at = parts.findIndex((part, i) => i > 0 && AND.has(part))
  const before = parts.slice(0, Math.max(at, 0)).filter((part) => !isTitle(part)).length
  return at > 0 && (before === 1 || (before === 0 && isTitle(parts[at + 1])))
}

const withoutLegalForm = (name: string[]): string[] => name.filter((w, i) => i === 0 || !LEGAL_FORMS.has(w))

/** withoutCompany drops the company a name ends or starts with, whole ("Ana Acme", of Acme), unless nothing would be left. */
function withoutCompany(own: string[], company: string[]): string[] {
  const firm = withoutLegalForm(company).filter((w, i) => i === 0 || !PARTICLES.has(w))
  const n = own.length - firm.length
  if (firm.length === 0 || n < 1) return own
  if (firm.every((w, i) => own[n + i] === w)) return own.slice(0, n)
  if (firm.every((w, i) => own[i] === w)) return own.slice(firm.length)
  return own
}

/**
 * bookNamesAgree says whether two cards' names may be one person's: they are
 * the same, or every word of the shorter, two at least, is in the longer, in
 * the same order and with the same first word. So "Ana Santos" is "Ana Paula
 * Santos", and "Maria Clara Silva" is not "Maria Eduarda Silva".
 *
 * Accents, capitals, particles ("da", "dos") and a company's legal form do
 * not count. Neither does a title, but for "Sr. Silva" and "Sra. Silva",
 * which it alone tells apart. The card's company counts unless the other
 * name is the same without it. "Filho", "Neto" or "Júnior" on one side alone
 * counts, and so does a couple's "Ana e João". A name that is an email
 * address agrees with itself alone, and a card without a name with none.
 */
export function bookNamesAgree(a: BookCard, b: BookCard): boolean {
  return agree(nameOf(a), nameOf(b))
}

/** nameKey is the same for two names that agree with the same names. */
const nameKey = (n: Name): string => [n.words.join(' '), n.person.join(' '), n.generation, n.title].join()

function agree(a: Name, b: Name): boolean {
  if (a.words.length === 0 || b.words.length === 0 || a.generation !== b.generation) return false
  const equal = (x: string[], y: string[]): boolean => x.join(' ') === y.join(' ') && (x.length > 1 || a.title === '' || b.title === '' || a.title === b.title)
  // Without its company a name must be the whole of the other: João Pedro
  // Ford, of Ford, is not João Pedro Tesla, of Tesla.
  if (equal(a.person, b.words) || equal(a.words, b.person)) return true
  const [short, long] = a.words.length <= b.words.length ? [a.words, b.words] : [b.words, a.words]
  let from = 0
  return short.length >= 2 && short[0] === long[0] && short.every((w) => (from = long.indexOf(w, from) + 1) > 0)
}

// ---------------------------------------------------------------------------
// Phones and addresses
// ---------------------------------------------------------------------------

/**
 * otherNinthDigitForm gives a Brazilian mobile's other form: without its
 * ninth digit when it has one, with it when it has not. Undefined for any
 * other number, and for a mobile that never had a form of eight digits
 * (before the ninth digit, mobiles started with 6 to 9).
 */
export function otherNinthDigitForm(e164: string): string | undefined {
  const m = /^(\+55[1-9][1-9])(9?)([6-9][0-9]{7})$/.exec(e164)
  return m === null ? undefined : `${m[1]}${m[2] === '' ? '9' : ''}${m[3]}`
}

/** gmailKey gives an address of Gmail without its dots and "+tag", and undefined for any other. */
function gmailKey(address: string): string | undefined {
  const m = /^([^@]+)@(?:gmail|googlemail)\.com$/.exec(address)
  if (m === null) return undefined
  const local = m[1].split('+')[0].replaceAll('.', '')
  return local === '' ? undefined : local
}

const E164 = /^\+[1-9][0-9]{1,14}$/
/** isAddress says whether a normalized text has the shape of one address: what is not takes no part. */
const isAddress = (s: string): boolean => /^[^\s@]+@[^\s@]+$/.test(s)

// ---------------------------------------------------------------------------
// The match
// ---------------------------------------------------------------------------

/** OWN is the one source of every record's cards. No source has this id. */
const OWN = ''

interface Node {
  ref: CardRef
  card?: BookCard
  /** The source a card is in, OWN for a record's. */
  source: string
  name: Name
}

const refKey = (r: CardRef): string => ('in' in r ? `card ${r.in} ${r.id}` : 'wa' in r ? `wa ${r.wa}` : `mail ${r.mail}`)

/** Groups is a union-find whose root is always the lowest node, so its answers do not depend on the order of the joins. */
class Groups {
  readonly #up: number[] = []

  root(n: number): number {
    let r = n
    while ((this.#up[r] ?? r) !== r) r = this.#up[r]
    while ((this.#up[n] ?? n) !== r) [this.#up[n], n] = [r, this.#up[n]]
    return r
  }

  join(a: number, b: number): void {
    const [x, y] = [this.root(a), this.root(b)]
    this.#up[Math.max(x, y)] = Math.min(x, y)
  }
}

/** Pairs holds something for two groups, whichever comes first. */
class Pairs<T> extends Map<string, T> {
  static key(a: number, b: number): string {
    return a < b ? `${a} ${b}` : `${b} ${a}`
  }
}

interface Edge {
  a: number
  b: number
  reason: 'phone' | 'email'
}

/** MatchOptions are the app's choices for matchBook. */
export interface MatchOptions {
  /**
   * Join a number to the one card that holds its other ninth-digit form
   * (otherNinthDigitForm), while that form is not a contact too. Off unless
   * true, and then the match is a suggestion: only an exact phone joins, and
   * a number of eight digits may have become someone else's.
   */
  joinNinthDigit?: boolean
}

/** matchBook joins the contacts of an open book into people, and suggests the rest. */
export function matchBook(book: OpenBook, options: MatchOptions = {}): BookMatch {
  const nodes: Node[] = []
  const at = new Map<string, number>()
  const add = (n: Node): number => {
    const key = refKey(n.ref)
    const known = at.get(key)
    if (known !== undefined) return known
    at.set(key, nodes.length)
    return nodes.push(n) - 1
  }
  const addCards = (id: string, source: string, cards: readonly BookCard[]): void => {
    for (const c of cards) add({ ref: { in: id, id: c.id }, card: c, source, name: nameOf(c) })
  }
  const contact = (ref: CardRef): number => add({ ref, source: OWN, name: NO_NAME })

  // The person's own cards first, so theirs is the name shown.
  const records = [...book.records].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
  for (const { id, record } of records) if (record.kind === 'cards') addCards(id, OWN, record.cards)
  for (const { id, cards } of book.sources) addCards(id, id, cards)
  const cardCount = nodes.length
  const numbers = (book.numbers ?? []).filter((n) => E164.test(n)).map((wa) => contact({ wa }))
  const addresses = (book.addresses ?? [])
    .map(normalizeBookEmail)
    .filter(isAddress)
    .map((mail) => contact({ mail }))
  // What the person said. A ref to a card that is not there is ignored; a
  // number or an address needs no card.
  const find = (ref: CardRef): number | undefined => ('in' in ref ? at.get(refKey(ref)) : contact(ref))
  const said = (kind: 'same' | 'different') =>
    records.flatMap(({ id, record }) => {
      if (record.kind !== kind || isSelfLink(record)) return []
      const [a, b] = [find(record.a), find(record.b)]
      return a === undefined || b === undefined ? [] : [{ id, a, b }]
    })
  const corrections = records.flatMap(({ record }) => {
    const of = record.kind === 'edit' ? find(record.of) : undefined
    return record.kind !== 'edit' || of === undefined ? [] : [{ of, name: record.name.trim(), company: record.company.trim() }]
  })
  /** latest gives each thing's last correction, unless that one takes the names away. Records are in the order of their ids. */
  const latest = (of: (n: number) => number): Map<number, (typeof corrections)[number]> =>
    new Map([...new Map(corrections.map((c) => [of(c.of), c]))].filter(([, c]) => c.name !== '' || c.company !== ''))
  // A number or an address the person named is one the app knows, whoever's it is.
  const wanted = new Set([...numbers, ...addresses, ...latest((n) => n).keys()])
  const groups = new Groups()
  const apart = said('different')
  /** blockedPairs gives every two groups that hold what the person told apart. */
  const blockedPairs = (): Set<string> => new Set(apart.map((d) => Pairs.key(groups.root(d.a), groups.root(d.b))))

  const joins: { a: number; b: number; reason: JoinReason; record?: string }[] = []
  const unapplied: string[] = []
  for (const { id, a, b } of said('same')) {
    const key = Pairs.key(groups.root(a), groups.root(b))
    if (apart.some((d) => Pairs.key(groups.root(d.a), groups.root(d.b)) === key)) {
      unapplied.push(id)
      continue
    }
    groups.join(a, b)
    joins.push({ a, b, reason: 'confirmed', record: id })
  }

  // Every phone and address, with the cards that hold it.
  const phones = new Map<string, number[]>()
  const mails = new Map<string, number[]>()
  const hold = <K>(index: Map<K, number[]>, key: K, n: number): void => {
    const held = index.get(key)
    if (held === undefined) index.set(key, [n])
    else if (held[held.length - 1] !== n) held.push(n)
  }
  for (let n = 0; n < cardCount; n++) {
    const card = nodes[n].card as BookCard
    for (const p of card.phones) if ('e164' in p) hold(phones, p.e164, n)
    for (const e of card.emails) {
      const mail = normalizeBookEmail(e)
      if (isAddress(mail)) hold(mails, mail, n)
    }
  }

  /** one gives a node of each person among held, the first of each. */
  const one = (held: readonly number[]): number[] => {
    const first = new Map<number, number>()
    for (const n of held) if (!first.has(groups.root(n))) first.set(groups.root(n), n)
    return [...first.values()]
  }

  // 1. Cards of different sources that share a phone or an address.
  const edges = new Pairs<Edge>()
  const maybe: { a: number; b: number; reason: SuggestionReason }[] = []
  let blocked = blockedPairs()
  for (const [index, reason] of [
    [phones, 'phone'],
    [mails, 'email'],
  ] as const) {
    for (const held of index.values()) {
      const people = one(held)
      if (people.length < 2) continue
      // One person in each source: a source with two of them says nothing.
      const seen = new Set<string>()
      let single = true
      for (const s of new Set(held.map((n) => `${groups.root(n)} ${nodes[n].source}`))) {
        const source = s.slice(s.indexOf(' ') + 1)
        if (seen.has(source)) single = false
        seen.add(source)
      }
      if (!single && people.length > MAX_SUGGESTED_PEOPLE) continue // shared alone
      // Any card of each person that holds it speaks for them, one per name.
      const of = new Map<number, Map<string, number>>()
      for (const n of held) {
        const named = of.get(groups.root(n)) ?? new Map<string, number>()
        if (!named.has(nameKey(nodes[n].name))) named.set(nameKey(nodes[n].name), n)
        of.set(groups.root(n), named)
      }
      for (let i = 0; i < people.length; i++) {
        for (let j = i + 1; j < people.length; j++) {
          const [x, y] = [people[i], people[j]].map((n) => [...(of.get(groups.root(n)) as Map<string, number>).values()])
          let pair: { a: number; b: number } | undefined
          for (const a of x) {
            const b = y.find((n) => agree(nodes[a].name, nodes[n].name))
            if (b === undefined) continue
            pair = { a, b }
            break
          }
          const key = Pairs.key(groups.root(people[i]), groups.root(people[j]))
          if (blocked.has(key)) continue
          if (pair !== undefined && single) {
            if (!edges.has(key)) edges.set(key, { ...pair, reason })
          } else if (people.length <= MAX_SUGGESTED_PEOPLE) {
            maybe.push({ a: people[i], b: people[j], reason: pair !== undefined ? 'several_people' : reason === 'phone' ? 'shared_phone' : 'shared_email' })
          }
        }
      }
    }
  }
  // A set of people joins only when each matches every other.
  const reach = new Groups()
  for (const e of edges.values()) reach.join(groups.root(e.a), groups.root(e.b))
  const sets = new Map<number, { people: Set<number>; edges: Edge[] }>()
  for (const e of edges.values()) {
    const r = reach.root(groups.root(e.a))
    const set = sets.get(r) ?? { people: new Set<number>(), edges: [] }
    set.people.add(groups.root(e.a)).add(groups.root(e.b))
    set.edges.push(e)
    sets.set(r, set)
  }
  for (const set of sets.values()) {
    const n = set.people.size
    if (set.edges.length === (n * (n - 1)) / 2) {
      for (const e of set.edges) {
        groups.join(e.a, e.b)
        joins.push(e)
      }
    } else for (const e of set.edges) maybe.push({ a: e.a, b: e.b, reason: 'chain' })
  }
  blocked = blockedPairs()

  // 2. The numbers and addresses the app knows, each to the one person who
  // has it. Those the person linked to one another go together, and one they
  // linked to a card stays where they put it.
  const variants = new Map<string, number[]>()
  // One card of each person is enough, or a thousand spellings of one
  // address would each go through a thousand cards.
  const spelt = new Set<string>()
  for (const [mail, held] of mails) {
    const key = gmailKey(mail)
    if (key === undefined) continue
    for (const n of held) {
      const by = `${groups.root(n)} ${key}`
      if (!spelt.has(by)) hold(variants, key, n)
      spelt.add(by)
    }
  }
  const loose = new Map<number, number[]>()
  for (let n = cardCount; n < nodes.length; n++) {
    const root = groups.root(n)
    if (root >= cardCount) hold(loose, root, n)
  }
  const contactJoins: typeof joins = []
  const ofContacts: typeof maybe = []
  for (const [root, contacts] of loose) {
    if (contacts.length === 1 && !wanted.has(root)) continue
    /** candidates gives, for each person that holds what one of the contacts looks for, the first contact that finds them; past MAX_SUGGESTED_PEOPLE it stops, since then none is suggested. */
    const candidates = (heldBy: (ref: CardRef) => readonly number[] | undefined): { a: number; b: number }[] => {
      const found = new Map<number, { a: number; b: number }>()
      for (const b of contacts)
        for (const a of heldBy(nodes[b].ref) ?? []) {
          const person = groups.root(a)
          if (!found.has(person) && !blocked.has(Pairs.key(root, person))) found.set(person, { a, b })
          if (found.size > MAX_SUGGESTED_PEOPLE) return [...found.values()]
        }
      return [...found.values()]
    }
    const several = (found: { a: number; b: number }[], reason: SuggestionReason): void => {
      if (found.length <= MAX_SUGGESTED_PEOPLE) for (const f of found) ofContacts.push({ ...f, reason })
    }
    const exact = candidates((ref) => ('wa' in ref ? phones.get(ref.wa) : 'mail' in ref ? mails.get(ref.mail) : undefined))
    if (exact.length > 0) {
      if (exact.length === 1) contactJoins.push({ ...exact[0], reason: 'wa' in nodes[exact[0].b].ref ? 'phone' : 'email' })
      else several(exact, 'several_people')
      continue
    }
    // Both forms are contacts: two numbers, for all anyone knows.
    let both = false
    const second = candidates((ref) => {
      const other = 'wa' in ref ? otherNinthDigitForm(ref.wa) : undefined
      if (!('wa' in ref) || other === undefined) return undefined
      both ||= at.has(refKey({ wa: other })) || phones.has(ref.wa)
      return phones.get(other)
    })
    if (options.joinNinthDigit === true && second.length === 1 && !both) contactJoins.push({ ...second[0], reason: 'ninth_digit' })
    else several(second, 'ninth_digit')
    several(
      candidates((ref) => ('mail' in ref ? variants.get(gmailKey(ref.mail) ?? '') : undefined)),
      'gmail_variant',
    )
  }
  // Two the person told apart that would both join one person: neither does,
  // or the order they came in would decide.
  const whose = new Map(contactJoins.map((j) => [groups.root(j.b), groups.root(j.a)]))
  const rivals = new Set<number>()
  for (const { a, b } of apart) {
    const [x, y] = [groups.root(a), groups.root(b)]
    if (whose.has(x) && whose.get(x) === whose.get(y)) rivals.add(x).add(y)
  }
  // Joined after every one was judged, so none is judged by another's join.
  const joining = contactJoins.filter((j) => !rivals.has(groups.root(j.b)))
  for (const { a, b } of contactJoins) if (rivals.has(groups.root(b))) ofContacts.push({ a, b, reason: 'several_contacts' })
  for (const j of joining) {
    groups.join(j.a, j.b)
    joins.push(j)
  }
  blocked = blockedPairs()

  // 3. The suggestions, once everybody is who they are: those of the app's
  // own contacts first, then the strongest reason first.
  const suggested = new Pairs<(typeof maybe)[number]>()
  const suggest = (a: number, b: number, reason: SuggestionReason): void => {
    const key = Pairs.key(groups.root(a), groups.root(b))
    if (groups.root(a) !== groups.root(b) && !blocked.has(key) && !suggested.has(key)) suggested.set(key, { a, b, reason })
  }
  for (const s of [...ofContacts, ...maybe]) suggest(s.a, s.b, s.reason)
  const pairs = (held: readonly number[], reason: SuggestionReason): void => {
    const people = one(held)
    if (people.length > MAX_SUGGESTED_PEOPLE) return
    for (let i = 0; i < people.length; i++) for (let j = i + 1; j < people.length; j++) suggest(people[i], people[j], reason)
  }
  for (const [phone, held] of phones) {
    const other = otherNinthDigitForm(phone)
    if (other !== undefined && phone.length > other.length && phones.has(other)) pairs([...held, ...(phones.get(other) as number[])], 'ninth_digit')
  }
  for (const held of variants.values()) pairs(held, 'gmail_variant')
  const byName = new Map<string, number[]>()
  for (let n = 0; n < cardCount; n++) {
    const { words, person, generation } = nodes[n].name
    for (const name of [words, person]) if (name.length >= 2 || name[0]?.includes('@')) hold(byName, `${name.join(' ')}, ${generation}`, n)
  }
  for (const held of byName.values()) pairs(held, 'name')

  return answer()

  /** answer writes the groups out, each person where their first contact stands. */
  function answer(): BookMatch {
    const people: BookPerson[] = []
    const index = new Map<number, number>()
    const members = new Map<number, number[]>()
    for (let n = 0; n < nodes.length; n++) hold(members, groups.root(n), n)
    const corrected = latest((n) => groups.root(n))
    for (const [root, all] of members) {
      // A number or an address alone, that the person never named, is nobody.
      if (all.length === 1 && nodes[all[0]].card === undefined && !corrected.has(root)) continue
      index.set(root, people.length)
      const person: BookPerson = { cards: [], numbers: [], addresses: [], name: '', company: '', joins: [] }
      for (const n of all) {
        const { ref, card } = nodes[n]
        if ('in' in ref) person.cards.push(ref)
        else if ('wa' in ref) person.numbers.push(ref.wa)
        else person.addresses.push(ref.mail)
        if (card !== undefined) {
          person.name ||= fullName(card)
          person.company ||= card.company.trim()
        }
      }
      people.push(person)
    }
    const personOf = (n: number): number | undefined => index.get(groups.root(n))
    for (const j of joins) {
      const join: BookJoin = { a: nodes[j.a].ref, b: nodes[j.b].ref, reason: j.reason }
      if (j.record !== undefined) join.record = j.record
      people[personOf(j.a) as number].joins.push(join)
    }
    for (const [root, { name, company }] of corrected) {
      const person = people[index.get(root) as number]
      person.name = name || person.name
      person.company = company || person.company
    }

    const shared: SharedContact[] = []
    const list = (contactRef: SharedContact['contact'], held: readonly number[]): void => {
      const on = [...new Set(held.map((n) => personOf(n) as number))].sort((a, b) => a - b)
      // One that is somebody's already has its answer.
      const n = at.get(refKey(contactRef))
      if (on.length < 2 || (n !== undefined && personOf(n) !== undefined)) return
      const names = new Set(on.map((p) => people[p].name))
      const [name] = names
      shared.push({ contact: contactRef, people: on, ...(names.size === 1 && name !== '' ? { name } : {}) })
    }
    for (const [wa, held] of phones) list({ wa }, held)
    for (const [mail, held] of mails) list({ mail }, held)
    const suggestions = [...suggested.values()].map(({ a, b, reason }) => ({ a: nodes[a].ref, b: nodes[b].ref, reason }))
    return { people, suggestions, shared, unapplied }
  }
}
