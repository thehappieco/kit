// Which contacts are one person (SPEC section 11.23): every case of the
// vector file, whose answers were written by hand, and what holds for any
// book: the same answer in any order of its sources and records, every card
// in one person, no join the rules do not allow, and no blow-up.

import { describe, expect, it } from 'vitest'

import * as platform from '../src/profiles/platform.js'
import { PLATFORM_FORMAT, text } from './vectors.js'

const file = JSON.parse(text('platform/address-book-v1/matching.json'))

describe('platform/address-book-v1/matching.json', () => {
  it('has the header of its kind', () => {
    expect([file.format, file.version, file.kind]).toEqual([PLATFORM_FORMAT, 1, 'address-book-matching'])
  })
  for (const c of file.cases) {
    it(`${c.op}/${c.name}`, () => {
      switch (c.op) {
        case 'match': {
          const { people, suggestions, shared, unapplied } = c
          return expect(platform.matchBook(c.book, c.options)).toEqual({ people, suggestions, shared, unapplied })
        }
        case 'names':
          expect(platform.bookNamesAgree(c.a, c.b)).toBe(c.agree)
          return expect(platform.bookNamesAgree(c.b, c.a)).toBe(c.agree)
        case 'ninth-digit': {
          const other = platform.otherNinthDigitForm(c.input)
          expect(other).toBe(c.want)
          if (other !== undefined) expect(platform.otherNinthDigitForm(other)).toBe(c.input)
          return
        }
        default:
          throw new Error(`op ${c.op} is not handled`)
      }
    })
  }
})

/** random is a small seeded generator, so that a failure names its case. */
function random(seed: number): (n: number) => number {
  let x = seed + 0x9e3779b9
  return (n) => {
    x = (x + 0x6d2b79f5) | 0
    let t = Math.imul(x ^ (x >>> 15), 1 | x)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) % n
  }
}

const SOURCES = ['1c9e4f70-8a2b-4d3c-9e5f-0a1b2c3d4e5f', 'b7d6e5f4-0c1b-4a29-8f3e-2d1c0b9a8f7e', 'd0e1f2a3-b4c5-4d6e-9f70-8192a3b4c5d6']
const PHONES = ['+12025550123', '+12025550199', '+551133334444', '+5511988887777', '+551188887777']
const MAILS = ['ana@example.com', 'a.silva@gmail.com', 'asilva+x@gmail.com']
// A family on one line: compound given names, titles, a father and his son.
const NAMES = [
  ...['Ana Silva', 'Ana Paula Silva', 'Bia Silva', 'Ana', ''],
  ...['Maria Clara Silva', 'Maria Eduarda Silva', 'Sr. Silva', 'Sra. Silva', 'Dra. Ana Silva', 'João Silva', 'João Silva Filho', 'João Silva Jr.', 'Silva, Ana', 'Ana e João Silva', 'ana@example.com'],
]
const recordID = (i: number): string => `01a3c0e0-0200-7aaa-8bbb-${i.toString(16).padStart(12, '0')}`

/** makeBook makes a small book whose contacts meet often. */
function makeBook(seed: number): platform.OpenBook {
  const r = random(seed)
  const pick = <T>(of: readonly T[]): T => of[r(of.length)]
  const some = <T>(of: readonly T[]): T[] => of.filter(() => r(4) === 0)
  const cards = (n: number): platform.BookCard[] =>
    Array.from({ length: n }, (_, i) => ({ id: `c${i}`, name: pick(r(2) === 0 ? NAMES.slice(0, 5) : NAMES), given: '', family: '', phones: some(PHONES).map((e164) => ({ e164 })), emails: some(MAILS), company: pick(['', '', '', 'Silva', 'Acme']) }))
  const sources = SOURCES.map((id) => ({ id, cards: cards(r(4)) }))
  const own = { id: recordID(0), record: { app: 'mailie', kind: 'cards', cards: cards(r(3)) } as platform.BookRecord }
  const refs: platform.CardRef[] = [
    ...[...sources, { id: own.id, cards: own.record.kind === 'cards' ? own.record.cards : [] }].flatMap((s) => s.cards.map((c) => ({ in: s.id, id: c.id }))),
    ...PHONES.map((wa) => ({ wa })),
    ...MAILS.map((mail) => ({ mail })),
  ]
  const links = Array.from({ length: r(5) }, (_, i) => ({
    id: recordID(i + 1),
    record: { app: 'wappie', kind: r(2) === 0 ? 'same' : 'different', a: pick(refs), b: pick(refs) } as platform.BookRecord,
  }))
  const edits = Array.from({ length: r(3) }, (_, i) => ({
    id: recordID(i + 10),
    record: { app: 'mailie', kind: 'edit', of: pick(refs), name: pick(['Aninha', '', ' ']), company: pick(['', '', 'Loja']) } as platform.BookRecord,
  }))
  return { sources, records: [own, ...links, ...edits], numbers: some(PHONES), addresses: some(MAILS) }
}

const key = (r: platform.CardRef): string => JSON.stringify('in' in r ? [r.in, r.id] : 'wa' in r ? r.wa : r.mail)
const refsOf = (p: platform.BookPerson): string[] => [...p.cards.map(key), ...p.numbers.map((wa) => key({ wa })), ...p.addresses.map((mail) => key({ mail }))]

/** partition is who is with whom, in no order. */
const partition = (m: platform.BookMatch): string[] => m.people.map((p) => refsOf(p).sort().join(' ')).sort()

describe('matchBook, for any book', () => {
  it('joins only what the rules allow, whatever the book', () => {
    const reasons = new Set<string>()
    for (let seed = 0; seed < 4000; seed++) {
      const book = makeBook(seed)
      const joinNinthDigit = seed % 3 === 0
      const got = platform.matchBook(book, { joinNinthDigit })
      const cards = new Map([
        ...book.sources.flatMap((s) => s.cards.map((c) => [key({ in: s.id, id: c.id }), { c, source: s.id }] as const)),
        ...book.records.flatMap(({ id, record }) => (record.kind === 'cards' ? record.cards.map((c) => [key({ in: id, id: c.id }), { c, source: 'own' }] as const) : [])),
      ])
      const who = new Map<string, number>()
      got.people.forEach((p, i) => refsOf(p).forEach((r) => (expect(who.has(r), `seed ${seed}: ${r} twice`).toBe(false), who.set(r, i))))
      for (const c of cards.keys()) expect(who.has(c), `seed ${seed}: ${c} is lost`).toBe(true)

      const apart = book.records.flatMap(({ record: x }) => (x.kind === 'different' && !platform.isSelfLink(x) ? [[key(x.a), key(x.b)]] : []))
      for (const [a, b] of apart) expect(who.has(a) && who.get(a) === who.get(b), `seed ${seed}: joined what is different`).toBe(false)

      const unapplied = new Set(got.unapplied)
      for (const { id, record: x } of book.records) {
        if (x.kind !== 'same' || platform.isSelfLink(x) || unapplied.has(id)) continue
        expect(who.get(key(x.a)), `seed ${seed}: a confirmed join is missing`).toBe(who.get(key(x.b)))
      }

      for (const p of got.people) {
        // The confirmed links make blocks; each automatic join is between two.
        const block = new Map(refsOf(p).map((r) => [r, r]))
        const root = (r: string): string => (block.get(r) === r ? r : root(block.get(r) as string))
        for (const j of p.joins) if (j.reason === 'confirmed') block.set(root(key(j.a)), root(key(j.b)))
        const direct = new Set<string>()
        for (const j of p.joins) {
          reasons.add(j.reason)
          if (j.reason === 'confirmed') continue
          expect(j.reason !== 'ninth_digit' || joinNinthDigit, `seed ${seed}: a ninth digit joined by itself`).toBe(true)
          const a = cards.get(key(j.a)) as { c: platform.BookCard; source: string }
          const b = cards.get(key(j.b))
          const has = (c: platform.BookCard, what: string): boolean => [...c.phones.map((x) => ('e164' in x ? x.e164 : '')), ...c.emails].includes(what)
          if (b === undefined) {
            const what = 'wa' in j.b ? j.b.wa : 'mail' in j.b ? j.b.mail : ''
            const held = j.reason === 'ninth_digit' ? (platform.otherNinthDigitForm(what) as string) : what
            const holders = new Set([...cards].filter(([k, { c }]) => has(c, held) && !apart.some(([x, y]) => who.get(x) === who.get(key(j.b)) && who.get(y) === who.get(k) && x !== y) && !apart.some(([y, x]) => who.get(x) === who.get(key(j.b)) && who.get(y) === who.get(k))).map(([k]) => who.get(k)))
            expect(has(a.c, held), `seed ${seed}: joined to a card that does not hold it`).toBe(true)
            expect(holders.size, `seed ${seed}: ${what} is on several people`).toBe(1)
            continue
          }
          expect(a.source, `seed ${seed}: one source`).not.toBe(b.source)
          expect(platform.bookNamesAgree(a.c, b.c), `seed ${seed}: names`).toBe(true)
          expect([...PHONES, ...MAILS].some((x) => has(a.c, x) && has(b.c, x)), `seed ${seed}: nothing shared`).toBe(true)
          direct.add([root(key(j.a)), root(key(j.b))].sort().join(' '))
        }
        // No chain: every two blocks that hold a card match directly.
        const blocks = [...new Set(p.cards.map((c) => root(key(c))))].sort()
        blocks.forEach((a, i) => blocks.slice(i + 1).forEach((b) => expect(direct.has(`${a} ${b}`), `seed ${seed}: a chain`).toBe(true)))
      }
      // Each person has the name of their last correction, and one of an empty
      // correction their card's. Nobody is a number alone without a name.
      const edits = book.records.flatMap(({ record: x }) => (x.kind === 'edit' ? [x] : []))
      for (const p of got.people) {
        const last = edits.filter((x) => refsOf(p).includes(key(x.of))).at(-1)
        const own = p.cards.map((c) => (cards.get(key(c)) as { c: platform.BookCard }).c)
        expect(p.name, `seed ${seed}: a name`).toBe(last?.name.trim() || (own.find((c) => c.name !== '')?.name ?? ''))
        expect(p.company, `seed ${seed}: a company`).toBe(last?.company.trim() || (own.find((c) => c.company !== '')?.company ?? ''))
        if (refsOf(p).length === 1 && own.length === 0) expect(p.name + p.company, `seed ${seed}: a person of nothing`).not.toBe('')
      }
      for (const x of edits) {
        const last = edits.filter((y) => key(y.of) === key(x.of)).at(-1) as typeof x
        if ('in' in x.of || (last.name + last.company).trim() === '') continue
        expect(who.has(key(x.of)), `seed ${seed}: a contact the person named is nobody`).toBe(true)
      }
      for (const s of got.suggestions) {
        reasons.add(s.reason)
        const [a, b] = [who.get(key(s.a)) ?? key(s.a), who.get(key(s.b)) ?? key(s.b)]
        expect(a, `seed ${seed}: suggests a person to themselves`).not.toBe(b)
        for (const [x, y] of apart) {
          const pair = [who.get(x) ?? x, who.get(y) ?? y]
          expect(pair.includes(a) && pair.includes(b), `seed ${seed}: suggests what is different`).toBe(false)
        }
      }

      const turned = platform.matchBook({
        sources: [...book.sources].reverse().map((s) => ({ ...s, cards: [...s.cards].reverse() })),
        records: [...book.records].reverse(),
        numbers: [...(book.numbers ?? [])].reverse(),
        addresses: [...(book.addresses ?? [])].reverse(),
      }, { joinNinthDigit })
      expect(partition(turned), `seed ${seed}: another order, other people`).toEqual(partition(got))
    }
    // The books above reach every reason there is.
    expect([...reasons].sort()).toEqual(['chain', 'confirmed', 'email', 'gmail_variant', 'name', 'ninth_digit', 'phone', 'several_contacts', 'several_people', 'shared_email', 'shared_phone'])
  })

  it('agrees on two names only when nothing in them tells two people apart', () => {
    // Each name is made of its parts, so what must hold is known without reading it.
    const r = random(7)
    const pick = <T>(of: readonly T[]): T => of[r(of.length)]
    const GIVEN = [['Maria'], ['Maria', 'Clara'], ['Maria', 'Eduarda'], ['João'], ['João', 'Pedro'], ['João', 'Paulo'], []]
    const FAMILY = [['Silva'], ['Souza'], ['Silva', 'Souza'], ['Ford'], ['Tesla'], []]
    const TITLES = [['', ''], ['', ''], ['Sr.', 'his'], ['Sra.', 'hers'], ['Dr.', 'his'], ['Dra.', 'hers'], ['Mr', 'his'], ['Mrs', 'hers']]
    const GENERATIONS = [['', ''], ['', ''], ['Jr.', 'junior'], ['Júnior', 'junior'], ['Filho', 'filho'], ['Neto', 'neto'], ['Sr.', 'senior'], ['Senior', 'senior'], ['Pai', 'pai']]
    const plain = (w: string): string => w.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
    const make = () => {
      const [given, family] = [pick(GIVEN), pick(FAMILY)]
      const [[title, whose], [generation, line]] = [pick(TITLES), pick(GENERATIONS)]
      const words = [...given, ...family]
      // After a first word "e" joins two people, so "Silva e Souza" needs a given name.
      const joined = family.length > 1 ? family.join(pick(given.length > 0 ? [' ', ' de ', ' e '] : [' ', ' de '])) : family.join(' ')
      // "Silva, Ana" only with both; the generation stands last, or after a comma.
      const swap = r(4) === 0 && given.length > 0 && family.length > 0 && generation === ''
      const own = swap ? `${joined}, ${`${title} ${given.join(' ')}`.trim()}` : `${title} ${given.join(' ')} ${joined}`.trim().replace(/ +/g, ' ')
      const name = generation === '' ? own : `${own}${r(3) === 0 ? ',' : ''} ${generation}`
      const company = pick(['', '', 'Ford', 'Tesla', 'Maria'])
      const card = { id: 'x', name: r(3) === 0 ? name.toUpperCase() : name, given: '', family: '', phones: [], emails: [], company }
      return { card, given, family, words: words.map(plain), whose, line: words.length === 0 ? '?' : line, company: plain(company) }
    }
    const within = (a: string[], b: string[]): boolean => {
      let from = 0
      return a.length >= 2 && a[0] === b[0] && a.every((w) => (from = b.indexOf(w, from) + 1) > 0)
    }
    let [agreed, refused] = [0, 0]
    for (let i = 0; i < 40000; i++) {
      const [a, b] = [make(), make()]
      const names = `"${a.card.name}" of "${a.company}" and "${b.card.name}" of "${b.company}"`
      const got = platform.bookNamesAgree(a.card, b.card)
      expect(platform.bookNamesAgree(b.card, a.card), names).toBe(got)
      if (a.words.length > 0) expect(platform.bookNamesAgree(a.card, a.card), names).toBe(true)
      // A title or a generation word alone is a name of its own.
      if (a.words.length === 0 || b.words.length === 0) continue
      const bare = (n: typeof a): string => n.words.filter((w) => w !== n.company).join(' ')
      const [x, y] = [a.words.join(' '), b.words.join(' ')]
      const alone = x === y || (x === bare(b) && y !== '') || (y === bare(a) && x !== '')
      const titled = a.whose !== '' && b.whose !== '' && a.whose !== b.whose
      const one = a.line === b.line && (within(a.words, b.words) || within(b.words, a.words) || (alone && !(titled && Math.min(a.words.length, b.words.length) === 1)))
      expect(got, names).toBe(one)
      if (got) agreed++
      else refused++
    }
    expect([agreed > 500, refused > 500]).toEqual([true, true])
  })

  it('stays quick on thousands of spellings of one Gmail address', () => {
    const of = (prefix: string): string[] => Array.from({ length: 30000 }, (_, i) => `a+${prefix}${i}@gmail.com`)
    const cards = of('').map((mail, i) => ({ id: `c${i}`, name: '', given: '', family: '', phones: [], emails: [mail], company: '' }))
    const start = performance.now()
    const got = platform.matchBook({ sources: [{ id: SOURCES[0], cards }], records: [], addresses: of('x') })
    expect([got.people.length, got.suggestions.length]).toEqual([30000, 0])
    // And with every card the person's word for one and the same.
    const records = cards.slice(1).map((c, i) => ({
      id: recordID(i),
      record: { app: 'mailie', kind: 'same', a: { in: SOURCES[0], id: 'c0' }, b: { in: SOURCES[0], id: c.id } } as platform.BookRecord,
    }))
    const one = platform.matchBook({ sources: [{ id: SOURCES[0], cards }], records, addresses: of('x') })
    expect([one.people.length, one.suggestions.length]).toEqual([1, 30000])
    expect(performance.now() - start).toBeLessThan(3000)
  })

  it('stays quick on the largest book, one phone and one name on everybody', () => {
    const cards = Array.from({ length: 10000 }, (_, i) => ({
      id: `c${i}`, name: 'Ana Silva', given: '', family: '', phones: [{ e164: '+551133334444' }, { e164: `+5511${900000000 + i}` }], emails: ['info@example.com'], company: 'Acme',
    }))
    const links = Array.from({ length: 5000 }, (_, i) => ({
      id: recordID(i),
      record: { app: 'wappie', kind: i % 2 === 0 ? 'different' : 'same', a: { in: SOURCES[0], id: `c${i}` }, b: { in: SOURCES[1], id: `c${i}` } } as platform.BookRecord,
    }))
    const start = performance.now()
    const got = platform.matchBook({ sources: SOURCES.slice(0, 2).map((id) => ({ id, cards })), records: links, numbers: cards.map((c) => c.phones[1].e164), addresses: ['info@example.com'] })
    expect(got.shared.length).toBeGreaterThan(0)
    // Each card and its twin share a mobile, but for the 2500 told apart.
    expect(got.people.length).toBe(10000 + 2500)
    expect(performance.now() - start).toBeLessThan(20000)
  })
})
