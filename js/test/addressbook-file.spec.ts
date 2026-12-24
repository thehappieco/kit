// A contact file read and written (SPEC section 11.24): made-up files as each
// maker writes them, then files of hostile bytes, which are refused or read
// and never throw, and cards that come back from their own export.

import { describe, expect, it } from 'vitest'

import * as platform from '../src/profiles/platform.js'
import type { BookCard, ContactFile, ContactFileOptions } from '../src/profiles/platform.js'

const parse = platform.parseContactFile
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s)

/** read gives a file's cards without their ids, after checking each id. */
function read(file: Uint8Array | string, options?: ContactFileOptions) {
  const got = parse(file, options)
  if (!got.ok) throw new Error(got.reason)
  expect(new Set(got.cards.map((c) => c.id)).size).toBe(got.cards.length)
  for (const c of got.cards) expect(c.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
  return { ...got, cards: got.cards.map(({ id: _, ...rest }) => rest) }
}
const reason = (f: ContactFile): string | undefined => (f.ok ? undefined : f.reason)
const card = (c: Partial<BookCard>): Omit<BookCard, 'id'> => ({ name: '', given: '', family: '', phones: [], emails: [], company: '', ...c })
const vcard = (...lines: string[]): string => ['BEGIN:VCARD', 'VERSION:3.0', ...lines, 'END:VCARD', ''].join('\r\n')

describe('parseContactFile, a vCard', () => {
  it('reads what the book keeps of a 3.0 card, and nothing else', () => {
    const got = read(
      vcard(
        'N:Silva;Ana;Paula;Dra.;Neta', 'FN:Ana Silva', 'ORG:Acme\\, Ltda;Vendas', 'TITLE:CEO', 'BDAY:1990-01-01', 'NOTE:segredo',
        'item1.TEL;type=CELL;type=pref:+55 (11) 98888-7777', 'TEL;TYPE=HOME:11 3333-4444', 'TEL;TYPE=WORK,FAX:+12025550100', 'TEL;TYPE=PAGER:+12025550101',
        'item2.EMAIL;type=INTERNET:Ana@Example.com', 'EMAIL:ana@example.com', 'ADR:;;Rua A;;;;', 'PHOTO;ENCODING=b;TYPE=JPEG:AAAA', ' BBBB',
      ),
      { country: 'BR' },
    )
    expect(got).toEqual({
      ok: true, format: 'vcard', skipped: 0, dropped: 0,
      cards: [card({ name: 'Ana Silva', given: 'Ana', family: 'Silva', company: 'Acme, Ltda', phones: [{ e164: '+5511988887777' }, { e164: '+551133334444' }], emails: ['Ana@Example.com'] })],
    })
  })

  it('reads a 4.0 card: tel: URIs, quoted parameters, a group', () => {
    const got = read(['BEGIN:VCARD', 'VERSION:4.0', 'FN:Ana', 'TEL;VALUE=uri;TYPE="voice,home":tel:+1-202-555-0123', 'TEL;VALUE=uri:tel:+1-202-555-0199;ext=12', 'g.EMAIL;X="a:b;c":mailto:ana@example.com', 'END:VCARD'].join('\n'))
    expect(got.cards).toEqual([card({ name: 'Ana', phones: [{ e164: '+12025550123' }, { raw: '+1-202-555-0199;ext=12' }], emails: ['ana@example.com'] })])
  })

  it('reads a 2.1 card: quoted-printable with soft line breaks, and a card inside it walked past', () => {
    const got = read(
      ['BEGIN:VCARD', 'VERSION:2.1', 'N;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:Gon=C3=A7alves;Jos=C3=A9', 'FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:Jos=C3=A9 =', 'Gon=C3=A7alves',
        'AGENT:', 'BEGIN:VCARD', 'FN:Somebody Else', 'TEL:+12025550100', 'END:VCARD', 'TEL;CELL:+12025550123', 'ORG;ENCODING=QUOTED-PRINTABLE:Caf=E9', 'END:VCARD'].join('\r\n'),
    )
    expect(got.cards).toEqual([card({ name: 'José Gonçalves', given: 'José', family: 'Gonçalves', company: 'Café', phones: [{ e164: '+12025550123' }] })])
  })

  it('takes the number of a WAID only where the text has none', () => {
    const got = read(vcard('FN:Ana', 'TEL;waid=551188887777:98888-7777') + vcard('FN:Bia', 'TEL;waid=551188887777:+55 11 98888-7777') + vcard('FN:Caio', 'TEL;waid=x:123'))
    expect(got.cards.map((c) => c.phones)).toEqual([[{ e164: '+551188887777' }], [{ e164: '+5511988887777' }], [{ raw: '123' }]])
  })

  it('joins folded lines, inside a letter too', () => {
    expect(read('BEGIN:VCARD\nFN:Ana\n  Silva\n\t Souza\nEND:VCARD').cards[0].name).toBe('Ana Silva Souza')
    const whole = utf8(vcard('FN:José Silva'))
    const at = whole.indexOf(0xa9)
    expect(read(Uint8Array.from([...whole.slice(0, at), 0x0d, 0x0a, 0x20, ...whole.slice(at)])).cards[0].name).toBe('José Silva')
  })

  it('reads the encodings files come in', () => {
    const text = vcard('FN:José')
    const wide = (little: boolean): Uint8Array => Uint8Array.from([...`\ufeff${text}`].flatMap((c) => { const n = c.charCodeAt(0); return little ? [n & 255, n >> 8] : [n >> 8, n & 255] }))
    for (const file of [text, `\ufeff${text}`, utf8(text), utf8(`\ufeff${text}`), wide(true), wide(false), Uint8Array.from([...text].map((c) => c.charCodeAt(0)))]) expect(read(file).cards[0].name).toBe('José')
  })

  it('names a card by its parts when it has no name, and skips one with nothing', () => {
    expect(read(vcard('FN: ', 'N:Silva;Ana;;Dra.;') + vcard('NOTE:x') + vcard('ORG:Acme'))).toMatchObject({ skipped: 1, dropped: 0, cards: [card({ name: 'Dra. Ana Silva', given: 'Ana', family: 'Silva' }), card({ company: 'Acme' })] })
  })

  it('counts what a card cannot hold', () => {
    const long = 'x'.repeat(5000)
    const got = read(vcard('FN:Ana', `ORG:${long}`, 'EMAIL:nobody', `TEL:${long}`, `EMAIL:${'x'.repeat(100000)}@example.com`, 'FN;ENCODING=B:QW5h', ...Array.from({ length: 502 }, (_, i) => `TEL:${i}x`)))
    expect(got.dropped).toBe(5 + 2)
    expect(got.cards).toHaveLength(1)
    expect(got.cards[0]).toMatchObject({ name: 'Ana', company: '', emails: [] })
    expect(got.cards[0].phones).toHaveLength(platform.MAX_CARD_ENTRIES)
  })

  it('mends a letter cut in half, and skips a contact larger than a record', () => {
    expect(read(vcard('FN:Ana \ud83d')).cards[0].name).toBe('Ana \ufffd')
    const huge = Array.from({ length: 500 }, (_, i) => `TEL:${String(i).padEnd(1024, 'x')}\r\nEMAIL:${String(i).padEnd(1000, 'x')}@example.com`)
    const got = parse(vcard('FN:Ana', ...huge) + vcard('FN:Bia', ...huge.slice(0, 200)))
    expect(got).toMatchObject({ ok: true, skipped: 1, dropped: 0, cards: [{ name: 'Bia' }] })
    holds(got, 'a large card')
  })

  it("asks a caller's own rules after its own, and believes only E.164", () => {
    const file = vcard('FN:Ana', 'TEL:+12025550123', 'TEL:030 1234567', 'TEL:1', 'TEL:2')
    const phone = (t: string): string => { if (t === '1') return '1'; if (t === '2') throw new Error('no'); return '+49301234567' }
    expect(read(file, { phone }).cards[0].phones).toEqual([{ e164: '+12025550123' }, { e164: '+49301234567' }, { raw: '1' }, { raw: '2' }])
  })
})

describe('parseContactFile, a CSV', () => {
  it("reads Google's export, of now and of before", () => {
    const now = [
      'First Name,Middle Name,Last Name,Name Prefix,Name Suffix,Organization Name,Notes,Labels,E-mail 1 - Label,E-mail 1 - Value,Phone 1 - Label,Phone 1 - Value,Phone 2 - Label,Phone 2 - Value',
      'Ana,Paula,Silva,,Neta,"Acme, Ltda","a ""note""\nof two lines",* myContacts,* ,ana@example.com ::: a2@example.com,Mobile,+55 11 98888-7777,Work Fax,+12025550100',
      ',,,,,,,* myContacts,,,,,,', '', ',,,,,,,,,,,,,',
    ].join('\n')
    expect(read(now)).toEqual({
      ok: true, format: 'google_csv', skipped: 1, dropped: 0,
      cards: [card({ name: 'Ana Paula Silva Neta', given: 'Ana', family: 'Silva', company: 'Acme, Ltda', phones: [{ e164: '+5511988887777' }], emails: ['ana@example.com', 'a2@example.com'] })],
    })
    const before = 'Name,Given Name,Additional Name,Family Name,E-mail 1 - Type,E-mail 1 - Value,Phone 1 - Type,Phone 1 - Value,Organization 1 - Type,Organization 1 - Name\r\nAna S.,Ana,,Silva,*,ana@example.com,Mobile,+12025550123 ::: +12025550199,,Acme\r\n'
    expect(read(before).cards).toEqual([card({ name: 'Ana S.', given: 'Ana', family: 'Silva', company: 'Acme', phones: [{ e164: '+12025550123' }, { e164: '+12025550199' }], emails: ['ana@example.com'] })])
  })

  it("reads Outlook's export, whatever its separator", () => {
    const rows = [
      ['Title', 'First Name', 'Middle Name', 'Last Name', 'Suffix', 'Company', 'Business Fax', 'Business Phone', 'Mobile Phone', 'E-mail Address', 'E-mail Type', 'E-mail 2 Address'],
      ['', 'Ana', '', 'Silva', '', 'Acme', '+12025550100', '(11) 3333-4444', '011 98888-7777', 'ana@example.com', 'SMTP', '/o=Org/cn=ana'],
    ]
    for (const separator of [',', ';', '\t']) {
      const file = rows.map((r) => r.map((f) => `"${f}"`).join(separator)).join('\r\n')
      expect(read(file, { country: 'BR' })).toEqual({
        ok: true, format: 'outlook_csv', skipped: 0, dropped: 1,
        cards: [card({ name: 'Ana Silva', given: 'Ana', family: 'Silva', company: 'Acme', phones: [{ e164: '+5511988887777' }, { e164: '+551133334444' }], emails: ['ana@example.com'] })],
      })
    }
  })
})

describe('parseContactFile, refusing a file whole', () => {
  const contacts = (n: number): string => vcard('FN:Ana').repeat(n)
  it.each<[string, Uint8Array | string, string]>([
    ['nothing', '', 'empty'],
    ['a byte order mark', '\ufeff', 'empty'],
    ['white space', ' \r\n\t', 'empty'],
    ['a header alone', 'First Name,Last Name,E-mail Address\n', 'empty'],
    ['a page', '<!doctype html><p>no', 'unknown_format'],
    ['a CSV of something else', 'date,amount\n2026-01-01,3\n', 'unknown_format'],
    ['a CSV with a header in Portuguese', 'Nome,Sobrenome,Celular\nAna,Silva,1\n', 'unknown_format'],
    ['a zip', Uint8Array.from([0x50, 0x4b, 3, 4, 0, 0, 0xff]), 'unknown_format'],
    ['a vCard that stops', 'BEGIN:VCARD\nFN:Ana\n', 'malformed'],
    ['a vCard that stops after a whole one', `${vcard('FN:Ana')}BEGIN:VCARD\nFN:Bia`, 'malformed'],
    ['a CSV that stops inside a quote', 'First Name,Last Name,E-mail Address\nAna,"Silva\n', 'malformed'],
    ['a contact too many', contacts(platform.MAX_FILE_CONTACTS + 1), 'too_many'],
    ['a byte too many', new Uint8Array(platform.MAX_CONTACT_FILE + 1), 'too_large'],
  ])('%s', (_, file, want) => expect(reason(parse(file))).toBe(want))

  it('and takes as many contacts as a book', () => {
    expect(read(contacts(platform.MAX_FILE_CONTACTS)).cards).toHaveLength(platform.MAX_FILE_CONTACTS)
  })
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

const PIECES = [
  'BEGIN:VCARD', 'END:VCARD', 'VERSION:3.0', 'FN:', 'N:', 'ORG:', 'TEL', 'EMAIL', ';TYPE=', ';waid=', ';ENCODING=QUOTED-PRINTABLE', ';ENCODING=b', ':', ';', ',', '"', '""', '\\', '\\n', '=', '=\r\n', '=C3', '=A9',
  '\r\n', '\n', '\r', ' ', '\t', '\r\n ', ' ::: ', 'First Name', 'Last Name', 'E-mail Address', 'E-mail 1 - Value', 'Phone 1 - Value', 'Phone 1 - Label', 'Labels', 'Ana', 'Silva', '+12025550123', 'a@b', 'tel:', 'é', '😀', '\ud83d', '\u0000', '\u2028', '\ufeff',
]
const HEADS = ['', 'BEGIN:VCARD\n', 'First Name,Last Name,E-mail Address,Mobile Phone\n', 'First Name;Last Name;Phone 1 - Label;Phone 1 - Value;E-mail 1 - Value\n']

/** holds checks that a file was refused with a reason, or gives cards the book takes. */
function holds(got: ContactFile, seed: string): void {
  if (!got.ok) return expect(['empty', 'too_large', 'too_many', 'unknown_format', 'malformed'], seed).toContain(got.reason)
  expect(got.skipped, seed).toBeGreaterThanOrEqual(0)
  expect(got.dropped, seed).toBeGreaterThanOrEqual(0)
  const back = platform.splitBookCards(got.cards).flatMap((cards) => {
    const r = platform.decodeBookRecord(platform.encodeBookRecord({ app: 'mailie', kind: 'cards', cards }))
    return r.kind === 'cards' ? r.cards : []
  })
  expect(back, seed).toEqual(got.cards)
}

describe('parseContactFile, whatever the bytes', () => {
  it('never throws, and gives only cards the book takes', () => {
    let read = 0
    for (let seed = 0; seed < 20000; seed++) {
      const r = random(seed)
      let file: string | Uint8Array = HEADS[r(HEADS.length)] + Array.from({ length: r(40) }, () => PIECES[r(PIECES.length)]).join('') + (r(2) === 0 ? '\nEND:VCARD' : '')
      if (r(2) === 0) {
        file = utf8(file)
        for (let i = r(4); i > 0 && file.length > 0; i--) file[r(file.length)] = r(256)
      }
      const got = parse(file, { country: r(2) === 0 ? 'BR' : undefined })
      holds(got, `seed ${seed}`)
      if (got.ok && got.cards.length > 0) read++
    }
    // Enough of them are read for the check to mean something.
    expect(read).toBeGreaterThan(2000)
  })

  it('stays quick on a large file made to be slow', () => {
    const n = 4_000_000
    const slow: Record<string, string> = {
      'quotes that open and close': `First Name,E-mail Address\n${'"",'.repeat(n / 3)}`,
      'a quote doubled for ever': `First Name,E-mail Address\n"${'""'.repeat(n / 2)}`,
      'one quote': `"${'a'.repeat(n)}`,
      'line breaks': `BEGIN:VCARD${'\n'.repeat(n)}END:VCARD`,
      'folds': `BEGIN:VCARD\nFN:a${'\n '.repeat(n / 2)}\nEND:VCARD`,
      'soft breaks': `BEGIN:VCARD\nFN;ENCODING=QUOTED-PRINTABLE:a${'=\n'.repeat(n / 2)}\nEND:VCARD`,
      'semicolons': `BEGIN:VCARD\nN:${';'.repeat(n)}\nEND:VCARD`,
      'names without a value': `BEGIN:VCARD\n${'FN\n'.repeat(n / 3)}END:VCARD`,
      'empty properties': `BEGIN:VCARD\n${'TEL:\n'.repeat(n / 5)}END:VCARD`,
      'phones': `BEGIN:VCARD\n${'TEL:(0)(0)1\n'.repeat(n / 11)}END:VCARD`,
      'cards inside cards': 'BEGIN:VCARD\n'.repeat(n / 12),
      'columns': `${'a,'.repeat(n / 2)}`,
      'white space': ' '.repeat(n),
      'backslashes': `BEGIN:VCARD\n${`FN:${'\\'.repeat(60000)}\n`.repeat(n / 60000)}END:VCARD`,
    }
    for (const [name, file] of Object.entries(slow)) {
      const start = performance.now()
      holds(parse(file), name)
      expect(performance.now() - start, name).toBeLessThan(10000)
    }
  })
})

describe('exportVCard', () => {
  const a: BookCard = { id: 'people/c1', name: 'Ana; Silva, \\n', given: 'Ana', family: 'Silva', company: 'Acme', phones: [{ e164: '+12025550123' }, { raw: '98888-7777;1' }], emails: ['ana@example.com'] }

  it('writes vCard 3.0, with nothing of the id', () => {
    expect(platform.exportVCard([a])).toBe(
      ['BEGIN:VCARD', 'VERSION:3.0', 'FN:Ana\\; Silva\\, \\\\n', 'N:Silva;Ana;;;', 'ORG:Acme', 'TEL:+12025550123', 'TEL:98888-7777\\;1', 'EMAIL:ana@example.com', 'END:VCARD', ''].join('\r\n'),
    )
    expect(platform.exportVCard([])).toBe('')
  })

  it('writes a card without a name under its parts, its company or none', () => {
    const fn = (c: Partial<BookCard>): string | undefined => /^FN:.*$/m.exec(platform.exportVCard([{ ...a, name: '', given: '', family: '', company: '', ...c }]))?.[0].trim()
    expect([fn({ given: 'Ana', family: 'Silva' }), fn({ company: 'Acme' }), fn({})]).toEqual(['FN:Ana Silva', 'FN:Acme', 'FN:'])
  })

  it('refuses a card outside its bounds', () => {
    for (const bad of [{ ...a, name: '\ud83d' }, { ...a, phones: [{ e164: '123' }] }, { ...a, extra: 1 }, null]) {
      expect(() => platform.exportVCard([bad as BookCard])).toThrowError(expect.objectContaining({ code: 'book_plaintext' }))
    }
  })

  it('comes back as it was, in lines of 75 octets, and no value makes a line of its own', () => {
    const TEXTS = ['Ana', 'José', '😀'.repeat(40), 'a\r\nTEL:+12025550100', 'x\nEND:VCARD\nBEGIN:VCARD', '\\', '\\n', ';', ',', '\u2028FN:x', '\u0085', '\u0000', '\t', ':', '"', '=C3=A9', '']
    for (let seed = 0; seed < 3000; seed++) {
      const r = random(seed)
      const text = (): string => Array.from({ length: r(4) }, () => TEXTS[r(TEXTS.length)]).join(' ')
      const line = (s: string): string => s.replace(/[\s\p{Cc}]+/gu, ' ').trim()
      const cards: BookCard[] = Array.from({ length: r(4) }, (_, i) => ({
        id: `c${i}`, name: `N${text()}`, given: text(), family: text(), company: text(),
        phones: Array.from({ length: r(3) }, (_, n) => (r(2) === 0 ? { e164: `+1202555010${n}` } : { raw: `x${n}${text()}` })),
        emails: Array.from({ length: r(3) }, (_, n) => `a${n}@example.com`),
      }))
      const file = platform.exportVCard(cards)
      for (const l of file.split('\r\n')) expect(utf8(l).length, `seed ${seed}`).toBeLessThanOrEqual(75)
      expect(file.replaceAll('\r\n', ''), `seed ${seed}`).not.toMatch(/[\p{Cc}\u2028\u2029]/u)
      const lines = file.replaceAll('\r\n ', '').split('\r\n')
      expect(lines.filter((l) => l === 'BEGIN:VCARD').length, `seed ${seed}`).toBe(cards.length)
      expect(lines.filter((l) => l.startsWith('TEL:')).length, `seed ${seed}`).toBe(cards.reduce((n, c) => n + c.phones.length, 0))
      if (cards.length === 0) continue
      const back = read(file)
      expect(back.dropped, `seed ${seed}`).toBe(0)
      expect(back.cards, `seed ${seed}`).toEqual(
        cards.map(({ id: _, ...c }) => ({ ...c, name: line(c.name), given: line(c.given), family: line(c.family), company: line(c.company), phones: c.phones.map((p) => ('raw' in p ? { raw: line(p.raw) } : p)) })),
      )
    }
  })
})

describe('splitBookCards', () => {
  it('fills each record, keeps the order, and refuses what a record would', () => {
    const cards = Array.from({ length: 3000 }, (_, i) => ({ id: `c${i}`, name: 'é"'.repeat(i % 200), given: '', family: '', phones: [], emails: [], company: '' }))
    const lists = platform.splitBookCards(cards)
    expect(lists.flat()).toEqual(cards)
    expect(lists.length).toBeGreaterThan(1)
    lists.forEach((l, i) => {
      expect(platform.encodeBookRecord({ app: 'mailie', kind: 'cards', cards: l }).length).toBeLessThanOrEqual(platform.MAX_BOOK_PLAINTEXT)
      if (i > 0) expect(() => platform.encodeBookRecord({ app: 'mailie', kind: 'cards', cards: [...lists[i - 1], l[0]] })).toThrow()
    })
    expect(platform.splitBookCards([])).toEqual([])
    expect(() => platform.splitBookCards([cards[0], cards[0]])).toThrowError(expect.objectContaining({ code: 'book_plaintext' }))
  })
})
