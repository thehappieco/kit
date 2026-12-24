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

  it.each([
    ['a note', 'NOTE;ENCODING=QUOTED-PRINTABLE:Esposa Ana=0D=0A='],
    ['a note of 2.1, its encoding bare', 'NOTE;CHARSET=UTF-8;QUOTED-PRINTABLE:Esposa=0D=0A='],
    ['an address', 'item1.ADR;HOME;ENCODING=QUOTED-PRINTABLE:;;Rua A=0D=0A='],
    ['a label', 'LABEL;WORK;encoding=quoted-printable:Rua A='],
    ['a property nobody knows', 'X-ANYTHING;ENCODING=QUOTED-PRINTABLE:a='],
    ['a note whose head is folded', 'NOTE;CHARSET=UTF-8;\r\n ENCODING=\r\n QUOTED-PRINTABLE:Esposa=0D=0A='],
  ])('walks past %s, whatever its next lines look like', (_, head) => {
    const rest = ['Tel: +55 11 98888-7777=', 'EMAIL:ana@example.com=0D=0A=', 'N:foo=', 'END:VCARD=', ' BEGIN:VCARD=', 'the end']
    const file = ['BEGIN:VCARD', 'VERSION:2.1', 'FN:Bruno Costa', head, ...rest, 'TEL;CELL:+12025550123', 'END:VCARD', ''].join('\r\n')
    expect(read(file)).toEqual({ ok: true, format: 'vcard', skipped: 0, dropped: 0, cards: [card({ name: 'Bruno Costa', phones: [{ e164: '+12025550123' }] })] })
  })

  it('reads the line after a note that is not quoted-printable, though it ends with "="', () => {
    expect(read(vcard('FN:Ana', 'NOTE:a=', 'TEL:+12025550123', 'URL:https://example.com/?q=', 'NOTE;X=QUOTED-PRINTABLE:b', 'nothing=', 'EMAIL:ana@example.com')).cards).toEqual([
      card({ name: 'Ana', phones: [{ e164: '+12025550123' }], emails: ['ana@example.com'] }),
    ])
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

  it('reads each line of a file of two encodings in its own', () => {
    const latin1 = (t: string): number[] => [...t].map((c) => c.charCodeAt(0))
    const file = Uint8Array.from([...utf8(vcard('FN:João Conceição')), ...latin1(vcard('FN:José')), ...utf8(vcard('FN:Zoë 😀', 'N:Zo'))])
    expect(read(file)).toMatchObject({ dropped: 0, cards: [{ name: 'João Conceição' }, { name: 'José' }, { name: 'Zoë 😀' }] })
    // A line whose quoted-printable goes on, and a letter a fold cut in half.
    const letter = utf8('é')
    const cut = Uint8Array.from([...latin1('BEGIN:VCARD\nFN;ENCODING=QUOTED-PRINTABLE:Jos=C3=A9=\n Silva\nORG:Caf'), letter[0], ...latin1('\r\n '), letter[1], ...latin1('\nEMAIL:a@b\nNOTE:\xe9\nEND:VCARD\n')])
    expect(read(cut).cards).toEqual([card({ name: 'José Silva', company: 'Café', emails: ['a@b'] })])
    // A row that starts with a tab is no fold.
    const row = Uint8Array.from([...latin1('First Name\tLast Name\tE-mail Address\nAna\tSilva\ta@b\n\t'), 0x80, ...latin1('uro\tc@d\n')])
    expect(read(row).cards).toMatchObject([{ name: 'Ana Silva' }, { name: '€uro' }])
    // Any bytes at all, as the platform's own decoders read the line alone.
    const strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
    const r = random(3)
    const BYTES = [0x41, 0x7f, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf, 0xe0, 0xe1, 0xed, 0xef, 0xf0, 0xf1, 0xf4, 0xf5, 0xff]
    for (let i = 0; i < 5000; i++) {
      const b = Uint8Array.from({ length: 1 + r(5) }, () => BYTES[r(BYTES.length)])
      let want: string
      try {
        want = strict.decode(b)
      } catch {
        want = new TextDecoder('windows-1252').decode(b)
      }
      const got = read(Uint8Array.from([...latin1('BEGIN:VCARD\nNOTE:\xe9\nEMAIL:a@b\nFN:x'), ...b, ...latin1('x\nEND:VCARD\n')])).cards[0].name
      expect(got, `bytes ${[...b].map((c) => c.toString(16)).join(' ')}`).toBe(`x${want}x`.replace(/[\s\p{Cc}]+/gu, ' '))
    }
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

  it('and takes ten times the people of a book', () => {
    expect(platform.MAX_FILE_CONTACTS).toBe(100_000)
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
  'BEGIN:VCARD', 'END:VCARD', 'VERSION:3.0', 'FN:', 'N:', 'ORG:', 'TEL', 'EMAIL', ';TYPE=', ';waid=', ';ENCODING=QUOTED-PRINTABLE', ';ENCODING=b', ':', ';', ',', '"', '""', '\\', '\\n', '=', '=\r\n', '=C3', '=A9', '=0D=0A=\r\n', 'NOTE;ENCODING=QUOTED-PRINTABLE:', 'LABEL', 'ADR',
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

  it('takes nothing from a note, whatever it holds and however it is written', () => {
    const NOTES = ['Tel: +55 11 98888-7777', 'TEL:+12025550199', 'EMAIL:b@example.com', 'END:VCARD', 'BEGIN:VCARD', 'FN:Bia', 'é', 'a=b', '', ' x', ';', ':']
    const NAMES = ['NOTE', 'ADR;HOME', 'LABEL;WORK', 'item1.X-NOTE', 'TITLE']
    // Every "=" and byte over 0x7e is written "=XX", and a line breaks where it likes.
    const printed = (r: (n: number) => number, t: string): string =>
      [...utf8(t)].map((b) => (b === 0x3d || b > 0x7e || b < 0x20 ? `=${b.toString(16).toUpperCase().padStart(2, '0')}` : String.fromCharCode(b)) + (r(6) === 0 ? '=\r\n' : '')).join('')
    for (let seed = 0; seed < 3000; seed++) {
      const r = random(seed)
      const note = (): string => {
        const text = Array.from({ length: 1 + r(5) }, () => NOTES[r(NOTES.length)]).join('\r\n')
        const breaks = r(2) === 0 ? printed(r, text) : text.replace(/[=é]/g, (c) => (c === '=' ? '=3D' : '=C3=A9')).replaceAll('\r\n', '=0D=0A=\r\n')
        return `${NAMES[r(NAMES.length)]};ENCODING=QUOTED-PRINTABLE:${breaks}`
      }
      const name = ['Ana Silva', 'João Pedro Souza', 'Sr. José Conceição'][r(3)]
      const lines = [`FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:${printed(r, name)}`, 'TEL;CELL:+12025550123', 'EMAIL:ana@example.com']
      for (let i = r(4); i > 0; i--) lines.splice(r(lines.length + 1), 0, note())
      const got = read(['BEGIN:VCARD', 'VERSION:2.1', ...lines, 'END:VCARD', ''].join('\r\n'))
      expect(got, `seed ${seed}`).toEqual({ ok: true, format: 'vcard', skipped: 0, dropped: 0, cards: [card({ name, phones: [{ e164: '+12025550123' }], emails: ['ana@example.com'] })] })
    }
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
      'soft breaks of a note': `BEGIN:VCARD\nNOTE;ENCODING=QUOTED-PRINTABLE:a${'=\n'.repeat(n / 2)}\nEND:VCARD`,
      'a head folded for ever': `BEGIN:VCARD\nNOTE;${'\n ;'.repeat(n / 3)}\nEND:VCARD`,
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
    // Lines in the one encoding and the other by turns.
    const start = performance.now()
    const lines = new Uint8Array(n)
    for (let i = 0; i < n; i++) lines[i] = [0xe9, 0x0a, 0x61, 0x0a][i % 4]
    expect(parse(lines)).toEqual({ ok: false, reason: 'unknown_format' })
    expect(performance.now() - start).toBeLessThan(10000)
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
        // An e164 of a book has 2 to 15 digits.
        phones: Array.from({ length: r(3) }, (_, n) => (r(2) === 0 ? { e164: `+1${n}20255501234567`.slice(0, 3 + r(14)) } : { raw: `x${n}${text()}` })),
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

describe('exportVCard, of a whole book', () => {
  it('comes back though its people are more cards than people', () => {
    const cards = Array.from({ length: 30_000 }, (_, i): BookCard => ({ id: `c${i}`, name: `N ${i}`, given: '', family: '', phones: [{ e164: `+1${i}0` }], emails: [], company: '' }))
    const back = read(platform.exportVCard(cards))
    expect(back.skipped + back.dropped).toBe(0)
    expect(back.cards).toEqual(cards.map(({ id: _, ...c }) => c))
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
