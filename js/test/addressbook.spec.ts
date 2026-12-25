// The address book (SPEC section 11.21): every case of its vector files but
// matching.json (addressbook-match.spec.ts),
// which Go wrote, opened here and written again byte for byte with the
// recorded nonces and ephemeral keys, and what no vector can say: the keys
// that stay non-extractable, the self-test, the bounds, engines without
// X25519 and what is zeroed. It runs in the browsers too.

import { afterEach, describe, expect, it, vi } from 'vitest'

import { fromBase64URL, toBase64URL, type Bytes } from '../src/bytes.js'
import { HPKEError, PlatformError } from '../src/errors.js'
import { sealBase } from '../src/internal/platform/hpkebase.js'
import * as platform from '../src/profiles/platform.js'
import { codeOf, PLATFORM_FORMAT, text, utf8, withDraws, withEngineRefusingX25519, withLenientX25519 } from './vectors.js'

interface Case {
  name: string
  op: string
  error?: string
  // The members are the op's; MEMBERS lists them.
  [member: string]: any
}

interface File {
  format: string
  version: number
  kind: string
  blobs?: Record<string, string>
  cases: Case[]
}

// The members the runner below reads, per op. A case with another fails: a
// member nobody reads tests nothing.
const MEMBERS: Record<string, string> = {
  keys: 'root sub book_id sk_b pk_b k_feed k_rec k_ref k_tag',
  grant: 'sub book_id sk_p product_key_id grant_id sk_b nonce k_grant aad grant',
  'seal-grant': 'sub book_id sk_p product_key_id grant_id sk_b',
  'open-grant': 'sub book_id sk_p product_key_id grant_id grant',
  accept: 'sub book_id pk_b k_feed challenge message accept',
  'check-accept': 'sub book_id pk_b k_feed challenge accept',
  'chunk-text': 'text text_b64url pad canonical',
  'record-text': 'text text_b64url pad canonical',
  snapshot: 'sk_b sub book_id source_id seq texts eph_privs aads chunks hashes manifest k_tag tag',
  'open-snapshot': 'sk_b sub book_id source_id seq chunks hashes tag flip',
  record: 'k_rec sub book_id record_id version sources text nonce aad record',
  'open-record': 'k_rec sub book_id record_id version sources record flip',
  ref: 'k_ref in card_id ref',
}

// The same for reading.json, whose ops of the same name hold other members.
const READING: Record<string, string> = {
  sources: 'text source_ids sources',
  'seal-record': 'k_rec sub book_id record_id version sources text',
  snapshot: 'sk_b sub book_id source_id seq chunks hashes tag canonical',
  record: 'k_rec sub book_id record_id version record canonical',
  'write-chunk': 'text',
  'write-record': 'text',
  'record-text': 'text',
  'self-link': 'text self',
  phone: 'input country want',
  email: 'input want',
}

// And for sources.json.
const SOURCES: Record<string, string> = { 'sources-from': 'text source_ids from sources' }

function load(kind: string, membersOf = MEMBERS): File {
  const f = JSON.parse(text(`platform/address-book-v1/${kind}.json`)) as File
  if (f.format !== PLATFORM_FORMAT || f.version !== 1 || f.kind !== `address-book-${kind}`) throw new Error(`${kind}: another header`)
  const ids = new Set<string>()
  for (const c of f.cases) {
    const members = membersOf[c.op]?.split(' ')
    if (members === undefined) throw new Error(`${kind}: op ${c.op} is not handled`)
    for (const m of Object.keys(c)) if (!['name', 'op', 'error', ...members].includes(m)) throw new Error(`${kind}: ${c.op}/${c.name}: member ${m} is not read`)
    const id = `${c.op}/${c.name}`
    if (ids.has(id)) throw new Error(`${kind}: ${id} twice`)
    ids.add(id)
  }
  return f
}

const STEP = 16384
const bytes = (s = '') => fromBase64URL(s, Math.floor((s.length * 3) / 4))
const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(b)))

function padded(s: string, pad?: number): Bytes {
  const b = utf8(s)
  const out = new Uint8Array(b.length + (pad ?? (STEP - (b.length % STEP)) % STEP)).fill(0x20)
  out.set(b)
  return out
}

function plaintextOf(c: Case): Bytes {
  if (c.text_b64url !== undefined) {
    const b = bytes(c.text_b64url)
    const out = new Uint8Array(Math.ceil(b.length / STEP) * STEP).fill(0x20)
    out.set(b)
    return out
  }
  return padded(c.text, c.pad)
}

/** same compares without printing what may be a key. */
function same(got: Uint8Array | string, want: string, what: string): void {
  if ((typeof got === 'string' ? got : toBase64URL(new Uint8Array(got))) !== want) expect.fail(`${what} differs from the vector`)
}

async function refused(fn: () => unknown, code: string | undefined): Promise<void> {
  let caught: unknown
  try {
    await fn()
  } catch (err) {
    caught = err
  }
  if (!(caught instanceof PlatformError)) expect.fail(`expected PlatformError(${code}), got ${caught instanceof Error ? caught.name : 'no error'}`)
  expect(caught.code).toBe(code)
}

const grantBinding = (c: Case): platform.BookGrantBinding => ({ sub: c.sub, bookId: c.book_id, productKeyId: c.product_key_id, grantId: c.grant_id })
const snapshotBinding = (c: Case): platform.SnapshotBinding => ({ sub: c.sub, bookId: c.book_id, sourceId: c.source_id, seq: c.seq })
const recordBinding = (c: Case): platform.BookRecordBinding => ({
  sub: c.sub,
  bookId: c.book_id,
  recordId: c.record_id,
  version: c.version,
  sources: c.sources ?? [],
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('platform/address-book-v1/keys.json', () => {
  for (const c of load('keys').cases) {
    it(`${c.op}/${c.name}`, async () => {
      switch (c.op) {
        case 'keys': {
          const derive = () => platform.deriveBookKey(bytes(c.root), c.sub, c.book_id)
          if (c.error !== undefined) return refused(derive, c.error)
          const { sk, pub } = await derive()
          same(sk, c.sk_b, 'sk_b')
          same(pub, c.pk_b, 'pk_b')
          same(await platform.bookPublicKey(sk), c.pk_b, 'pk_b from sk_b')
          const feed = await platform.bookFeedKey(sk, c.sub, c.book_id)
          same(feed, c.k_feed, 'K_feed')
          // The others are not extractable, so each is checked by what it
          // makes next to the recorded bytes.
          const probe = utf8('probe')
          const hmac = async (key: CryptoKey) => toBase64URL(new Uint8Array(await crypto.subtle.sign('HMAC', key, probe)))
          const raw = (k: string) => crypto.subtle.importKey('raw', bytes(k), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
          same(await hmac(await platform.bookTagKey(feed, c.sub, c.book_id)), await hmac(await raw(c.k_tag)), 'K_tag')
          same(await hmac(await platform.bookRefKey(sk, c.sub, c.book_id)), await hmac(await raw(c.k_ref)), 'K_ref')
          const gcm = { name: 'AES-GCM', iv: new Uint8Array(12) }
          const rec = await crypto.subtle.importKey('raw', bytes(c.k_rec), 'AES-GCM', false, ['encrypt'])
          same(
            new Uint8Array(await crypto.subtle.encrypt(gcm, await platform.bookRecordsKey(sk, c.sub, c.book_id), probe)),
            toBase64URL(new Uint8Array(await crypto.subtle.encrypt(gcm, rec, probe))),
            'K_rec',
          )
          return
        }
        case 'grant': {
          const b = grantBinding(c)
          same(platform.bookGrantAAD(b), c.aad, 'the AAD')
          same(await withDraws({ bytes: [bytes(c.nonce)] }, () => platform.sealBookGrant(bytes(c.sk_p), bytes(c.sk_b), b)), c.grant, 'the grant')
          same(await platform.openBookGrant(bytes(c.sk_p), bytes(c.grant), b), c.sk_b, 'sk_b')
          const key = await crypto.subtle.importKey('raw', bytes(c.k_grant), 'AES-GCM', false, ['decrypt'])
          const opened = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(c.nonce), additionalData: utf8(c.aad) }, key, bytes(c.grant).slice(13))
          return same(new Uint8Array(opened), c.sk_b, 'sk_b under K_grant')
        }
        case 'seal-grant':
          return refused(() => platform.sealBookGrant(bytes(c.sk_p), bytes(c.sk_b), grantBinding(c)), c.error)
        case 'open-grant':
          return refused(() => platform.openBookGrant(bytes(c.sk_p), bytes(c.grant), grantBinding(c)), c.error)
        case 'accept': {
          const args = [bytes(c.pk_b), bytes(c.k_feed), c.sub, c.book_id] as const
          same(await platform.feedAccept(bytes(c.challenge), ...args), c.accept, 'the answer')
          await platform.checkFeedAccept(bytes(c.challenge), bytes(c.accept), ...args)
          const key = await crypto.subtle.importKey('raw', bytes(c.challenge), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
          return same(new Uint8Array(await crypto.subtle.sign('HMAC', key, utf8(c.message))), c.accept, "the message's MAC")
        }
        case 'check-accept': {
          const check = () => platform.checkFeedAccept(bytes(c.challenge), bytes(c.accept), bytes(c.pk_b), bytes(c.k_feed), c.sub, c.book_id)
          await refused(check, c.error)
          // An engine that takes a point of low order must not take it here.
          return withLenientX25519(() => refused(check, c.error))
        }
        default:
          throw new Error(`op ${c.op} is not handled`)
      }
    })
  }
})

describe('platform/address-book-v1/contents.json', () => {
  const file = load('contents')
  const used = new Set<string>()
  const blob = (name: string, flip?: number): Bytes => {
    const b64 = file.blobs?.[name]
    if (b64 === undefined) throw new Error(`no blob ${name}`)
    used.add(name)
    const b = bytes(b64)
    if (flip !== undefined) b[flip] ^= 1
    return b
  }
  const served = (c: Case): platform.Snapshot => ({
    chunks: (c.chunks ?? []).map((name: string, i: number) => blob(name, i === 0 ? c.flip : undefined)),
    hashes: (c.hashes ?? []).map((s: string) => bytes(s)),
    tag: bytes(c.tag),
  })

  for (const c of file.cases) {
    it(`${c.op}/${c.name}`, async () => {
      switch (c.op) {
        case 'chunk-text': {
          if (c.error !== undefined) return refused(() => platform.decodeBookChunk(plaintextOf(c)), c.error)
          const cards = platform.decodeBookChunk(plaintextOf(c))
          expect(cards).toEqual(JSON.parse(c.canonical ?? c.text).cards)
          return expect(platform.encodeBookChunk(cards)).toEqual(padded(c.canonical ?? c.text))
        }
        case 'record-text': {
          if (c.error !== undefined) return refused(() => platform.decodeBookRecord(plaintextOf(c)), c.error)
          const record = platform.decodeBookRecord(plaintextOf(c))
          expect({ v: 1, ...record }).toEqual(JSON.parse(c.canonical ?? c.text))
          return expect(platform.encodeBookRecord(record)).toEqual(padded(c.canonical ?? c.text))
        }
        case 'snapshot': {
          const b = snapshotBinding(c)
          const s = served(c)
          const cards = (c.texts as string[]).flatMap((t) => JSON.parse(t).cards)
          expect(await platform.openSnapshot(bytes(c.sk_b), b, s)).toEqual(cards)
          await platform.checkSnapshot(bytes(c.k_tag), b, s)
          same(platform.snapshotManifest(b, s.hashes), c.manifest, 'the manifest')
          same(await platform.snapshotTag(bytes(c.k_tag), b, s.hashes), c.tag, 'the tag')
          // Each chunk sealed again with the recorded ephemeral key.
          const pub = await platform.bookPublicKey(bytes(c.sk_b))
          for (const [i, t] of (c.texts as string[]).entries()) {
            const aad = platform.snapshotChunkAAD(b, i + 1, c.texts.length)
            same(aad, c.aads[i], "a chunk's AAD")
            const again = await withDraws({ x25519: [bytes(c.eph_privs[i])] }, () => sealBase(pub, utf8(platform.SNAPSHOT_INFO), utf8(aad), padded(t)))
            same(again, toBase64URL(s.chunks[i] as Bytes), 'a chunk sealed again')
            same(await sha256(s.chunks[i]), c.hashes[i], "a chunk's hash")
          }
          // sealSnapshot packs, so it writes the case itself only when the
          // case is one chunk.
          if (c.texts.length === 1) {
            const feed = await platform.bookFeedKey(bytes(c.sk_b), c.sub, c.book_id)
            const probes = await withProbe(() => platform.sealSnapshot(pub, feed, b, cards), c.eph_privs.map((s: string) => bytes(s)))
            same(probes.tag, c.tag, 'the snapshot sealed again')
          }
          return
        }
        case 'open-snapshot': {
          const open = () => platform.openSnapshot(bytes(c.sk_b), snapshotBinding(c), served(c))
          await refused(open, c.error)
          return withLenientX25519(() => refused(open, c.error))
        }
        case 'record': {
          const b = recordBinding(c)
          same(platform.bookRecordAAD(b), c.aad, 'the AAD')
          const value = platform.decodeBookRecord(padded(c.text))
          const sealed = await withDraws({ bytes: [bytes(c.nonce)] }, () => platform.sealBookRecord(bytes(c.k_rec), b, value))
          same(sealed, toBase64URL(blob(c.record)), 'the record sealed again')
          return expect(await platform.openBookRecord(bytes(c.k_rec), sealed, b)).toEqual(value)
        }
        case 'open-record':
          return refused(() => platform.openBookRecord(bytes(c.k_rec), blob(c.record, c.flip), recordBinding(c)), c.error)
        case 'ref': {
          const ref = () => platform.bookRef(bytes(c.k_ref), c.in, c.card_id)
          if (c.error !== undefined) return refused(ref, c.error)
          same(await ref(), c.ref, 'the ref')
          return expect(platform.isBookRef(c.ref)).toBe(true)
        }
        default:
          throw new Error(`op ${c.op} is not handled`)
      }
    })
  }

  it('uses every blob', () => {
    expect([...used].sort()).toEqual(Object.keys(file.blobs ?? {}).sort())
  })
})

describe('platform/address-book-v1/sources.json', () => {
  for (const c of load('sources', SOURCES).cases) {
    it(c.name, async () => {
      const r = platform.decodeBookRecord(padded(c.text))
      const [open, from]: [string[], string[]] = [c.source_ids ?? [], c.from ?? []]
      const sources = () => platform.bookRecordSourcesFrom(r, open, from)
      if (c.error !== undefined) return refused(sources, c.error)
      expect(sources()).toEqual(c.sources ?? [])
      // Any iterable, read once.
      expect(platform.bookRecordSourcesFrom(r, new Set(open).values(), new Set(from).values())).toEqual(c.sources ?? [])
      if (from.length === 0) expect(platform.bookRecordSources(r, open)).toEqual(c.sources ?? [])
    })
  }
})

describe('platform/address-book-v1/reading.json', () => {
  for (const c of load('reading', READING).cases) {
    it(`${c.op}/${c.name}`, async () => {
      const record = () => platform.decodeBookRecord(padded(c.text))
      switch (c.op) {
        case 'sources': {
          const r = record()
          const sources = () => platform.bookRecordSources(r, c.source_ids ?? [])
          if (c.error !== undefined) return refused(sources, c.error)
          return expect(sources()).toEqual(c.sources ?? [])
        }
        case 'seal-record': {
          const r = record()
          return refused(() => platform.sealBookRecord(bytes(c.k_rec), recordBinding(c), r), c.error)
        }
        case 'snapshot': {
          const s = { chunks: c.chunks.map((b: string) => bytes(b)), hashes: c.hashes.map((b: string) => bytes(b)), tag: bytes(c.tag) }
          return expect(await platform.openSnapshot(bytes(c.sk_b), snapshotBinding(c), s)).toEqual(JSON.parse(c.canonical).cards)
        }
        case 'record': {
          const r = await platform.openBookRecord(bytes(c.k_rec), bytes(c.record), recordBinding(c))
          return expect(platform.encodeBookRecord(r)).toEqual(padded(c.canonical))
        }
        case 'write-chunk': {
          const cards = platform.decodeBookChunk(padded(c.text))
          const { sk, pub } = await book()
          const feed = await platform.bookFeedKey(sk, SUB, BOOK)
          await refused(() => platform.encodeBookChunk(cards), c.error)
          return refused(() => platform.sealSnapshot(pub, feed, SNAPSHOT, cards), c.error)
        }
        case 'write-record': {
          const r = record()
          return refused(() => platform.encodeBookRecord(r), c.error)
        }
        case 'record-text':
          if (c.error !== undefined) return refused(record, c.error)
          return expect(platform.encodeBookRecord(record())).toEqual(padded(c.text))
        case 'self-link':
          return expect(platform.isSelfLink(record())).toBe(c.self)
        case 'phone': {
          const got = platform.normalizeBookPhone(c.input, c.country)
          expect(got).toBe(c.want)
          if (got !== undefined) expect(platform.normalizeBookPhone(got)).toBe(got)
          return
        }
        case 'email':
          expect(platform.normalizeBookEmail(c.input)).toBe(c.want)
          return expect(platform.normalizeBookEmail(c.want)).toBe(c.want)
        default:
          throw new Error(`op ${c.op} is not handled`)
      }
    })
  }
})

const SUB = '01a0f755-f200-7671-800b-c6c819225920'
const BOOK = '01a3c0de-5a00-7b0c-8a11-5f0e2d9c4b71'
const SOURCE = '1c9e4f70-8a2b-4d3c-9e5f-0a1b2c3d4e5f'
const RECORD = '01a3c0e0-0200-7aaa-8bbb-0c0d0e0f1011'
const GRANT: platform.BookGrantBinding = { sub: SUB, bookId: BOOK, productKeyId: 'mailie:1', grantId: '6a1f0d52-3c7e-4b19-9d20-77e1c4a05b83' }
const SNAPSHOT: platform.SnapshotBinding = { sub: SUB, bookId: BOOK, sourceId: SOURCE, seq: 1 }
const OWN: platform.BookRecordBinding = { sub: SUB, bookId: BOOK, recordId: RECORD, version: 1, sources: [] }
const CARD: platform.BookCard = { id: 'x', name: 'Ana', given: '', family: '', phones: [{ e164: '+12025550123' }], emails: ['a@example.com'], company: '' }

const root = () => new Uint8Array(32).fill(7)
const book = () => platform.deriveBookKey(root(), SUB, BOOK)

/** withProbe is withDraws for a seal that first checks a public key, which generates a pair of its own (SPEC section 11.4). */
async function withProbe<T>(fn: () => Promise<T>, ephemerals: Uint8Array[]): Promise<T> {
  return withDraws({ x25519: [new Uint8Array(32).fill(1), ...ephemerals] }, fn)
}

describe('the address book', () => {
  it('keeps K_rec, K_ref and K_tag non-extractable', async () => {
    const { sk } = await book()
    const feed = await platform.bookFeedKey(sk, SUB, BOOK)
    for (const key of [
      await platform.bookRecordsKey(sk, SUB, BOOK),
      await platform.bookRefKey(sk, SUB, BOOK),
      await platform.bookTagKey(feed, SUB, BOOK),
    ]) {
      expect(key.extractable).toBe(false)
      await expect(crypto.subtle.exportKey('raw', key)).rejects.toThrow()
    }
  })

  it('leaves the keys it was given as they were', async () => {
    const { sk, pub } = await book()
    const [before, skP, feed] = [sk.slice(), new Uint8Array(32).fill(3), await platform.bookFeedKey(sk, SUB, BOOK)]
    const grant = await platform.sealBookGrant(skP, sk, GRANT)
    expect(await platform.openBookGrant(skP, grant, GRANT)).toEqual(sk)
    await platform.openSnapshot(sk, SNAPSHOT, await platform.sealSnapshot(pub, feed, SNAPSHOT, [CARD]))
    expect(sk).toEqual(before)
    expect(skP).toEqual(new Uint8Array(32).fill(3))
    expect(feed).toEqual(await platform.bookFeedKey(sk, SUB, BOOK))
  })

  it('packs a large source without splitting a card', async () => {
    const { sk, pub } = await book()
    const feed = await platform.bookFeedKey(sk, SUB, BOOK)
    const cards = Array.from({ length: 400 }, (_, i) => ({ ...CARD, id: `card ${i}`, name: 'é'.repeat(2000) }))
    const s = await platform.sealSnapshot(pub, feed, SNAPSHOT, cards)
    expect(s.chunks.length).toBeGreaterThan(1)
    for (const c of s.chunks) expect((c.length - 48) % STEP).toBe(0)
    expect(await platform.openSnapshot(sk, SNAPSHOT, s)).toEqual(cards)
    expect(await codeOf(() => platform.encodeBookChunk(cards))).toBe('book_plaintext')
  })

  it('holds a plaintext to 512 KiB', () => {
    const emails = Array.from({ length: 500 }, () => 'a'.repeat(1024))
    const card = (extra: number): platform.BookCard => {
      const c = { ...CARD, name: '', emails }
      let left = 512 * 1024 - utf8(`{"v":1,"cards":[${JSON.stringify(c)}]}`).length + extra
      for (const m of ['name', 'given', 'family', 'company'] as const) {
        c[m] = 'b'.repeat(Math.min(left, 4096))
        left -= c[m].length
      }
      expect(left).toBe(0)
      return c
    }
    const full = platform.encodeBookChunk([card(0)])
    expect(full.length).toBe(platform.MAX_BOOK_PLAINTEXT)
    expect(platform.decodeBookChunk(full)).toEqual([card(0)])
    expect(() => platform.encodeBookChunk([card(1)])).toThrow(PlatformError)
  })

  it('refuses to write what it would refuse to read', async () => {
    const bad: unknown[] = [
      null,
      {},
      { ...CARD, id: '' },
      { ...CARD, id: 1 },
      { ...CARD, id: 'a\ud800' },
      { ...CARD, name: undefined },
      { ...CARD, name: 'é'.repeat(2049) },
      { ...CARD, photo: '' },
      { ...CARD, phones: [{}] },
      { ...CARD, phones: [{ e164: '+12', raw: '12' }] },
      { ...CARD, phones: [{ e164: '+12025550123\n' }] },
      { ...CARD, phones: [,] },
      { ...CARD, emails: [''] },
      { ...CARD, emails: Array.from({ length: 501 }, () => 'a') },
    ]
    for (const [i, c] of bad.entries()) expect(await codeOf(() => platform.encodeBookChunk([c as platform.BookCard])), `card ${i}`).toBe('book_plaintext')
    const ref = { in: SOURCE, id: 'x' }
    const records: unknown[] = [
      null,
      { app: 'mailie', kind: 'cards' },
      { app: 'console', kind: 'cards', cards: [] },
      { app: 'mailie', kind: 'group', cards: [] },
      { app: 'mailie', kind: 'toString' },
      { v: 1, app: 'mailie', kind: 'cards', cards: [] },
      { app: 'mailie', kind: 'same', a: ref },
      { app: 'mailie', kind: 'edit', of: { ...ref, wa: '+12' }, name: '', company: '' },
      { app: 'mailie', kind: 'edit', of: { in: 'x', id: 'x' }, name: '', company: '' },
    ]
    for (const [i, r] of records.entries()) expect(await codeOf(() => platform.encodeBookRecord(r as platform.BookRecord)), `record ${i}`).toBe('book_plaintext')
  })

  it('refuses keys and bindings of another shape', async () => {
    const { sk, pub } = await book()
    const feed = await platform.bookFeedKey(sk, SUB, BOOK)
    const hmac = await platform.bookRefKey(sk, SUB, BOOK)
    const gcm = await platform.bookRecordsKey(sk, SUB, BOOK)
    const short = (await crypto.subtle.generateKey({ name: 'AES-GCM', length: 128 }, false, ['encrypt', 'decrypt'])) as CryptoKey
    const record: platform.BookRecord = { app: 'mailie', kind: 'cards', cards: [] }
    const s = await platform.sealSnapshot(pub, feed, SNAPSHOT, [])
    for (const [what, fn] of Object.entries({
      'a record under an HMAC key': () => platform.sealBookRecord(hmac, OWN, record),
      'a record under AES-128': () => platform.sealBookRecord(short, OWN, record),
      'a ref under a GCM key': () => platform.bookRef(gcm, SOURCE, 'x'),
      'a root as text': () => platform.deriveBookKey('x'.repeat(32) as never, SUB, BOOK),
      'a low-order book key': () => platform.sealSnapshot(new Uint8Array(32), feed, SNAPSHOT, []),
      'no binding': () => platform.openBookGrant(sk, new Uint8Array(61), null as never),
      'a seq of 0': () => platform.sealSnapshot(pub, feed, { ...SNAPSHOT, seq: 0 }, []),
      'a seq with a fraction': () => platform.snapshotChunkAAD({ ...SNAPSHOT, seq: 1.5 }, 1, 1),
      'a seq as text': () => platform.snapshotChunkAAD({ ...SNAPSHOT, seq: '1' as never }, 1, 1),
      'chunk 0': () => platform.snapshotChunkAAD(SNAPSHOT, 0, 1),
      'chunk 2 of 1': () => platform.snapshotChunkAAD(SNAPSHOT, 2, 1),
      'chunk 1 of 1025': () => platform.snapshotChunkAAD(SNAPSHOT, 1, 1025),
      'version 0': () => platform.bookRecordAAD({ ...OWN, version: 0 }),
      '17 sources': () =>
        platform.bookRecordAAD({ ...OWN, sources: Array.from({ length: 17 }, (_, i) => SOURCE.slice(0, 34) + i.toString(16).padStart(2, '0')) }),
      'sources with a hole': () => platform.bookRecordAAD({ ...OWN, sources: [,] as never }),
      'no snapshot': () => platform.openSnapshot(sk, SNAPSHOT, null as never),
      'a snapshot of text': () => platform.openSnapshot(sk, SNAPSHOT, { ...s, chunks: ['x'] as never }),
      'a snapshot without its tag': () => platform.openSnapshot(sk, SNAPSHOT, { ...s, tag: undefined as never }),
      'a card id with a lone surrogate': () => platform.bookRef(hmac, SOURCE, '\ud800'),
    })) {
      expect(await codeOf(fn), what).toBe('address_book')
    }
  })

  it('opens what it checked, whatever becomes of the arrays meanwhile', async () => {
    const { sk, pub } = await book()
    const s = await platform.sealSnapshot(pub, await platform.bookFeedKey(sk, SUB, BOOK), SNAPSHOT, [CARD])
    const opening = platform.openSnapshot(sk, SNAPSHOT, s)
    await crypto.subtle.digest('SHA-256', new Uint8Array(1))
    const cards = await opening
    s.chunks[0].fill(0)
    expect(cards).toEqual([CARD])
  })

  it('returns no grant that fails its self-test', async () => {
    const { sk } = await book()
    const real = crypto.subtle.encrypt.bind(crypto.subtle)
    vi.spyOn(crypto.subtle, 'encrypt').mockImplementation((async (...args: Parameters<SubtleCrypto['encrypt']>) => {
      const out = new Uint8Array(await real(...args))
      out[0] ^= 1
      return out.buffer
    }) as never)
    expect(await codeOf(() => platform.sealBookGrant(new Uint8Array(32).fill(3), sk, GRANT))).toBe('address_book')
  })

  it('zeroes every raw key it gives the engine', async () => {
    const { sk, pub } = await book()
    const feed = await platform.bookFeedKey(sk, SUB, BOOK)
    const real = crypto.subtle.importKey.bind(crypto.subtle) as (...args: unknown[]) => Promise<CryptoKey>
    const given: { use: string; raw: Uint8Array }[] = []
    let use = ''
    vi.spyOn(crypto.subtle, 'importKey').mockImplementation(((...args: unknown[]) => {
      if (args[0] === 'raw' && (args[1] as Uint8Array).some((b) => b !== 0)) given.push({ use, raw: args[1] as Uint8Array })
      return real(...args)
    }) as never)
    const skP = new Uint8Array(32).fill(3)
    const during: Record<string, () => Promise<unknown>> = {
      bookRecordsKey: () => platform.bookRecordsKey(sk, SUB, BOOK),
      bookRefKey: () => platform.bookRefKey(sk, SUB, BOOK),
      bookTagKey: () => platform.bookTagKey(feed, SUB, BOOK),
      sealBookGrant: () => platform.sealBookGrant(skP, sk, GRANT),
      feedAccept: () => platform.feedAccept(new Uint8Array(32).fill(4), pub, feed, SUB, BOOK),
      sealRootWrap: () => platform.sealRootWrap('password', new Uint8Array(32).fill(5), new Uint8Array(32).fill(6), SUB, 1),
    }
    for (const [name, run] of Object.entries(during)) {
      use = name
      await run()
      expect(given.some((g) => g.use === name), name).toBe(true)
    }
    // The public bytes of an X25519 key are no secret.
    for (const g of given) if (g.raw.some((b) => b !== 0)) expect(g.raw, `${g.use} leaves a key behind`).toEqual(pub)
  })

  it('holds at most 1024 chunks in a manifest', async () => {
    const hashes = Array.from({ length: platform.MAX_SNAPSHOT_CHUNKS }, () => new Uint8Array(32))
    expect(JSON.parse(platform.snapshotManifest(SNAPSHOT, hashes))).toHaveLength(8 + platform.MAX_SNAPSHOT_CHUNKS)
    expect(await codeOf(() => platform.snapshotManifest(SNAPSHOT, [...hashes, new Uint8Array(32)]))).toBe('address_book')
  })

  it('never writes what it refuses into an error', async () => {
    const err = (await platform.bookRef(new Uint8Array(32), 'SECRET-IN', 'SECRET-ID').catch((e: unknown) => e)) as Error
    const text = (() => {
      try {
        platform.encodeBookChunk([{ ...CARD, id: '', name: 'SECRET-NAME' }])
      } catch (e) {
        return String(e)
      }
      return 'none'
    })()
    expect(`${err.message} ${text}`).not.toContain('SECRET')
  })

  it('says an engine without X25519 lacks it, rather than blaming the key', async () => {
    const { sk, pub } = await book()
    const feed = await platform.bookFeedKey(sk, SUB, BOOK)
    const s = await platform.sealSnapshot(pub, feed, SNAPSHOT, [CARD])
    await withEngineRefusingX25519('NotSupportedError', async () => {
      for (const fn of [
        () => book(),
        () => platform.bookPublicKey(sk),
        () => platform.sealSnapshot(pub, feed, SNAPSHOT, [CARD]),
        () => platform.openSnapshot(sk, SNAPSHOT, s),
        () => platform.feedAccept(new Uint8Array(32), pub, feed, SUB, BOOK),
      ]) {
        const err = await (fn() as Promise<unknown>).catch((e: unknown) => e)
        expect(err).toBeInstanceOf(HPKEError)
        expect((err as HPKEError).code).toBe('invalid_key')
      }
    })
  })

  it('takes one spelling of a ref', () => {
    expect(platform.isBookRef('AAAAAAAAAAAAAAAAAAAAAA')).toBe(true)
    for (const s of ['', 'AAAAAAAAAAAAAAAAAAAAAB', 'AAAAAAAAAAAAAAAAAAAAA', 'AAAAAAAAAAAAAAAAAAAA+A', 'AAAAAAAAAAAAAAAAAAAAAA==', null]) {
      expect(platform.isBookRef(s)).toBe(false)
    }
  })
})
