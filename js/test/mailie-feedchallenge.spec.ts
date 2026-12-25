// Mailie's feed challenge (SPEC Appendix D), in Node and in Chromium, Firefox
// and WebKit: the golden vectors the kit's Go code wrote
// (mailie/golden/feed-challenge-go.json). Every seal is replayed byte for
// byte from its recorded ephemeral key and opened, every refusal has its
// exact code, and a mailbox grant and a challenge never open as each other,
// though their shapes are one.

import { describe, expect, it } from 'vitest'

import { equal, formatUUID, type Bytes } from '../src/bytes.js'
import { importPrivateKey } from '../src/hpke.js'
import {
  checkFeedChallengeShape,
  checkGrantShape,
  FEED_CHALLENGE_EPOCH,
  FEED_CHALLENGE_LEN,
  feedChallengeAAD,
  feedChallengeInfo,
  feedChallengeRow,
  Kind,
  kindName,
  MailieError,
  openFeedChallenge,
  openGrant,
  SealError,
  sealFeedChallenge,
  type FeedChallengeBinding,
} from '../src/profiles/mailie.js'
import { b64, load, toB64, unhandled, withDraws, type VectorCase, type VectorFile } from './vectors.js'

const FILE = 'mailie/golden/feed-challenge-go.json'

// The members each op's cases hold: one no handler knows fails the case.
const BINDING = ['seal_id', 'challenge_id', 'sub', 'book_id']
const MEMBERS: Record<string, readonly string[]> = {
  'seal.kind_name': ['kind'],
  'mailie.feed_challenge_row': BINDING,
  'mailie.feed_challenge_info': ['seal_id'],
  'mailie.feed_challenge_aad': BINDING,
  'mailie.feed_challenge_seal': [...BINDING, 'recipient', 'recipient_public_key_b64', 'challenge_b64', 'ephemeral_private_key_b64'],
  'mailie.feed_challenge_open': [...BINDING, 'key', 'sealed_b64'],
  'mailie.feed_challenge_shape': ['sealed_b64'],
  'mailie.grant_open': ['key', 'namespace', 'seal_id', 'epoch', 'mailbox_public_key_b64', 'grant_b64'],
  'mailie.grant_shape': ['grant_b64', 'epoch'],
}

const bindingOf = (i: any): FeedChallengeBinding => ({ sealId: i.seal_id, challengeId: i.challenge_id, sub: i.sub, bookId: i.book_id })

async function keyOf(f: VectorFile, name: string) {
  const key = f.keys?.[name]
  if (!key) throw new Error(`no key ${name}`)
  const priv = await importPrivateKey(b64(key.private_key_b64))
  expect(toB64(priv.publicRaw)).toBe(key.public_key_b64)
  return priv
}

async function run(f: VectorFile, c: VectorCase): Promise<Record<string, unknown>> {
  const i = c.in
  switch (c.op) {
    case 'seal.kind_name':
      return { name: kindName(i.kind) }
    case 'mailie.feed_challenge_row':
      return { row: formatUUID(await feedChallengeRow(bindingOf(i))) }
    case 'mailie.feed_challenge_info': {
      const info = feedChallengeInfo(i.seal_id)
      return { info_b64: toB64(info), info: new TextDecoder().decode(info) }
    }
    case 'mailie.feed_challenge_aad':
      return { aad_b64: toB64(await feedChallengeAAD(bindingOf(i))) }
    case 'mailie.feed_challenge_seal': {
      const [pub, b, challenge] = [b64(i.recipient_public_key_b64), bindingOf(i), b64(i.challenge_b64)]
      if (c.error !== undefined) return { sealed_b64: toB64(await sealFeedChallenge(pub, b, challenge)) }
      const sealed = await withDraws({ x25519: [b64(i.ephemeral_private_key_b64)] }, () => sealFeedChallenge(pub, b, challenge))
      const fresh = await sealFeedChallenge(pub, b, challenge)
      const recipient = await keyOf(f, i.recipient)
      for (const e of [sealed, fresh]) {
        checkFeedChallengeShape(e)
        expect(equal(await openFeedChallenge(recipient, b, e), challenge)).toBe(true)
      }
      return { sealed_b64: toB64(sealed) }
    }
    case 'mailie.feed_challenge_open':
      return { challenge_b64: toB64(await openFeedChallenge(await keyOf(f, i.key), bindingOf(i), b64(i.sealed_b64))) }
    case 'mailie.feed_challenge_shape':
      checkFeedChallengeShape(b64(i.sealed_b64))
      return { accepted: true }
    case 'mailie.grant_open':
      return { mailbox_key_b64: toB64(await openGrant(await keyOf(f, i.key), i.namespace, i.seal_id, i.epoch, b64(i.mailbox_public_key_b64), b64(i.grant_b64))) }
    case 'mailie.grant_shape':
      checkGrantShape(b64(i.grant_b64), i.epoch)
      return { accepted: true }
    default:
      return unhandled(c)
  }
}

describe(FILE, () => {
  const f = load(FILE)

  it('is the feed challenge’s file, with every op of it', () => {
    expect([f.module, f.profile, f.generated_by.lang]).toEqual(['mailie.feed_challenge', 'mailie', 'go'])
    expect([...new Set(f.cases.map((c) => c.op))].sort()).toEqual(Object.keys(MEMBERS).sort())
  })

  for (const c of f.cases) {
    it(c.id, async () => {
      for (const k of Object.keys(c.in)) expect(MEMBERS[c.op], `${c.id}: a member no handler reads`).toContain(k)
      let out: Record<string, unknown> | undefined
      let caught: unknown
      try {
        out = await run(f, c)
      } catch (err) {
        caught = err
      }
      if (c.error === undefined) {
        if (caught !== undefined) throw caught
        expect(out).toEqual(c.out)
        return
      }
      expect(out, 'a refusal returned something').toBeUndefined()
      if (!(caught instanceof MailieError || caught instanceof SealError)) throw caught
      expect(caught.code).toBe(c.error)
    })
  }
})

describe('a feed challenge', () => {
  const binding: FeedChallengeBinding = {
    sealId: 'b8cbc8a8-0c90-48ac-9233-fbdace9d7bf4',
    challengeId: '9d035f2b-81d0-420e-90e2-bb16e950497b',
    sub: '019a8b2c-3d4e-7f60-8a71-b2c3d4e5f607',
    bookId: '019b0c3d-4e5f-7061-92a3-b4c5d6e7f801',
  }

  it('has Appendix D’s constants', () => {
    expect([Kind.FeedChallenge, kindName(0x10), FEED_CHALLENGE_LEN, FEED_CHALLENGE_EPOCH]).toEqual([0x10, 'feed_challenge', 88, 1])
  })

  it('refuses a binding that is not four strings in their spellings, without repeating it', async () => {
    const bad = [
      null, undefined, 'x', {}, { ...binding, sealId: undefined }, { ...binding, challengeId: [binding.challengeId] },
      { ...binding, sub: 7 }, { ...binding, bookId: { toString: () => binding.bookId } }, { ...binding, bookId: `${binding.bookId}\n` },
    ]
    for (const b of bad) {
      const err: unknown = await feedChallengeRow(b as never).then(() => undefined, (e: unknown) => e)
      expect(err).toBeInstanceOf(MailieError)
      expect((err as MailieError).code).toBe('binding')
      expect((err as MailieError).message).not.toContain('019b0c3d')
    }
  })

  it('refuses a value that is not an envelope, and leaves the caller’s challenge as it was', async () => {
    const account = await importPrivateKey(new Uint8Array(32).fill(9) as Bytes)
    const challenge = new Uint8Array(32).fill(7)
    const sealed = await sealFeedChallenge(account.publicRaw, binding, challenge)
    expect(challenge).toEqual(new Uint8Array(32).fill(7))
    expect(await openFeedChallenge(account, binding, sealed)).toEqual(challenge)
    for (const bad of [null, undefined, 'ML', Array.from(sealed)]) {
      expect(() => checkFeedChallengeShape(bad as never)).toThrow(expect.objectContaining({ code: 'shape' }))
    }
    await expect(sealFeedChallenge(account.publicRaw, binding, Array.from(challenge) as never)).rejects.toMatchObject({ code: 'binding' })
  })
})
