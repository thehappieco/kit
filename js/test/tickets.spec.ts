import { describe, expect, it } from 'vitest'

import { encodeUTF8, toBase64URL, toHex } from '../src/bytes.js'
import { raw } from './vectors.js'

// The TypeScript mirrors no part of a ticketed act (SPEC section 11.25): to
// the console's page a ticket is a string, and the app that checks id.'s
// statement is a server. These read the files Go writes from their
// definitions alone, with the runtime's own WebCrypto, so that Go is not the
// only judge of them: the hashes, the one spelling of a ticket, and every
// signature.

interface Tickets {
  format: string
  version: number
  kind: string
  label: string
  tickets: { name: string; ticket: string; secret_hex: string; hash: string }[]
  refused: { name: string; ticket: string }[]
}

interface Statements {
  format: string
  version: number
  kind: string
  type: string
  key_set: { keys: { kty: string; crv: string; x: string; y: string; kid: string; use: string; alg: string }[] }
  issuer: string
  audience: string
  sub: string
  ticket_hash: string
  statements: { name: string; statement: string; now: number; result: string }[]
}

const sha256 = async (b: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest('SHA-256', b))

/** The bytes whose one unpadded base64url spelling is text, or an error. */
function decode(text: string): Uint8Array<ArrayBuffer> {
  const bytes = Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0))
  if (toBase64URL(bytes) !== text) throw new Error('not the one spelling')
  return bytes
}

/** The ticket's 32 bytes, or undefined when the text is no ticket. */
function ticketBytes(text: string): Uint8Array<ArrayBuffer> | undefined {
  if (!/^thc_tk_[A-Za-z0-9_-]{43}$/.test(text) || text.length !== 50) return undefined
  try {
    return decode(text.slice(7))
  } catch {
    return undefined
  }
}

const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

describe('platform/contract-v1/tickets.json', () => {
  const f = raw('platform/contract-v1/tickets.json') as Tickets
  it('is the contract format', () => {
    expect([f.format, f.version, f.kind, f.label]).toEqual(['thehappie-contract/vectors', 1, 'tickets', 'thehappie-ticket/v1/secret'])
    expect(f.tickets.length * f.refused.length).toBeGreaterThan(0)
  })
  for (const c of f.tickets) {
    it(c.name, async () => {
      const bytes = ticketBytes(c.ticket)!
      expect(toHex(bytes)).toBe(c.secret_hex)
      expect(toHex(await sha256(concat(encodeUTF8(f.label), new Uint8Array(1), bytes)))).toBe(c.hash)
    })
  }
  for (const c of f.refused) it(`refused: ${c.name}`, () => expect(ticketBytes(c.ticket)).toBeUndefined())
})

describe('platform/contract-v1/signin-statements.json', () => {
  const f = raw('platform/contract-v1/signin-statements.json') as Statements

  /** What refuses a statement, judged here from SPEC section 11.25. */
  async function judge(statement: string, now: number): Promise<string> {
    if (statement.length > 1024) return 'malformed'
    const parts = statement.split('.')
    if (parts.length !== 3) return 'malformed'
    let decoded: Uint8Array<ArrayBuffer>[]
    try {
      decoded = parts.map(decode)
    } catch {
      return 'malformed'
    }
    const text = (b: Uint8Array) => new TextDecoder('utf-8', { fatal: true }).decode(b)
    const headerText = text(decoded[0]!)
    const header = JSON.parse(headerText) as Record<string, unknown>
    if (Object.keys(header).sort().join() !== 'alg,kid,typ' || headerText.split('"typ"').length !== 2) return 'header'
    if (header.alg !== 'ES256' || header.typ !== f.type) return 'header'
    const sig = decoded[2]!
    if (sig.length !== 64) return 'signature'
    const jwk = f.key_set.keys.find((k) => k.kid === header.kid)
    if (!jwk) return 'unknown_key'
    const key = await crypto.subtle.importKey('jwk', { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    if (!(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, encodeUTF8(`${parts[0]}.${parts[1]}`)))) return 'signature'
    const body = text(decoded[1]!)
    const claims = JSON.parse(body) as Record<string, unknown>
    if (Array.isArray(claims)) return 'malformed'
    const names = ['aud', 'auth_time', 'exp', 'iat', 'iss', 'jti', 'sub', 'ticket_hash']
    if (Object.keys(claims).sort().join() !== names.join() || names.some((n) => body.split(`"${n}"`).length !== 2)) return 'claim'
    const { iss, aud, sub, ticket_hash, auth_time, iat, exp, jti } = claims
    if (iss !== f.issuer || aud !== f.audience || sub !== f.sub || ticket_hash !== f.ticket_hash) return 'claim'
    for (const n of ['auth_time', 'iat', 'exp']) if (!new RegExp(`"${n}": ?[1-9][0-9]*[,} ]`).test(body)) return 'claim'
    if (typeof jti !== 'string' || !/^[A-Za-z0-9_-]{21}[AQgw]$/.test(jti)) return 'claim'
    const [at, signed, end] = [auth_time, iat, exp] as [number, number, number]
    if (at > signed || end !== signed + 60 || Math.abs(now - signed) > 60 || now > end) return 'claim'
    return 'ok'
  }

  it('is the contract format, under keys named by their thumbprints', async () => {
    expect([f.format, f.version, f.kind, f.type]).toEqual(['thehappie-contract/vectors', 1, 'signin-statements', 'thehappie-signin+jwt'])
    for (const k of f.key_set.keys) {
      const canonical = `{"crv":"${k.crv}","kty":"${k.kty}","x":"${k.x}","y":"${k.y}"}`
      expect(toBase64URL(await sha256(encodeUTF8(canonical)))).toBe(k.kid)
    }
  })
  for (const c of f.statements) it(`${c.result}: ${c.name}`, async () => expect(await judge(c.statement, c.now)).toBe(c.result))
})
