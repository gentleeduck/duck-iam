import { createHmac } from 'node:crypto'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine/engine'
import { createIamRedisInvalidator, type IamRedisInvalidator } from '../index'

// SECURITY: a signed envelope verifies for the whole 30s window, so without a seen-set anyone with channel
// access could repeat a captured one and wipe caches at will.

/** Mirrors `MAX_SEEN_SIGNATURES` in the invalidator. */
const SEEN_CAP = 5_000
const SECRET = 'one-secret-across-the-fleet'

function bus(): { client: IamRedisInvalidator.IPubSubLike; deliver: (m: string) => void; published: string[] } {
  let handler: ((m: string) => void) | null = null
  const published: string[] = []
  return {
    client: {
      publish(_c, m) {
        published.push(m)
      },
      subscribe(_c, h) {
        handler = h
      },
      unsubscribe() {},
    },
    deliver: (m) => handler?.(m),
    published,
  }
}

/** Each test gets its own tenant, so nothing kept per channel, such as the unsigned warning, carries over. */
let tenantSeq = 0
function uniqueTenant(name: string): string {
  tenantSeq += 1
  return `${name}-${tenantSeq}-${Math.random().toString(36).slice(2, 8)}`
}

type Ev = { kind: 'subject'; subjectId: string }

/** A peer on `tenantId`'s channel; each call is a separate node, so envelopes are never self-published. */
function publisher(tenantId: string, secret: string | null): (event: Ev) => string {
  const b = bus()
  const inv = createIamRedisInvalidator({ client: b.client, secret, tenantId })
  return (event) => {
    inv.publish(event)
    const wire = b.published[b.published.length - 1]
    if (wire === undefined) throw new Error('publisher produced no wire message')
    return wire
  }
}

/** A subscribed node on `tenantId`'s channel, recording what it applies and what it drops. */
function node(tenantId: string, secret: string | null = SECRET) {
  const b = bus()
  const events: unknown[] = []
  const drops: string[] = []
  const inv = createIamRedisInvalidator({
    client: b.client,
    onMessageDropped: (reason) => drops.push(reason),
    secret,
    tenantId,
  })
  inv.subscribe((e) => events.push(e))
  return { deliver: b.deliver, drops, events }
}

describe('a signed envelope is applied at most once', () => {
  let warnSpy: ReturnType<typeof vi.spyOn>
  beforeEach(() => {
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
  })
  afterEach(() => {
    warnSpy.mockRestore()
    vi.restoreAllMocks()
  })

  it('control: two distinct envelopes are both applied', () => {
    const t = uniqueTenant('acme')
    const wire = publisher(t, SECRET)
    const n = node(t)
    n.deliver(wire({ kind: 'subject', subjectId: 'u1' }))
    n.deliver(wire({ kind: 'subject', subjectId: 'u2' }))
    expect(n.events).toEqual([
      { kind: 'subject', subjectId: 'u1' },
      { kind: 'subject', subjectId: 'u2' },
    ])
    expect(n.drops).toEqual([])
  })

  it('the same envelope delivered twice is applied once, and the drop names the replay', () => {
    const t = uniqueTenant('acme')
    const captured = publisher(t, SECRET)({ kind: 'subject', subjectId: 'u1' })
    const n = node(t)
    n.deliver(captured)
    n.deliver(captured)
    expect(n.events).toEqual([{ kind: 'subject', subjectId: 'u1' }])
    expect(n.drops).toEqual(['replayed envelope (this signature was already applied)'])
  })

  it('a replay is refused however many times it is repeated, and however long the window has left', () => {
    const t = uniqueTenant('acme')
    const captured = publisher(t, SECRET)({ kind: 'subject', subjectId: 'u1' })
    const n = node(t)
    for (let i = 0; i < 20; i++) n.deliver(captured)
    expect(n.events).toEqual([{ kind: 'subject', subjectId: 'u1' }])
  })

  // SECURITY: the window is checked against the envelope's `ts`, but a signature was kept for 30 seconds after it
  // arrived. An envelope from a node whose clock ran ahead was still inside its window after its entry went, and a copy
  // sent then was applied again, with no secret.
  describe('a signature is kept until its envelope can no longer pass the window', () => {
    const T0 = 1_770_000_000_000

    afterEach(() => {
      vi.useRealTimers()
    })

    /** An envelope published at `T0 + ahead` by the publisher's clock, which a fresh node receives at `T0`. */
    function receivedFromAhead(ahead: number) {
      vi.useFakeTimers({ toFake: ['Date'] })
      const t = uniqueTenant('acme')
      vi.setSystemTime(T0 + ahead)
      const captured = publisher(t, SECRET)({ kind: 'subject', subjectId: 'u1' })
      vi.setSystemTime(T0)
      const n = node(t)
      n.deliver(captured)
      expect(n.events).toEqual([{ kind: 'subject', subjectId: 'u1' }])
      return { captured, n }
    }

    it('a copy of an envelope from a clock 10 s ahead, sent 30.5 s after it, is still a replay', () => {
      const { captured, n } = receivedFromAhead(10_000)
      vi.setSystemTime(T0 + 30_500)
      n.deliver(captured)
      expect(n.events).toHaveLength(1)
      expect(n.drops).toEqual(['replayed envelope (this signature was already applied)'])
    })

    it('it is kept to the last millisecond of that window, and one past it the window drops the copy', () => {
      const last = receivedFromAhead(10_000)
      vi.setSystemTime(T0 + 40_000)
      last.n.deliver(last.captured)
      expect(last.n.events).toHaveLength(1)
      expect(last.n.drops).toEqual(['replayed envelope (this signature was already applied)'])

      const past = receivedFromAhead(10_000)
      vi.setSystemTime(T0 + 40_001)
      past.n.deliver(past.captured)
      expect(past.n.events).toHaveLength(1)
      expect(past.n.drops).toEqual(['replay window exceeded'])
    })

    it('a clock at the far edge of the window, 30 s ahead, is held to the full window too', () => {
      const { captured, n } = receivedFromAhead(30_000)
      vi.setSystemTime(T0 + 60_000)
      n.deliver(captured)
      expect(n.events).toHaveLength(1)
      expect(n.drops).toEqual(['replayed envelope (this signature was already applied)'])
    })

    it('control: from a clock 10 s behind, a copy is a replay until the window drops it', () => {
      const { captured, n } = receivedFromAhead(-10_000)
      vi.setSystemTime(T0 + 20_000)
      n.deliver(captured)
      expect(n.events).toHaveLength(1)
      expect(n.drops).toEqual(['replayed envelope (this signature was already applied)'])
    })
  })

  // Hex reads `A-F` as `a-f`, so a signature with some letters upper-cased still verifies. Each such spelling counted as
  // a signature of its own, and a captured envelope could be applied again once per spelling, with no secret.
  it('the same envelope with letters of its signature in upper case is still a replay', () => {
    const t = uniqueTenant('acme')
    const captured = publisher(t, SECRET)({ kind: 'subject', subjectId: 'u1' })
    const envelope = JSON.parse(captured)
    const sig: string = envelope.sig
    const letters = [...sig].flatMap((ch, i) => (/[a-f]/.test(ch) ? [i] : []))
    expect(letters.length).toBeGreaterThan(0)
    const n = node(t)
    n.deliver(captured)
    for (let upper = 1; upper <= letters.length; upper++) {
      const spelled = [...sig].map((ch, i) => (letters.slice(0, upper).includes(i) ? ch.toUpperCase() : ch)).join('')
      n.deliver(JSON.stringify({ ...envelope, sig: spelled }))
    }
    expect(n.events).toEqual([{ kind: 'subject', subjectId: 'u1' }])
    expect(n.drops).toEqual(['replayed envelope (this signature was already applied)'])
  })

  it('a signature sent in upper case first still verifies, as on 6.0.0, and the lower-case one is then a replay', () => {
    const t = uniqueTenant('acme')
    const captured = publisher(t, SECRET)({ kind: 'subject', subjectId: 'u1' })
    const envelope = JSON.parse(captured)
    const n = node(t)
    n.deliver(JSON.stringify({ ...envelope, sig: String(envelope.sig).toUpperCase() }))
    n.deliver(captured)
    expect(n.events).toEqual([{ kind: 'subject', subjectId: 'u1' }])
    expect(n.drops).toEqual(['replayed envelope (this signature was already applied)'])
  })

  // SECURITY: `Buffer.from(sig, 'hex')` reads a character above U+00FF by its low byte, so U+0161 reads as `a` and
  // U+4E35 as `5`. About 248 characters read as each hex digit, and every such spelling of a signature verified.
  // Keyed by the received text, as up to 6.0.0, each one was a new entry, and a captured envelope could be applied
  // again as often as anyone could send it.
  it('a signature spelled with characters that only read as hex digits is refused, even when it comes first', () => {
    const t = uniqueTenant('acme')
    const captured = publisher(t, SECRET)({ kind: 'subject', subjectId: 'u1' })
    const envelope = JSON.parse(captured)
    const sig: string = envelope.sig
    const aliased = (high: number, at: (i: number) => boolean): string =>
      [...sig].map((ch, i) => (at(i) ? String.fromCharCode(high + ch.charCodeAt(0)) : ch)).join('')
    const spellings = [
      aliased(0x100, (i) => i === 0),
      aliased(0x4e00, (i) => i === 31),
      aliased(0xff00, (i) => i === 63),
      aliased(0x100, () => true),
    ]
    // Node 22, which CI runs, stops reading hex at the first character that is not a digit, so there no spelling
    // decodes to the signature. The refusal is checked on every runtime.
    const readsLowByte = Buffer.from('\u0161\u0161', 'hex').length === 1
    for (const spelled of spellings) {
      // The premise: where `Buffer` reads the low byte, each spelling decodes to the bytes of the real signature.
      expect(Buffer.from(spelled, 'hex').equals(Buffer.from(sig, 'hex'))).toBe(readsLowByte)
      const n = node(t)
      n.deliver(JSON.stringify({ ...envelope, sig: spelled }))
      expect(n.events).toEqual([])
      expect(n.drops).toEqual(['signature mismatch'])
      n.deliver(captured)
      expect(n.events).toEqual([{ kind: 'subject', subjectId: 'u1' }])
    }
  })

  it('a signature that is not 64 hex digits is refused, whatever it decodes to', () => {
    const t = uniqueTenant('acme')
    const captured = publisher(t, SECRET)({ kind: 'subject', subjectId: 'u1' })
    const envelope = JSON.parse(captured)
    const sig: string = envelope.sig
    for (const spelled of [`${sig}\n`, ` ${sig}`, `${sig}00`, sig.slice(0, 62), `0x${sig}`]) {
      const n = node(t)
      n.deliver(JSON.stringify({ ...envelope, sig: spelled }))
      expect(n.events).toEqual([])
      expect(n.drops).toEqual(['signature mismatch'])
    }
  })

  it('a replay is still refused after other envelopes have been applied in between', () => {
    const t = uniqueTenant('acme')
    const wire = publisher(t, SECRET)
    const captured = wire({ kind: 'subject', subjectId: 'u1' })
    const n = node(t)
    n.deliver(captured)
    n.deliver(wire({ kind: 'subject', subjectId: 'u2' }))
    n.deliver(wire({ kind: 'subject', subjectId: 'u3' }))
    n.deliver(captured)
    expect(n.events).toHaveLength(3)
    expect(n.drops).toEqual(['replayed envelope (this signature was already applied)'])
  })

  it('the same event from another node still applies, so it is the envelope that is deduped, not the event', () => {
    const t = uniqueTenant('acme')
    const n = node(t)
    n.deliver(publisher(t, SECRET)({ kind: 'subject', subjectId: 'u1' }))
    n.deliver(publisher(t, SECRET)({ kind: 'subject', subjectId: 'u1' }))
    expect(n.events).toHaveLength(2)
    expect(n.drops).toEqual([])
  })

  it('each node keeps its own set, so a second node still applies the envelope the first one saw', () => {
    const t = uniqueTenant('acme')
    const captured = publisher(t, SECRET)({ kind: 'subject', subjectId: 'u1' })
    const first = node(t)
    const second = node(t)
    first.deliver(captured)
    first.deliver(captured)
    second.deliver(captured)
    expect(first.events).toHaveLength(1)
    expect(second.events).toEqual([{ kind: 'subject', subjectId: 'u1' }])
  })

  it('one node publishing the same event twice within a millisecond is applied twice, not taken for a replay', () => {
    // Two writes to one person in a row publish the same event. A peer may have read that person in between.
    const t = uniqueTenant('acme')
    vi.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000)
    const wire = publisher(t, SECRET)
    const n = node(t)
    n.deliver(wire({ kind: 'subject', subjectId: 'u1' }))
    n.deliver(wire({ kind: 'subject', subjectId: 'u1' }))
    expect(n.events).toEqual([
      { kind: 'subject', subjectId: 'u1' },
      { kind: 'subject', subjectId: 'u1' },
    ])
    expect(n.drops).toEqual([])
  })

  it('each publish signs a nonce of its own, so the same event in the same millisecond gets two signatures', () => {
    const t = uniqueTenant('acme')
    vi.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000)
    const wire = publisher(t, SECRET)
    const [first, second] = [wire({ kind: 'subject', subjectId: 'u1' }), wire({ kind: 'subject', subjectId: 'u1' })]
      .map((m) => JSON.parse(m))
      .map((envelope) => ({ nonce: Reflect.get(envelope.payload, 'nonce'), sig: Reflect.get(envelope, 'sig') }))
    expect(first?.nonce).toMatch(/^[0-9a-f]{32}$/)
    expect(second?.nonce).toMatch(/^[0-9a-f]{32}$/)
    expect(second?.nonce).not.toBe(first?.nonce)
    expect(second?.sig).not.toBe(first?.sig)
  })

  it('a peer that reads a person between two revokes in one millisecond does not keep the second role', async () => {
    const t = uniqueTenant('acme')
    vi.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000)
    const busA = bus()
    const busB = bus()
    const adapter = new IamMemoryAdapter({
      assignments: { mallory: ['reader', 'deleter'] },
      roles: [
        { id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'post' }] },
        { id: 'deleter', name: 'Deleter', permissions: [{ action: 'delete', resource: 'post' }] },
      ],
    })
    const a = new IamEngine({
      adapter,
      cacheTTL: 3600,
      invalidator: createIamRedisInvalidator({ client: busA.client, secret: SECRET, tenantId: t }),
    })
    const b = new IamEngine({
      adapter,
      cacheTTL: 3600,
      invalidator: createIamRedisInvalidator({ client: busB.client, secret: SECRET, tenantId: t }),
    })
    const post = { attributes: {}, type: 'post' as const }
    try {
      await a.admin.revokeRole('mallory', 'reader')
      for (const m of busA.published.splice(0)) busB.deliver(m)
      // B reads mallory after the first revoke, so it caches her with `deleter` still held.
      expect(await b.can('mallory', 'delete', post)).toBe(true)

      await a.admin.revokeRole('mallory', 'deleter')
      for (const m of busA.published.splice(0)) busB.deliver(m)
      expect(await adapter.getSubjectRoles('mallory')).toEqual([])
      expect(await b.can('mallory', 'delete', post)).toBe(false)
    } finally {
      a.dispose()
      b.dispose()
    }
  })

  it('the publisher does not report its own echo of such a pair as a replay', () => {
    const t = uniqueTenant('acme')
    vi.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000)
    const b = bus()
    const drops: string[] = []
    const inv = createIamRedisInvalidator({
      client: b.client,
      onMessageDropped: (reason) => drops.push(reason),
      secret: SECRET,
      tenantId: t,
    })
    inv.subscribe(() => {})
    inv.publish({ kind: 'subject', subjectId: 'u1' })
    inv.publish({ kind: 'subject', subjectId: 'u1' })
    // Redis hands every message back to the publisher's own subscriber.
    for (const m of b.published) b.deliver(m)
    expect(b.published).toHaveLength(2)
    expect(drops).toEqual([])
  })

  it('an envelope from a 6.0.0 node, which carries no nonce, still applies', () => {
    // Nodes on 6.0.0 keep publishing this shape during a rolling upgrade.
    const t = uniqueTenant('acme')
    const n = node(t)
    const payload = {
      channel: `duck-iam:invalidate:tenant:${t}`,
      event: { kind: 'subject', subjectId: 'u1' },
      instanceId: 'node-on-6.0.0',
      ts: Date.now(),
    }
    // The keys are already in canonical order at every level, so plain JSON is the signed pre-image.
    const sig = createHmac('sha256', SECRET).update(JSON.stringify(payload)).digest('hex')
    n.deliver(JSON.stringify({ payload, sig, v: 2 }))
    expect(n.events).toEqual([{ kind: 'subject', subjectId: 'u1' }])
    expect(n.drops).toEqual([])
  })

  it('the remembered set is capped, so a flood costs bounded memory and evicts the oldest', () => {
    const t = uniqueTenant('acme')
    const wire = publisher(t, SECRET)
    const n = node(t)
    const oldest = wire({ kind: 'subject', subjectId: 'u0' })
    n.deliver(oldest)
    for (let i = 1; i <= SEEN_CAP; i++) n.deliver(wire({ kind: 'subject', subjectId: `u${i}` }))
    const newest = wire({ kind: 'subject', subjectId: 'last' })
    n.deliver(newest)

    n.deliver(oldest)
    expect(n.events).toHaveLength(SEEN_CAP + 3)
    expect(n.drops).toEqual([])

    n.deliver(newest)
    expect(n.events).toHaveLength(SEEN_CAP + 3)
    expect(n.drops).toEqual(['replayed envelope (this signature was already applied)'])
  })

  it('an unsigned channel does not dedupe: nothing on it is authentic to begin with', () => {
    const t = uniqueTenant('unsigned')
    const captured = publisher(t, null)({ kind: 'subject', subjectId: 'u1' })
    const n = node(t, null)
    n.deliver(captured)
    n.deliver(captured)
    expect(n.events).toHaveLength(2)
    expect(n.drops).toEqual([])
  })
})
