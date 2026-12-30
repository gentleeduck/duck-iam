import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamEngine } from '../../../core/engine'
import { hasIamErrorCode } from '../../../core/errors'
import type { AccessControl } from '../../../core/types'
import { IamHttpAdapter } from '../index'

// SECURITY: a server keeps a scoped grant's attributes and window, as the scope move's contract tells it to, and every
// other adapter that stores them hands them to the engine. Read as `{ role, scope }` alone, a deny on
// `subject.grants.0.attributes.suspended` never fired over HTTP while the role still granted, and a grant whose window
// had ended kept granting.

type A = 'read'
type R = 'post'
type Ro = 'member'
type S = 'org-1'

const POST = { attributes: {}, id: 'p1', type: 'post' } as const

const ROLES: AccessControl.IRole<A, R, Ro, S>[] = [
  { id: 'member', name: 'Member', permissions: [{ action: 'read', resource: 'post' }] },
]

/**
 * For a member at the request's scope: denies a read when the first grant held there is suspended, and allows it
 * otherwise. It applies to no one else, so only the role grants a subject that holds no grant there.
 */
const SUSPENDED: AccessControl.IPolicy<A, R, Ro> = {
  algorithm: 'deny-overrides',
  id: 'suspended-grant',
  name: 'A suspended grant reads nothing',
  rules: [
    {
      actions: ['read'],
      conditions: { all: [{ field: 'subject.grants.0.attributes.suspended', operator: 'eq', value: true }] },
      effect: 'deny',
      id: 'deny-suspended',
      priority: 100,
      resources: ['post'],
    },
    { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'allow-rest', priority: 1, resources: ['post'] },
  ],
  targets: { roles: ['member'] },
}

const PAST = '2000-01-01T00:00:00.000Z'
const FUTURE = '2999-01-01T00:00:00.000Z'

function jsonResponse(body: unknown): Response {
  return {
    json: async () => body,
    ok: true,
    status: 200,
    text: async () => JSON.stringify(body),
  } as unknown as Response
}

/**
 * A server that answers `alice`'s scoped grants with `scoped`, and holds the role and the policy above, with the
 * adapter over it and how many times it was asked for the scoped grants. `beforeScoped` runs before each such answer.
 */
function serverAnswering(
  scoped: unknown,
  config: { storesGrantWindows?: boolean } = {},
  beforeScoped: () => void = () => {},
) {
  let scopedReads = 0
  const fetch = vi.fn(async (url: string) => {
    const path = new URL(url).pathname
    if (path === '/policies') return jsonResponse([SUSPENDED])
    if (path === '/roles') return jsonResponse(ROLES)
    if (path === '/subjects/alice/roles') return jsonResponse([])
    if (path === '/subjects/alice/scoped-roles') {
      scopedReads++
      beforeScoped()
      return jsonResponse(scoped)
    }
    if (path === '/subjects/alice/attributes') return jsonResponse({})
    return jsonResponse(null)
  }) as unknown as typeof globalThis.fetch
  const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://iam.example.com', fetch, retries: 0, ...config })
  return { adapter, scopedReads: () => scopedReads }
}

/** An adapter whose server answers `alice`'s scoped grants with `scoped`, and holds the role and the policy above. */
function adapterAnswering(scoped: unknown): IamHttpAdapter<A, R, Ro, S> {
  return serverAnswering(scoped).adapter
}

type Mode = 'production' | 'development'

/** An engine of `mode` over `adapter`, which keeps a subject for an hour unless a grant boundary comes first. */
function engineOver(adapter: IamHttpAdapter<A, R, Ro, S>, mode: Mode) {
  return new IamEngine<A, R, Ro, S, Mode>({ adapter, cacheTTL: 3600, mode })
}

/** Whether `alice` may read the post at `org-1`, under an engine of `mode` over the server answering `scoped`. */
function canRead(scoped: unknown, mode: Mode): Promise<boolean> {
  return engineOver(adapterAnswering(scoped), mode).can('alice', 'read', POST, undefined, 'org-1')
}

async function errorOf(p: Promise<unknown>): Promise<unknown> {
  return p.then(
    () => undefined,
    (e: unknown) => e,
  )
}

describe('the HTTP adapter reads a scoped grant with its attributes and its window', () => {
  describe.each(['production', 'development'] as const)('an engine in %s mode', (mode) => {
    it('denies on the attributes the server sends with the grant', async () => {
      const grant = { role: 'member', scope: 'org-1' }
      expect(await canRead([{ ...grant, attributes: { suspended: true } }], mode)).toBe(false)
      // Without these the row above proves nothing: an engine that denied everything would pass it.
      expect(await canRead([{ ...grant, attributes: { suspended: false } }], mode)).toBe(true)
      expect(await canRead([grant], mode)).toBe(true)
    })

    it('denies a subject whose grant bag does not read', async () => {
      const grant = { role: 'member', scope: 'org-1' }
      expect(await canRead([{ ...grant, attributes: { suspended: { by: { admin: true } } } }], mode)).toBe(false)
      expect(await canRead([{ ...grant, attributes: 'suspended' }], mode)).toBe(false)
    })

    it('grants nothing through a grant whose window has ended or not yet started', async () => {
      const grant = { role: 'member', scope: 'org-1' }
      expect(await canRead([{ ...grant, expiresAt: PAST }], mode)).toBe(false)
      expect(await canRead([{ ...grant, startsAt: FUTURE }], mode)).toBe(false)
      expect(await canRead([{ ...grant, expiresAt: FUTURE, startsAt: PAST }], mode)).toBe(true)
    })

    it('denies a subject whose grant window does not read', async () => {
      expect(await canRead([{ expiresAt: 'next week', role: 'member', scope: 'org-1' }], mode)).toBe(false)
    })
  })

  describe('attributes', () => {
    it('hands the bag on as IScopedRole.attributes', async () => {
      const scoped = [
        { attributes: { regions: ['eu', 'us'], suspended: true, tier: { level: 2 } }, role: 'member', scope: 'org-1' },
        { attributes: {}, role: 'member', scope: 'org-2' },
      ]
      expect(await adapterAnswering(scoped).getSubjectScopedRoles('alice')).toEqual(scoped)
    })

    it('reads a missing or null bag as none', async () => {
      const out = await adapterAnswering([
        { role: 'member', scope: 'org-1' },
        { attributes: null, role: 'member', scope: 'org-2' },
      ]).getSubjectScopedRoles('alice')
      expect(out).toEqual([
        { role: 'member', scope: 'org-1' },
        { role: 'member', scope: 'org-2' },
      ])
      expect(out.some((grant) => 'attributes' in grant)).toBe(false)
    })

    it.each([
      ['text', 'suspended'],
      ['a number', 42],
      ['a boolean', true],
      ['a list', ['suspended']],
      ['a value nested past one record', { suspended: { by: { admin: true } } }],
      ['a list of records', { holds: [{ id: 1 }] }],
      ['a __proto__ key', JSON.parse('{"__proto__": true, "suspended": true}')],
    ])('throws IAM_ATTRIBUTES_CORRUPT for a bag that is %s, naming the grant', async (_label, attributes) => {
      const scoped = [
        { role: 'member', scope: 'org-1' },
        { attributes, role: 'member', scope: 'org-2' },
      ]
      const err = await errorOf(adapterAnswering(scoped).getSubjectScopedRoles('alice'))
      expect(hasIamErrorCode(err, 'IAM_ATTRIBUTES_CORRUPT')).toBe(true)
      if (!hasIamErrorCode(err, 'IAM_ATTRIBUTES_CORRUPT')) return
      expect(err.meta).toEqual({ adapter: 'http', index: 1, reason: 'not-object', subjectId: 'alice' })
    })

    it('never echoes the bag in the error', async () => {
      const scoped = [{ attributes: { token: { secret: { bearer: 'xyz' } } }, role: 'member', scope: 'org-1' }]
      const err = await errorOf(adapterAnswering(scoped).getSubjectScopedRoles('alice'))
      expect(hasIamErrorCode(err, 'IAM_ATTRIBUTES_CORRUPT')).toBe(true)
      expect(JSON.stringify(err)).not.toContain('xyz')
      expect(String((err as Error).message)).not.toContain('xyz')
    })
  })

  describe('window', () => {
    it('leaves out a grant that has ended and one that has not started', async () => {
      const out = await adapterAnswering([
        { expiresAt: PAST, role: 'member', scope: 'org-ended' },
        { role: 'member', scope: 'org-1', startsAt: FUTURE },
        { expiresAt: FUTURE, role: 'member', scope: 'org-live', startsAt: PAST },
        { expiresAt: null, role: 'member', scope: 'org-open', startsAt: null },
      ]).getSubjectScopedRoles('alice')
      expect(out).toEqual([
        { role: 'member', scope: 'org-live' },
        { role: 'member', scope: 'org-open' },
      ])
    })

    it('leaves out a grant whose window is empty', async () => {
      const out = await adapterAnswering([
        { expiresAt: PAST, role: 'member', scope: 'org-1', startsAt: FUTURE },
      ]).getSubjectScopedRoles('alice')
      expect(out).toEqual([])
    })

    it('does not read the bag of a grant it leaves out', async () => {
      const out = await adapterAnswering([
        { attributes: 'not a bag', expiresAt: PAST, role: 'member', scope: 'org-1' },
      ]).getSubjectScopedRoles('alice')
      expect(out).toEqual([])
    })

    it.each([
      ['an offset', '2000-01-01T05:30:00+05:30', '2999-01-01T00:00:00-08:00'],
      ['no fraction', '2000-01-01T00:00:00Z', '2999-01-01T00:00:00Z'],
      ['a fraction of nine digits', '2000-01-01T00:00:00.123456789Z', '2999-01-01T00:00:00.1Z'],
    ])('reads RFC 3339 text with %s', async (_label, startsAt, expiresAt) => {
      const out = await adapterAnswering([
        { expiresAt, role: 'member', scope: 'org-1', startsAt },
      ]).getSubjectScopedRoles('alice')
      expect(out).toEqual([{ role: 'member', scope: 'org-1' }])
    })

    it('reads an offset as the instant it names, not the wall time', async () => {
      const ahead = new Date(Date.now() + 60 * 60 * 1000)
      const pad = (n: number) => String(n).padStart(2, '0')
      // The UTC wall time an hour from now, written at +02:00, names an instant an hour ago.
      const wall = `${ahead.getUTCFullYear()}-${pad(ahead.getUTCMonth() + 1)}-${pad(ahead.getUTCDate())}T${pad(
        ahead.getUTCHours(),
      )}:${pad(ahead.getUTCMinutes())}:${pad(ahead.getUTCSeconds())}`
      const ended = await adapterAnswering([
        { expiresAt: `${wall}+02:00`, role: 'member', scope: 'org-1' },
      ]).getSubjectScopedRoles('alice')
      expect(ended).toEqual([])
      const live = await adapterAnswering([
        { expiresAt: `${wall}Z`, role: 'member', scope: 'org-1' },
      ]).getSubjectScopedRoles('alice')
      expect(live).toEqual([{ role: 'member', scope: 'org-1' }])
    })

    it.each([
      ['epoch milliseconds', 4_102_444_800_000],
      ['epoch seconds', 4_102_444_800],
      ['a date with no time', '2999-01-01'],
      ['a time with no zone', '2999-01-01T00:00:00'],
      ['a space for the T', '2999-01-01 00:00:00Z'],
      ['a day that does not exist', '2999-02-30T00:00:00Z'],
      ['hour 24', '2999-01-01T24:00:00Z'],
      ['a leap second', '2998-12-31T23:59:60Z'],
      ['an offset past a day', '2999-01-01T00:00:00+24:00'],
      ['an offset with no colon', '2999-01-01T00:00:00+0100'],
      ["Postgres's infinity", 'infinity'],
      ['words', 'next week'],
      ['empty text', ''],
      ['a boolean', true],
      ['an object', {}],
      ['a list', [FUTURE]],
    ])('throws IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID for a bound that is %s', async (_label, bound) => {
      for (const field of ['startsAt', 'expiresAt'] as const) {
        const scoped = [
          { role: 'member', scope: 'org-1' },
          { [field]: bound, role: 'member', scope: 'org-2' },
        ]
        const err = await errorOf(adapterAnswering(scoped).getSubjectScopedRoles('alice'))
        expect(hasIamErrorCode(err, 'IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID')).toBe(true)
        if (!hasIamErrorCode(err, 'IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID')) return
        expect(err.meta).toMatchObject({ field, index: 1, reason: 'entry-window-invalid', subjectId: 'alice' })
        // Its type, never the text the server sent.
        if (typeof bound === 'string' && bound !== '') expect(JSON.stringify(err.meta)).not.toContain(bound)
      }
    })
  })

  describe('other fields', () => {
    it('leaves out every field but the role, the scope and the bag', async () => {
      const out = await adapterAnswering([
        {
          createdAt: 'yesterday',
          createdBy: 'root',
          id: 'g-1',
          role: 'member',
          scope: 'org-1',
          tier: 'gold',
          updatedAt: 1_700_000_000_000,
        },
        { attributes: { tier: 'gold' }, id: 'g-2', role: 'member', scope: 'org-2', updatedBy: null },
      ]).getSubjectScopedRoles('alice')
      expect(out).toEqual([
        { role: 'member', scope: 'org-1' },
        { attributes: { tier: 'gold' }, role: 'member', scope: 'org-2' },
      ])
    })
  })
})

describe('the HTTP adapter answers the grant boundary of the windows it reads', () => {
  const T0 = Date.UTC(2030, 0, 1)
  const at = (ms: number) => new Date(T0 + ms).toISOString()
  afterEach(() => {
    vi.useRealTimers()
  })
  const fakeClock = () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(T0)
  }

  describe.each(['production', 'development'] as const)('an engine in %s mode', (mode) => {
    it('stops granting through a cached grant at its expiresAt', async () => {
      fakeClock()
      const { adapter, scopedReads } = serverAnswering([{ expiresAt: at(60_000), role: 'member', scope: 'org-1' }])
      const engine = engineOver(adapter, mode)
      expect(await engine.can('alice', 'read', POST, undefined, 'org-1')).toBe(true)
      const reads = scopedReads()
      vi.setSystemTime(T0 + 59_999)
      expect(await engine.can('alice', 'read', POST, undefined, 'org-1')).toBe(true)
      // Answered from the cache: without this the next check proves nothing about the cache.
      expect(scopedReads()).toBe(reads)
      vi.setSystemTime(T0 + 60_000)
      expect(await engine.can('alice', 'read', POST, undefined, 'org-1')).toBe(false)
    })

    it('starts granting through a grant cached before its startsAt', async () => {
      fakeClock()
      const { adapter, scopedReads } = serverAnswering([{ role: 'member', scope: 'org-1', startsAt: at(60_000) }])
      const engine = engineOver(adapter, mode)
      expect(await engine.can('alice', 'read', POST, undefined, 'org-1')).toBe(false)
      const reads = scopedReads()
      vi.setSystemTime(T0 + 59_999)
      expect(await engine.can('alice', 'read', POST, undefined, 'org-1')).toBe(false)
      expect(scopedReads()).toBe(reads)
      vi.setSystemTime(T0 + 60_000)
      expect(await engine.can('alice', 'read', POST, undefined, 'org-1')).toBe(true)
    })
  })

  it('answers the earliest bound ahead of the clock, of any grant', async () => {
    fakeClock()
    const { adapter } = serverAnswering([
      { expiresAt: at(120_000), role: 'member', scope: 'org-1' },
      { expiresAt: at(300_000), role: 'member', scope: 'org-2', startsAt: at(60_000) },
      { expiresAt: at(-1), role: 'member', scope: 'org-3' },
      { role: 'member', scope: 'org-4' },
    ])
    expect(await adapter.getSubjectGrantBoundary('alice')).toBe(T0 + 60_000)
  })

  it('answers null when no bound is ahead of the clock', async () => {
    fakeClock()
    const { adapter } = serverAnswering([
      { expiresAt: at(0), role: 'member', scope: 'org-1' },
      { role: 'member', scope: 'org-2', startsAt: at(-60_000) },
      { expiresAt: null, role: 'member', scope: 'org-3', startsAt: null },
    ])
    expect(await adapter.getSubjectGrantBoundary('alice')).toBeNull()
    expect(await serverAnswering([]).adapter.getSubjectGrantBoundary('alice')).toBeNull()
  })

  it('judges the bounds at a clock read before the request', async () => {
    fakeClock()
    // The grant ends while the request is out; the engine must hear of it, so it caches nothing past it.
    const { adapter } = serverAnswering([{ expiresAt: at(1000), role: 'member', scope: 'org-1' }], {}, () =>
      vi.setSystemTime(T0 + 2000),
    )
    expect(await adapter.getSubjectGrantBoundary('alice')).toBe(T0 + 1000)
  })

  it.each([
    [
      'a bound it cannot read',
      [{ expiresAt: 4_102_444_800_000, role: 'member', scope: 'org-1' }],
      'entry-window-invalid',
    ],
    ['an answer that is no list', { grants: [] }, 'not-array'],
    ['a grant with no scope', [{ expiresAt: FUTURE, role: 'member' }], 'entry-fields-invalid'],
  ])('throws for %s, as the scoped read does', async (_label, scoped, reason) => {
    const err = await errorOf(adapterAnswering(scoped).getSubjectGrantBoundary('alice'))
    expect(hasIamErrorCode(err, 'IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID')).toBe(true)
    if (hasIamErrorCode(err, 'IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID')) expect(err.meta.reason).toBe(reason)
  })

  it('asks nothing for an empty subject id', async () => {
    const { adapter, scopedReads } = serverAnswering([{ expiresAt: FUTURE, role: 'member', scope: 'org-1' }])
    expect(await adapter.getSubjectGrantBoundary('')).toBeNull()
    expect(scopedReads()).toBe(0)
  })

  describe('a server declared to keep no windows', () => {
    it('is asked for no boundary', async () => {
      const { adapter, scopedReads } = serverAnswering([{ role: 'member', scope: 'org-1' }], {
        storesGrantWindows: false,
      })
      expect(await adapter.getSubjectGrantBoundary('alice')).toBeNull()
      expect(scopedReads()).toBe(0)
      expect(await adapter.getSubjectScopedRoles('alice')).toEqual([{ role: 'member', scope: 'org-1' }])
    })

    it.each(['startsAt', 'expiresAt'] as const)(
      'has a grant with a %s refused, which no boundary names',
      async (field) => {
        const scoped = [
          { expiresAt: null, role: 'member', scope: 'org-1', startsAt: null },
          { [field]: FUTURE, role: 'member', scope: 'org-2' },
        ]
        const { adapter } = serverAnswering(scoped, { storesGrantWindows: false })
        const err = await errorOf(adapter.getSubjectScopedRoles('alice'))
        expect(hasIamErrorCode(err, 'IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID')).toBe(true)
        if (!hasIamErrorCode(err, 'IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID')) return
        expect(err.meta).toMatchObject({ field, index: 1, reason: 'entry-window-undeclared', subjectId: 'alice' })
      },
    )
  })
})
