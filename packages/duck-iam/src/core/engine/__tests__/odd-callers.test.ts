import { afterEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { hasIamErrorCode, type IamError, metaOf } from '../../errors'
import type { AccessControl, IamRequest } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// What a caller without type checking, an outage or a half-built invalidator can hand the engine. None of it may
// turn into an allow, and what it does to the hooks has to stay readable.

const POST = { attributes: {}, type: 'post' }
const ROLES: AccessControl.IRole[] = [
  { id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'post' }] },
]
const adapterOf = () => new IamMemoryAdapter({ assignments: { u1: ['reader'] }, roles: ROLES })

describe('a subject id that is not one', () => {
  const IDS: [name: string, id: unknown, seen: string][] = [
    ['a number', 42, ''],
    ['nothing', undefined, ''],
    ['an empty string', '', ''],
    ['a string past the cap', 'x'.repeat(1025), 'x'.repeat(1025)],
  ]

  it.each(IDS)('%s: denied, observed, and holds no roles', async (_name, id, seen) => {
    const denied: IamRequest.IAccessRequest[] = []
    const hooks = { onDeny: (req: IamRequest.IAccessRequest) => void denied.push(req) }
    const engine = new IamEngine({ adapter: adapterOf(), hooks, mode: 'production' })
    const subjectId = id as string

    expect(await engine.can(subjectId, 'read', POST)).toBe(false)
    expect(await engine.check(subjectId, 'read', POST)).toBe(false)
    expect(denied.map((req) => req.subject)).toEqual([
      { attributes: {}, id: seen, roles: [] },
      { attributes: {}, id: seen, roles: [] },
    ])
    expect(await engine.getEffectiveRoles(subjectId)).toEqual([])
  })

  // Both answer more than a boolean, so they throw, and the error names the call.
  it.each(IDS)('%s: permissions() and explain() throw', async (_name, id) => {
    const subjectId = id as string
    const engine = new IamEngine<string, string, string, string, 'development'>({
      adapter: adapterOf(),
      mode: 'development',
    })
    for (const [name, call] of [
      ['permissions(): subjectId', () => engine.permissions(subjectId, [{ action: 'read', resource: 'post' }])],
      ['explain(): subjectId', () => engine.explain(subjectId, 'read', POST)],
    ] as const) {
      const err = await call().then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID')).toBe(true)
      expect(metaOf(err as IamError<'IAM_ENGINE_PARAM_INVALID'>, 'IAM_ENGINE_PARAM_INVALID')).toMatchObject({ name })
    }
  })

  it('CONTROL: an id at the cap is looked up like any other', async () => {
    const id = 'x'.repeat(1024)
    const adapter = new IamMemoryAdapter({ assignments: { [id]: ['reader'] }, roles: ROLES })
    const engine = new IamEngine({ adapter, mode: 'production' })
    expect(await engine.can(id, 'read', POST)).toBe(true)
    expect(await engine.getEffectiveRoles(id)).toEqual(['reader'])
  })
})

describe('a batch of checks', () => {
  const checks = (count: number) => Array.from({ length: count }, (_, i) => ({ action: 'read', resource: `r${i}` }))

  it('answers 1,024 checks and refuses one more before it loads anything', async () => {
    const adapter = adapterOf()
    const load = vi.spyOn(adapter, 'getSubjectRoles')
    const engine = new IamEngine({ adapter, mode: 'production' })

    const err = await engine.permissions('u1', checks(1025)).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_ENGINE_BATCH_TOO_LARGE')).toBe(true)
    expect(metaOf(err as IamError<'IAM_ENGINE_BATCH_TOO_LARGE'>, 'IAM_ENGINE_BATCH_TOO_LARGE')).toEqual({
      count: 1025,
      limit: 1024,
    })
    expect(load).not.toHaveBeenCalled()

    expect(Object.keys(await engine.permissions('u1', checks(1024)))).toHaveLength(1024)
  })

  it('an empty one during an outage answers nothing and still reports the outage', async () => {
    const adapter = adapterOf()
    vi.spyOn(adapter, 'getSubjectRoles').mockRejectedValue(new Error('store down'))
    const errors: string[] = []
    const onError = (err: Error): void => void errors.push(err.message)
    const engine = new IamEngine({ adapter, hooks: { onError }, mode: 'production' })
    expect(await engine.permissions('u1', [])).toEqual({})
    expect(errors).toEqual(['store down'])
  })
})

describe('something thrown that is not an Error', () => {
  /** Runs one call of each kind against an engine whose `part` throws a bare string. */
  async function answers(part: 'the adapter' | 'a hook') {
    const adapter = adapterOf()
    if (part === 'the adapter') vi.spyOn(adapter, 'getSubjectRoles').mockRejectedValue('bare text')
    const errors: unknown[] = []
    const engine = new IamEngine({
      adapter,
      hooks: {
        ...(part === 'a hook' && {
          beforeEvaluate: () => {
            throw 'bare text'
          },
        }),
        onError: (err) => void errors.push(err),
      },
      mode: 'production',
    })
    const verdicts = [
      await engine.can('u1', 'read', POST),
      await engine.check('u1', 'read', POST),
      (await engine.permissions('u1', [{ action: 'read', resource: 'post' }]))['read:post'],
    ]
    return { errors, verdicts }
  }

  it.each(['the adapter', 'a hook'] as const)('from %s: denied, and onError still gets an Error', async (part) => {
    const { errors, verdicts } = await answers(part)
    expect(verdicts).toEqual([false, false, false])
    expect(errors).toHaveLength(3)
    for (const err of errors) {
      expect(err).toBeInstanceOf(Error)
      expect(err).toMatchObject({ message: 'bare text' })
    }
  })
})

describe('an invalidator whose status cannot be read', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  const BROKEN: [name: string, status: unknown][] = [
    ['is not a function', 'subscribed'],
    [
      'throws',
      () => {
        throw new Error('no status')
      },
    ],
    ['answers nothing', () => null],
    ['answers something else', () => ({ connected: true })],
    ['answers a word for a boolean', () => ({ subscribed: 'yes' })],
  ]

  it.each(BROKEN)('one that %s is left out of the health report, and said once', async (_name, status) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const invalidator = {
      publish: () => {},
      status,
      subscribe: () => () => {},
    } as unknown as IamEngineTypes.IInvalidator
    const engine = new IamEngine({ adapter: adapterOf(), invalidator, mode: 'production' })
    for (let i = 0; i < 2; i++) {
      const health = await engine.healthCheck()
      expect(health.ok).toBe(true)
      expect(health.invalidator).toBeUndefined()
    }
    expect(warn.mock.calls.filter(([text]) => String(text).includes('`status`'))).toHaveLength(1)
  })

  it('CONTROL: one that says it is not subscribed is reported, without a warning', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const invalidator = { publish: () => {}, status: () => ({ subscribed: false }), subscribe: () => () => {} }
    const engine = new IamEngine({ adapter: adapterOf(), invalidator, mode: 'production' })
    expect((await engine.healthCheck()).invalidator).toEqual({ subscribed: false })
    expect(warn).not.toHaveBeenCalled()
  })
})
