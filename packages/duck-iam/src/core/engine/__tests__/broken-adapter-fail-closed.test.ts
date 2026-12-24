import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { mulberry32 } from '../../../test/mulberry32'
import type { AccessControl, IamAdapter } from '../../types'
import { IamEngine } from '../engine'

// A store that throws, or answers with something that is not what it promised, may cost an allow. It may never
// buy one: every answer under a broken read must also be an answer the healthy store gives.

const pick = <T>(rng: () => number, xs: readonly T[]): T => xs[Math.floor(rng() * xs.length)] as T

const SEEDS = [1, 2, 3]
const TRIALS = 120
const SUBJECTS = ['u1', 'u2']
const ACTIONS = ['read', 'write']
const RESOURCES = ['post', 'comment']
const SCOPES: (string | undefined)[] = [undefined, 'org-1', 'org-1.team-2']
const METHODS = [
  'getSubjectRoles',
  'getSubjectAttributes',
  'getSubjectScopedRoles',
  'listRoles',
  'listPolicies',
  'getSubjectGrantBoundary',
] as const
const BREAKAGES = ['throw', 'null', 'undefined', 'string', 'object', 'number'] as const

function brokenValue(kind: (typeof BREAKAGES)[number]): unknown {
  if (kind === 'null') return null
  if (kind === 'undefined') return undefined
  if (kind === 'string') return 'admin'
  if (kind === 'object') return { admin: true }
  return 7
}

function policy(id: string, effect: AccessControl.Effect, action: string, resource: string): AccessControl.IPolicy {
  return {
    algorithm: 'deny-overrides',
    description: '',
    id,
    name: id,
    rules: [
      {
        actions: [action],
        conditions: { all: [{ field: 'subject.attributes.tier', operator: 'eq', value: 'gold' }] },
        effect,
        id: `${id}-r1`,
        priority: 10,
        resources: [resource],
      },
    ],
    version: 1,
  }
}

const engineOn = (a: IamAdapter.IAdapter) =>
  new IamEngine({ adapter: a, cacheTTL: 600, mode: 'production', scopeMode: 'hierarchical' })

async function seedStore(): Promise<IamMemoryAdapter> {
  const adapter = new IamMemoryAdapter()
  const seed = engineOn(adapter)
  await seed.admin.saveRole({
    description: '',
    id: 'viewer',
    inherits: [],
    name: 'viewer',
    permissions: [{ action: 'read', resource: 'post' }],
  })
  await seed.admin.saveRole({
    description: '',
    id: 'editor',
    inherits: ['viewer'],
    name: 'editor',
    permissions: [{ action: 'write', resource: 'comment' }],
    scope: 'org-1',
  })
  await seed.admin.savePolicy(policy('p1', 'allow', 'read', 'comment'))
  await seed.admin.setAttributes('u1', { tier: 'gold' })
  await seed.admin.assignRole('u1', 'viewer')
  await seed.admin.assignRole('u2', 'editor', 'org-1')
  return adapter
}

interface IRun {
  escalations: string[]
  healthyAllows: number
}

async function underFailure(seed: number, liar: boolean): Promise<IRun> {
  const rng = mulberry32(seed)
  const adapter = await seedStore()
  const truth = new Map<string, boolean>()
  const healthy = engineOn(adapter)
  for (const s of SUBJECTS)
    for (const action of ACTIONS)
      for (const resource of RESOURCES)
        for (const scope of SCOPES) {
          const key = `${s}/${action}/${resource}/${scope}`
          truth.set(key, await healthy.can(s, action, { attributes: {}, type: resource }, undefined, scope))
        }

  const out: IRun = { escalations: [], healthyAllows: [...truth.values()].filter(Boolean).length }
  for (let i = 0; i < TRIALS && out.escalations.length === 0; i++) {
    const method = pick(rng, METHODS)
    const kind = pick(rng, BREAKAGES)
    const broken = new Proxy(adapter, {
      get(target, prop, receiver) {
        if (prop !== method) return Reflect.get(target, prop, receiver)
        // The control: a store that answers plausibly but wrongly, which must register as an escalation.
        if (liar && prop === 'getSubjectRoles') return async () => ['editor']
        if (kind === 'throw') {
          return async () => {
            throw new Error(`[test] ${String(prop)} is down`)
          }
        }
        return async () => brokenValue(kind)
      },
    })
    const engine = engineOn(broken)
    for (const s of SUBJECTS)
      for (const action of ACTIONS)
        for (const resource of RESOURCES)
          for (const scope of SCOPES) {
            const key = `${s}/${action}/${resource}/${scope}`
            let answer: boolean
            try {
              answer = await engine.can(s, action, { attributes: {}, type: resource }, undefined, scope)
            } catch (err) {
              out.escalations.push(`i=${i} ${method}/${kind} ${key} threw instead of denying: ${String(err)}`)
              continue
            }
            if (answer && truth.get(key) === false) {
              out.escalations.push(`i=${i} ${method}/${kind} ${key} broken=true healthy=false`)
            }
          }
  }
  return out
}

describe('a broken store read', () => {
  it.each(SEEDS)('never turns a deny into an allow, and never throws out (seed %i)', async (seed) => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const run = await underFailure(seed, false)
    expect(run.escalations.slice(0, 3)).toEqual([])
    expect(run.healthyAllows, 'the healthy store allowed nothing, so no escalation was reachable').toBeGreaterThan(0)
  })

  it('the comparison reports a store that answers with roles the subject does not hold', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const run = await underFailure(1, true)
    expect(run.escalations.length, 'an over-granting store went unnoticed').toBeGreaterThan(0)
  })

  it('cannot drop the deny that is the only thing stopping a role grant', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const adapter = new IamMemoryAdapter()
    const seed = engineOn(adapter)
    await seed.admin.saveRole({
      description: '',
      id: 'viewer',
      inherits: [],
      name: 'viewer',
      permissions: [{ action: 'read', resource: 'post' }],
    })
    await seed.admin.assignRole('u1', 'viewer')
    expect(await engineOn(adapter).can('u1', 'read', { attributes: {}, type: 'post' })).toBe(true)

    await seed.admin.savePolicy({
      algorithm: 'deny-overrides',
      description: '',
      id: 'p-deny',
      name: 'p-deny',
      rules: [
        {
          actions: ['read'],
          conditions: { all: [{ field: 'action', operator: 'eq', value: 'read' }] },
          effect: 'deny',
          id: 'r1',
          priority: 100,
          resources: ['post'],
        },
      ],
      version: 1,
    })
    expect(await engineOn(adapter).can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)

    const malformed: [string, () => unknown][] = [
      [
        'throws',
        () => {
          throw new Error('[test] listPolicies is down')
        },
      ],
      ['null', () => null],
      ['undefined', () => undefined],
      ['a string', () => 'policies'],
      ['a number', () => 7],
      ['a plain object', () => ({})],
      ['junk rows', () => [null, 'x', 7]],
      ['a policy with no rules', () => [{ algorithm: 'deny-overrides', id: 'p-deny', name: 'p-deny' }]],
    ]
    const answers: string[] = []
    for (const [name, value] of malformed) {
      const broken = new Proxy(adapter, {
        get(target, prop, receiver) {
          if (prop !== 'listPolicies') return Reflect.get(target, prop, receiver)
          return async () => value()
        },
      })
      try {
        answers.push(`${name} -> ${await engineOn(broken).can('u1', 'read', { attributes: {}, type: 'post' })}`)
      } catch (err) {
        answers.push(`${name} -> threw ${err instanceof Error ? err.message : String(err)}`)
      }
    }
    expect(answers.filter((a) => a.endsWith('-> true'))).toEqual([])

    // An empty list is the one answer that is indistinguishable from a store that genuinely holds no policies, so
    // the engine cannot refuse it. Keeping the deny is the adapter's job (see the file adapter's `_rootField`).
    const empty = new Proxy(adapter, {
      get(target, prop, receiver) {
        if (prop !== 'listPolicies') return Reflect.get(target, prop, receiver)
        return async () => []
      },
    })
    expect(await engineOn(empty).can('u1', 'read', { attributes: {}, type: 'post' })).toBe(true)
  })
})

// SECURITY: an answer of the wrong shape was read as "nothing there". A deny that reads what went missing stopped
// applying, and the subject was cached so, for up to `cacheTTL`. No shipped adapter answers these: a custom one does.
describe('an answer of the wrong shape from a custom adapter is refused, and the check denies', () => {
  const post = { attributes: {}, type: 'post' }
  const member: AccessControl.IRole = {
    id: 'member',
    name: 'member',
    permissions: [{ action: 'read', resource: 'post' }],
  }
  const banned: AccessControl.IRole = { id: 'banned', name: 'banned', permissions: [] }
  const deny = (id: string, targets: AccessControl.IPolicy['targets'], field?: string): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id,
    name: id,
    rules: [
      {
        actions: ['*'],
        conditions: field === undefined ? { all: [] } : { all: [{ field, operator: 'eq', value: true }] },
        effect: 'deny',
        id: `${id}-r`,
        priority: 1,
        resources: ['*'],
      },
      // Under the default combine a policy that applies must allow, so it allows what it does not deny.
      { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: `${id}-a`, priority: 0, resources: ['*'] },
    ],
    ...(targets === undefined ? {} : { targets }),
  })

  /** An engine on a memory store where `method` answers `answer`, and what `onError` got. */
  function engineAnswering(
    method: keyof IamAdapter.IAdapter,
    answer: () => unknown,
    policies: AccessControl.IPolicy[],
  ) {
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['member'] }, policies, roles: [member, banned] })
    const errors: string[] = []
    const broken = new Proxy(adapter, {
      get(target, prop, receiver) {
        if (prop !== method) return Reflect.get(target, prop, receiver)
        return async () => answer()
      },
    })
    const engine = new IamEngine({
      adapter: broken,
      cacheTTL: 600,
      hooks: { onError: (err) => void errors.push((err as { code?: string }).code ?? err.message) },
    })
    return { engine, errors }
  }

  it.each([
    ['null', () => null],
    ['undefined', () => undefined],
    ['JSON text', () => '{"suspended":true}'],
    ['a list', () => [['suspended', true]]],
    ['a number', () => 42],
    ['a Map', () => new Map([['suspended', true]])],
    ['a Set', () => new Set(['suspended'])],
  ])('subject attributes that are %s', async (_name, answer) => {
    const { engine, errors } = engineAnswering('getSubjectAttributes', answer, [
      deny('suspended', undefined, 'subject.attributes.suspended'),
    ])
    expect(await engine.can('u1', 'read', post)).toBe(false)
    expect(await engine.permissions('u1', [{ action: 'read', resource: 'post' }])).toEqual({ 'read:post': false })
    expect(errors[0]).toBe('IAM_VALIDATION_FAILED')
  })

  it('subject attributes made of a class are still read, its getters included', async () => {
    class Profile {
      get suspended(): boolean {
        return true
      }
    }
    const suspended = deny('suspended', undefined, 'subject.attributes.suspended')
    expect(
      await engineAnswering('getSubjectAttributes', () => new Profile(), [suspended]).engine.can('u1', 'read', post),
    ).toBe(false)
    expect(await engineAnswering('getSubjectAttributes', () => ({}), [suspended]).engine.can('u1', 'read', post)).toBe(
      true,
    )
  })

  it.each([
    ['null', () => null],
    ['undefined', () => undefined],
    ['an object', () => ({ role: 'banned', scope: 'org-1' })],
    ['a row with no scope', () => [{ role: 'banned' }]],
    ['a row whose scope is null', () => [{ role: 'banned', scope: null }]],
    ['a row whose scope column is misspelt', () => [{ role: 'banned', scope_id: 'org-1' }]],
    ['a row whose scope is no text', () => [{ role: 'banned', scope: 7 }]],
    ['a row that is no object', () => ['banned']],
  ])('scoped roles that are %s', async (_name, answer) => {
    const ban = deny('ban', { roles: ['banned'] })
    const { engine, errors } = engineAnswering('getSubjectScopedRoles', answer, [ban])
    expect(await engine.can('u1', 'read', post, undefined, 'org-1')).toBe(false)
    expect(await engine.can('u1', 'read', post)).toBe(false)
    expect(errors[0]).toBe('IAM_VALIDATION_FAILED')
  })

  it('scoped roles an older store kept at an empty scope are still read, and held nowhere', async () => {
    const ban = deny('ban', { roles: ['banned'] })
    const { engine, errors } = engineAnswering('getSubjectScopedRoles', () => [{ role: 'banned', scope: '' }], [ban])
    expect(await engine.can('u1', 'read', post, undefined, 'org-1')).toBe(true)
    expect(errors).toEqual([])
    const healthy = engineAnswering('getSubjectScopedRoles', () => [{ role: 'banned', scope: 'org-1' }], [ban])
    expect(await healthy.engine.can('u1', 'read', post, undefined, 'org-1')).toBe(false)
  })

  it.each(['listPolicies', 'listRoles'] as const)('%s answering text is refused, as no list', async (method) => {
    const { engine, errors } = engineAnswering(method, () => '', [])
    vi.spyOn(console, 'error').mockImplementation(() => {})
    expect(await engine.can('u1', 'read', post)).toBe(false)
    expect(errors[0]).toBe('IAM_VALIDATION_FAILED')
  })

  // The rows are refused before they are cached, so a check reads the store again, and one that answers right again is
  // honoured at once, not after `cacheTTL`.
  it.each([
    ['listPolicies', (good: unknown[]) => [...good, null]],
    ['listRoles', (good: unknown[]) => [...good, ...good]],
  ] as const)('%s answering rows the checks refuse is not cached', async (method, odd) => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['member'] }, policies: [], roles: [member] })
    let broken = true
    const flaky = new Proxy(adapter, {
      get(target, prop, receiver) {
        const real = Reflect.get(target, prop, receiver)
        if (prop !== method) return real
        return async (...args: unknown[]) => {
          const good = (await real.apply(target, args)) as unknown[]
          return broken ? odd(good) : good
        }
      },
    })
    const engine = new IamEngine({ adapter: flaky, cacheTTL: 600 })
    expect(await engine.can('u1', 'read', post)).toBe(false)
    broken = false
    expect(await engine.can('u1', 'read', post)).toBe(true)
  })
})

// A role list the checks refuse is not cached, so the next read can answer another. One check must never close its
// subject over the refused list and evaluate the next one: a subject closed without an `inherits` edge misses the deny
// on the role the edge leads to.
describe('a refused role list decides nothing', () => {
  const post = { attributes: {}, type: 'post' }
  const staff: AccessControl.IRole = {
    id: 'staff',
    inherits: ['suspended'],
    name: 'staff',
    permissions: [{ action: 'read', resource: 'post' }],
  }
  const suspended: AccessControl.IRole = { id: 'suspended', name: 'suspended', permissions: [] }
  const ban: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'ban',
    name: 'ban',
    rules: [
      { actions: ['*'], conditions: { all: [] }, effect: 'deny', id: 'ban-r', priority: 1, resources: ['*'] },
      { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'ban-a', priority: 0, resources: ['*'] },
    ],
    targets: { roles: ['suspended'] },
  }

  /** A store whose first `listRoles()` holds `staff` twice, the last copy without its edge; then the right list. */
  function flakyStore() {
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['staff'] }, policies: [ban], roles: [staff, suspended] })
    let reads = 0
    const flaky = new Proxy(adapter, {
      get(target, prop, receiver) {
        const real = Reflect.get(target, prop, receiver)
        if (prop !== 'listRoles') return real
        return async (...args: unknown[]) => {
          const good = (await real.apply(target, args)) as AccessControl.IRole[]
          return reads++ === 0 ? [...good, { ...staff, inherits: [] }] : good
        }
      },
    })
    return flaky
  }

  it.each([
    ['production', {}],
    ['development', { mode: 'development' as const }],
  ])('%s: can() denies a subject closed over it, and no later check reads that subject', async (_mode, config) => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const engine = new IamEngine({ adapter: flakyStore(), cacheTTL: 600, ...config })
    expect(await engine.getEffectiveRoles('u1').catch(() => 'refused')).toBe('refused')
    const first = await engine.can('u1', 'read', post)
    expect(await engine.can('u1', 'read', post)).toBe(false)
    expect(first).toBe(false)
  })

  it('authorize() with a hook denies a subject closed over it', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const engine = new IamEngine({ adapter: flakyStore(), cacheTTL: 600, hooks: { beforeEvaluate: (req) => req } })
    const decision = await engine.authorize({
      action: 'read',
      resource: post,
      subject: { attributes: {}, id: 'u1', roles: ['staff'] },
    })
    expect(typeof decision === 'boolean' ? decision : decision.allowed).toBe(false)
  })
})

// A grant is read once. A class whose `role` and `scope` are getters on its prototype is read through them, as the
// check reads it, and its values are what the engine holds, not what a copy of its own fields would hold.
describe('a scoped grant made of a class', () => {
  class Grant {
    #reads = 0
    get role(): string {
      return 'banned'
    }
    get scope(): string {
      // A second read answers another scope: the engine must hold the one it checked.
      return this.#reads++ === 0 ? 'org-1' : 'org-2'
    }
  }

  it('is held at the scope its getter gave, and its deny applies there', async () => {
    const member: AccessControl.IRole = {
      id: 'member',
      name: 'member',
      permissions: [{ action: 'read', resource: 'post' }],
    }
    const banned: AccessControl.IRole = { id: 'banned', name: 'banned', permissions: [] }
    const ban: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'ban',
      name: 'ban',
      rules: [
        { actions: ['*'], conditions: { all: [] }, effect: 'deny', id: 'ban-r', priority: 1, resources: ['*'] },
        { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'ban-a', priority: 0, resources: ['*'] },
      ],
      targets: { roles: ['banned'] },
    }
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['member'] }, policies: [ban], roles: [member, banned] })
    vi.spyOn(adapter, 'getSubjectScopedRoles').mockImplementation(async () => [new Grant()] as never)
    const engine = new IamEngine({ adapter, cacheTTL: 600 })
    expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' }, undefined, 'org-1')).toBe(false)
    expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' }, undefined, 'org-2')).toBe(true)
    expect(await engine.getEffectiveRoles('u1', 'org-1')).toEqual(['member', 'banned'])
  })
})
