import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IAM_RESERVED_REFUSAL } from '../../../shared/reserved'
import { definePolicy } from '../../builder/policy'
import { defineRule } from '../../builder/rule'
import { hasIamErrorCode } from '../../errors'
import type { AccessControl, IamPrimitives, IamRequest } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

function throwsInvalidatorShape(fn: () => unknown): boolean {
  try {
    fn()
    return false
  } catch (err) {
    return hasIamErrorCode(err, 'IAM_ENGINE_INVALIDATOR_SHAPE_INVALID')
  }
}

// `afterEvaluate` and `onDeny` fire in both modes. The compiled table erases policy identity, so production passes a
// verdict-only `IDecision` with no `policy`.

type Action = 'read' | 'delete'
type ResourceType = 'post'
type RoleId = 'viewer'

const viewer: AccessControl.IRole<Action, ResourceType, RoleId> = {
  id: 'viewer',
  name: 'Viewer',
  permissions: [{ action: 'read', resource: 'post' }],
}

function adapter() {
  return new IamMemoryAdapter<Action, ResourceType, RoleId>({
    assignments: { u1: ['viewer'] },
    roles: [viewer],
  })
}

describe('afterEvaluate / onDeny fire in production too', () => {
  it('afterEvaluate fires on an allow', async () => {
    const seen: AccessControl.IDecision[] = []
    const engine = new IamEngine<Action, ResourceType, RoleId>({
      adapter: adapter(),
      hooks: { afterEvaluate: (_req, d) => void seen.push(d) },
      mode: 'production',
    })

    expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(true)
    expect(seen).toHaveLength(1)
    expect(seen[0]).toMatchObject({ allowed: true, effect: 'allow' })
  })

  it('onDeny fires on a deny, and afterEvaluate sees the same decision', async () => {
    const seen: AccessControl.IDecision[] = []
    const denied: AccessControl.IDecision[] = []
    const engine = new IamEngine<Action, ResourceType, RoleId>({
      adapter: adapter(),
      hooks: { afterEvaluate: (_req, d) => void seen.push(d), onDeny: (_req, d) => void denied.push(d) },
      mode: 'production',
    })

    expect(await engine.can('u1', 'delete', { attributes: {}, type: 'post' })).toBe(false)
    expect(denied).toHaveLength(1)
    expect(denied[0]).toMatchObject({ allowed: false, effect: 'deny' })
    expect(seen[0]).toBe(denied[0])
  })

  it('onDeny does not fire on an allow', async () => {
    const onDeny = vi.fn()
    const engine = new IamEngine<Action, ResourceType, RoleId>({
      adapter: adapter(),
      hooks: { onDeny },
      mode: 'production',
    })

    await engine.can('u1', 'read', { attributes: {}, type: 'post' })
    expect(onDeny).not.toHaveBeenCalled()
  })

  it('the production decision is verdict-only, and says so rather than claiming a policy', async () => {
    let decision: AccessControl.IDecision | undefined
    const engine = new IamEngine<Action, ResourceType, RoleId>({
      adapter: adapter(),
      hooks: { afterEvaluate: (_req, d) => void (decision = d) },
      mode: 'production',
    })

    await engine.can('u1', 'read', { attributes: {}, type: 'post' })

    expect(decision?.reason).toMatch(/production mode/)
    expect(decision?.policy).toBeUndefined()
    expect(decision?.rule).toBeUndefined()
    expect(decision?.duration).toBeGreaterThanOrEqual(0)
    expect(decision?.timestamp).toBeGreaterThan(0)
  })

  it('development still hands over the full decision, with a real reason', async () => {
    let decision: AccessControl.IDecision | undefined
    const engine = new IamEngine<Action, ResourceType, RoleId, string, 'development'>({
      adapter: adapter(),
      hooks: { afterEvaluate: (_req, d) => void (decision = d) },
      mode: 'development',
    })

    await engine.can('u1', 'read', { attributes: {}, type: 'post' })

    expect(decision?.allowed).toBe(true)
    expect(decision?.reason).not.toMatch(/production mode/)
  })

  it('a throwing hook cannot rewrite the production verdict', async () => {
    const consoleErr = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const engine = new IamEngine<Action, ResourceType, RoleId>({
        adapter: adapter(),
        hooks: {
          afterEvaluate: () => {
            throw new Error('audit-down')
          },
        },
        mode: 'production',
      })

      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(true)
      expect(consoleErr).toHaveBeenCalled()
    } finally {
      consoleErr.mockRestore()
    }
  })
})

describe('permissions() fires afterEvaluate / onDeny in production too', () => {
  const checks = [
    { action: 'delete', resource: 'post' },
    { action: 'read', resource: 'post' },
  ] as const
  const hooksInto = (into: unknown[]): IamEngineTypes.IHooks<Action, ResourceType> => ({
    afterEvaluate: (req, { duration: _duration, timestamp: _timestamp, ...d }) =>
      void into.push({ action: req.action, ...d }),
    onDeny: (req) => void into.push({ denied: req.action }),
  })

  it.each(['production', 'development'] as const)(
    '%s: fires per check, with the decisions the single checks get',
    async (mode) => {
      const single: unknown[] = []
      const batch: unknown[] = []
      const engineInto = (into: unknown[]) =>
        new IamEngine<Action, ResourceType, RoleId, string, typeof mode>({
          adapter: adapter(),
          hooks: hooksInto(into),
          mode,
        })
      const one = engineInto(single)
      // The token an unreadable method maps to, which is refused before any policy and says so.
      const refused = IAM_RESERVED_REFUSAL as Action

      for (const action of ['delete', 'read', refused] as const)
        await one.can('u1', action, { attributes: {}, type: 'post' })
      const map = await engineInto(batch).permissions('u1', [...checks, { action: refused, resource: 'post' }])

      expect(map).toEqual({ 'delete:post': false, 'read:post': true, 'unknown:post': false })
      expect(single).toHaveLength(5)
      expect(single).toContainEqual(expect.objectContaining({ action: refused, failure: 'input' }))
      expect(batch).toEqual(single)
    },
  )

  it('hands over a verdict-only decision timed from the check', async () => {
    const decisions: AccessControl.IDecision[] = []
    const engine = new IamEngine<Action, ResourceType, RoleId>({
      adapter: adapter(),
      hooks: { afterEvaluate: (_req, d) => void decisions.push(d) },
    })
    const before = performance.now()
    await engine.permissions('u1', checks)
    const elapsed = performance.now() - before

    expect(decisions).toHaveLength(2)
    for (const d of decisions) {
      expect(d.reason).toMatch(/production mode/)
      expect(d.policy).toBeUndefined()
      expect(d.duration).toBeGreaterThanOrEqual(0)
      expect(d.duration).toBeLessThanOrEqual(elapsed)
    }
  })

  it('times its metrics from the check too, with no other hook set', async () => {
    const durations: number[] = []
    const engine = new IamEngine<Action, ResourceType, RoleId>({
      adapter: adapter(),
      hooks: { onMetrics: (e) => void durations.push(e.durationMs) },
    })
    const before = performance.now()
    await engine.permissions('u1', checks)
    const elapsed = performance.now() - before

    expect(durations).toHaveLength(2)
    for (const ms of durations) {
      expect(ms).toBeGreaterThanOrEqual(0)
      expect(ms).toBeLessThanOrEqual(elapsed)
    }
  })

  it('telemetry: false does not silence them', async () => {
    const seen: boolean[] = []
    const engine = new IamEngine<Action, ResourceType, RoleId>({
      adapter: adapter(),
      hooks: { afterEvaluate: (_req, d) => void seen.push(d.allowed) },
    })
    await engine.permissions('u1', checks, undefined, { telemetry: false })
    expect(seen).toEqual([false, true])
  })
})

describe('what the console says about hooks', () => {
  type HookName = 'afterEvaluate' | 'onDeny' | 'onError' | 'onMetrics'
  type Engine = IamEngine<Action, ResourceType, RoleId>
  const POST = { attributes: {}, type: 'post' } as const
  const OBSERVERS: HookName[] = ['afterEvaluate', 'onDeny', 'onMetrics']
  const broken = () => {
    throw new Error('broken')
  }

  /** Each way to a deny: what is broken, and the hooks called, in order. */
  const DENIALS: [
    name: string,
    fault: 'nothing' | 'store' | 'beforeEvaluate',
    HookName[],
    (e: Engine) => Promise<unknown>,
  ][] = [
    ['a check', 'nothing', OBSERVERS, (e) => e.can('u1', 'delete', POST)],
    ['a check without a subject id', 'nothing', OBSERVERS, (e) => e.can('', 'read', POST)],
    ['a check whose subject cannot be loaded', 'store', ['onError', ...OBSERVERS], (e) => e.can('u1', 'read', POST)],
    ['a check that cannot be evaluated', 'beforeEvaluate', ['onError', 'onMetrics'], (e) => e.can('u1', 'read', POST)],
    ['a batch', 'nothing', OBSERVERS, (e) => e.permissions('u1', [{ action: 'delete', resource: 'post' }])],
    [
      'a batch whose subject cannot be loaded',
      'store',
      ['onError', ...OBSERVERS],
      (e) => e.permissions('u1', [{ action: 'read', resource: 'post' }]),
    ],
    [
      'a batch that cannot be evaluated',
      'beforeEvaluate',
      ['onError', ...OBSERVERS],
      (e) => e.permissions('u1', [{ action: 'read', resource: 'post' }]),
    ],
  ]

  /** What the console prints for one call when every hook in `names` throws. */
  async function printed(
    names: HookName[],
    fault: 'nothing' | 'store' | 'beforeEvaluate',
    ask: (e: Engine) => Promise<unknown>,
  ): Promise<unknown[]> {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const store = adapter()
      if (fault === 'store') store.getSubjectRoles = async () => broken()
      const hooks = Object.fromEntries(names.map((name) => [name, broken]))
      if (fault === 'beforeEvaluate') hooks.beforeEvaluate = broken
      await ask(new IamEngine<Action, ResourceType, RoleId>({ adapter: store, hooks, mode: 'production' }))
      return error.mock.calls.map(([text]) => text)
    } finally {
      error.mockRestore()
    }
  }

  it.each(DENIALS)('%s: every hook that throws is named', async (_name, fault, called, ask) => {
    expect(await printed(['afterEvaluate', 'onDeny', 'onError', 'onMetrics'], fault, ask)).toEqual(
      called.map((name) => `[@gentleduck/iam:engine] ${name} hook threw - swallowed to preserve decision`),
    )
  })

  it.each(DENIALS)('%s: a hook that is not set is not missed', async (_name, fault, called, ask) => {
    expect(await printed([], fault, ask)).toEqual([])
    for (const only of called) expect(await printed([only], fault, ask)).toHaveLength(1)
  })
})

describe('configuration defaults', () => {
  /** The private fields the engine records its own configuration in. */
  function config(engine: unknown): { _mode: string; _maxConcurrentSubjectLoads: number } {
    if (engine === null || typeof engine !== 'object') throw new TypeError('not an engine')
    if (!('_mode' in engine) || !('_maxConcurrentSubjectLoads' in engine)) throw new TypeError('not an engine')
    const mode = engine._mode
    const max = engine._maxConcurrentSubjectLoads
    if (typeof mode !== 'string' || typeof max !== 'number') throw new TypeError('not an engine')
    return { _maxConcurrentSubjectLoads: max, _mode: mode }
  }

  it("mode defaults to 'production', so an unconfigured engine is the fast one", () => {
    expect(config(new IamEngine({ adapter: new IamMemoryAdapter() }))._mode).toBe('production')
  })

  it('an explicit mode still wins', () => {
    expect(config(new IamEngine({ adapter: new IamMemoryAdapter(), mode: 'development' }))._mode).toBe('development')
  })

  it('maxConcurrentSubjectLoads defaults to a real bound rather than unbounded', () => {
    expect(config(new IamEngine({ adapter: new IamMemoryAdapter() }))._maxConcurrentSubjectLoads).toBe(512)
  })

  it('0 still means unbounded, for callers who want the old behaviour back', () => {
    const engine = new IamEngine({ adapter: new IamMemoryAdapter(), maxConcurrentSubjectLoads: 0 })
    expect(config(engine)._maxConcurrentSubjectLoads).toBe(0)
  })
})

describe('setInvalidator attaches after construction', () => {
  /** Minimal in-process invalidator: publish fans out to every subscriber. */
  function bus() {
    const handlers = new Set<(e: IamEngineTypes.IInvalidateEvent) => void>()
    return {
      handlers,
      invalidator: {
        publish: (event: IamEngineTypes.IInvalidateEvent) => {
          for (const h of handlers) h(event)
        },
        subscribe: (handler: (e: IamEngineTypes.IInvalidateEvent) => void) => {
          handlers.add(handler)
          return () => void handlers.delete(handler)
        },
      },
    }
  }

  it('an engine built without one still subscribes when given one later', () => {
    const { handlers, invalidator } = bus()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter() })
    expect(handlers.size).toBe(0)

    engine.setInvalidator(invalidator)
    expect(handlers.size).toBe(1)
  })

  it('a remote roles event reaching the new subscription clears the role cache', async () => {
    const { invalidator } = bus()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter(), cacheTTL: 60_000 })
    engine.setInvalidator(invalidator)

    await engine.admin.saveRole({ id: 'reader', name: 'Reader', permissions: [] })
    await engine.getEffectiveRoles('u1')
    const before = engine.stats.get().roles.misses

    invalidator.publish({ kind: 'roles' })
    await engine.getEffectiveRoles('u1')

    expect(engine.stats.get().roles.misses).toBeGreaterThan(before)
  })

  it('replacing one detaches the old subscription first', () => {
    const first = bus()
    const second = bus()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter(), invalidator: first.invalidator })
    expect(first.handlers.size).toBe(1)

    engine.setInvalidator(second.invalidator)

    expect(first.handlers.size).toBe(0)
    expect(second.handlers.size).toBe(1)
  })

  it('null detaches without attaching anything', () => {
    const { handlers, invalidator } = bus()
    const engine = new IamEngine({ adapter: new IamMemoryAdapter(), invalidator })

    engine.setInvalidator(null)

    expect(handlers.size).toBe(0)
  })

  it('rejects a malformed invalidator instead of silently never invalidating', () => {
    const engine = new IamEngine({ adapter: new IamMemoryAdapter() })

    // Only JS or config-driven callers reach this runtime guard; without it a missing `subscribe` loses invalidations.
    expect(throwsInvalidatorShape(() => engine.setInvalidator(JSON.parse('{"publish":1}')))).toBe(true)
    expect(throwsInvalidatorShape(() => engine.setInvalidator(JSON.parse('{"publish":1,"subscribe":2}')))).toBe(true)
    expect(throwsInvalidatorShape(() => engine.setInvalidator(JSON.parse('"not-an-object"')))).toBe(true)
  })
})

// SECURITY: the engine caches a person's subject for `cacheTTL`, and the hooks get the request that holds it. What a
// hook writes there must stay with the check it ran for: a role it adds would otherwise be held on every later check,
// and one it drops would stay dropped.
describe('a hook that writes to the request changes that check alone', () => {
  const people = () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>({
      assignments: { u1: ['viewer'] },
      policies: [
        definePolicy<string, string>('paid')
          .name('Paid features')
          .addRule(
            defineRule<string, string>('reports')
              .allow()
              .on('read')
              .of('report')
              .when((w) => w.eq('subject.attributes.plan', 'pro'))
              .build(),
          )
          .addRule(
            defineRule<string, string>('invoices')
              .allow()
              .on('read')
              .of('invoice')
              .when((w) => w.contains('subject.attributes.org.teams', 'billing'))
              .build(),
          )
          .build(),
      ],
      roles: [
        { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
        { id: 'admin', name: 'Admin', permissions: [{ action: 'delete', resource: 'post' }] },
      ],
    })
    // The seed refuses a nested bag, as setSubjectAttributes does, so the store answers one here. A one-level copy
    // that shares `org`, as the memory adapter's own read gives.
    const bag = { org: { teams: ['support'] }, plan: 'free' } as unknown as IamPrimitives.Attributes
    adapter.getSubjectAttributes = async (id) => (id === 'u1' ? { ...bag } : {})
    return adapter
  }
  const engineWith = (hooks: IamEngineTypes.IHooks, mode: AccessControl.Mode = 'production') =>
    new IamEngine<string, string, string, string, AccessControl.Mode>({
      adapter: people(),
      cacheTTL: 3600,
      hooks,
      mode,
    })
  // The types mark the subject read-only, so a hook in TypeScript needs a cast to write to it. In JavaScript it needs none.
  const rolesOf = (req: { subject: { roles: readonly string[] } }) => req.subject.roles as string[]
  const post = (id: string) => ({ attributes: {}, id, type: 'post' })

  it.each([['production'], ['development']] as const)(
    'a role beforeEvaluate adds in place is not held on the next check (%s)',
    async (mode) => {
      const engine = engineWith(
        {
          beforeEvaluate: (req) => {
            if (req.resource.id === 'mine') rolesOf(req).push('admin')
            return req
          },
        },
        mode,
      )
      expect(await engine.can('u1', 'delete', post('mine'))).toBe(true)
      expect(await engine.can('u1', 'delete', post('other'))).toBe(false)
    },
  )

  it('a role beforeEvaluate drops in place is back on the next check', async () => {
    const engine = engineWith({
      beforeEvaluate: (req) => {
        if (req.resource.id === 'quiet') rolesOf(req).splice(rolesOf(req).indexOf('viewer'), 1)
        return req
      },
    })
    expect(await engine.can('u1', 'read', post('quiet'))).toBe(false)
    expect(await engine.can('u1', 'read', post('other'))).toBe(true)
  })

  it('an attribute beforeEvaluate sets in place, at any depth, is gone on the next check', async () => {
    const engine = engineWith({
      beforeEvaluate: (req) => {
        if (req.resource.id === 'trial') {
          ;(req.subject.attributes as Record<string, unknown>).plan = 'pro'
          ;(req.subject.attributes.org as unknown as { teams: string[] }).teams.push('billing')
        }
        return req
      },
    })
    expect(await engine.can('u1', 'read', { attributes: {}, id: 'trial', type: 'report' })).toBe(true)
    expect(await engine.can('u1', 'read', { attributes: {}, id: 'trial', type: 'invoice' })).toBe(true)
    expect(await engine.can('u1', 'read', { attributes: {}, id: 'q3', type: 'report' })).toBe(false)
    expect(await engine.can('u1', 'read', { attributes: {}, id: 'q3', type: 'invoice' })).toBe(false)
  })

  it('a role afterEvaluate adds is not held on the next check', async () => {
    const engine = engineWith({ afterEvaluate: (req) => void rolesOf(req).push('admin') })
    expect(await engine.can('u1', 'delete', post('1'))).toBe(false)
    expect(await engine.can('u1', 'delete', post('2'))).toBe(false)
  })

  it('a role onDeny adds is not held on the next check', async () => {
    const engine = engineWith({ onDeny: (req) => void rolesOf(req).push('admin') })
    expect(await engine.can('u1', 'delete', post('1'))).toBe(false)
    expect(await engine.can('u1', 'delete', post('2'))).toBe(false)
  })

  it('a role onError adds, after beforeEvaluate threw, is not held on the next check', async () => {
    const engine = engineWith({
      beforeEvaluate: (req) => {
        if (req.resource.id === 'boom') throw new Error('hook failed')
        return req
      },
      onError: (_err, req) => void rolesOf(req).push('admin'),
    })
    expect(await engine.can('u1', 'delete', post('boom'))).toBe(false)
    expect(await engine.can('u1', 'delete', post('other'))).toBe(false)
  })

  it('a role beforeEvaluate adds for one check of permissions() is not held by the others', async () => {
    const engine = engineWith({
      beforeEvaluate: (req) => {
        if (req.resource.id === 'mine') rolesOf(req).push('admin')
        return req
      },
    })
    const map = await engine.permissions('u1', [
      { action: 'delete', resource: 'post', resourceId: 'mine' },
      { action: 'delete', resource: 'post', resourceId: 'other' },
    ])
    expect(Object.values(map)).toEqual([true, false])
    expect(await engine.can('u1', 'delete', post('other'))).toBe(false)
  })

  // PERF: `onError` is wired for logging in most apps and fires only on an error. A copy made up front for it made every
  // check three to twenty times slower.
  it('a hook other than beforeEvaluate gets a copy only when it runs', async () => {
    let reads = 0
    const meta = {}
    Object.defineProperty(meta, 'probe', {
      enumerable: true,
      get: () => {
        reads++
        return 1
      },
    })
    const adapter = people()
    adapter.getSubjectAttributes = async () => ({ meta, plan: 'free' }) as unknown as IamPrimitives.Attributes
    const engine = new IamEngine<string, string, string, string, 'production'>({
      adapter,
      cacheTTL: 3600,
      hooks: { onDeny: () => undefined, onError: () => undefined },
      mode: 'production',
    })
    expect(await engine.can('u1', 'read', post('1'))).toBe(true)
    reads = 0
    expect(await engine.can('u1', 'read', post('2'))).toBe(true)
    expect(await engine.permissions('u1', [{ action: 'read', resource: 'post' }])).toEqual({ 'read:post': true })
    expect(reads).toBe(0)
    // A deny runs `onDeny`, which gets one.
    expect(await engine.can('u1', 'delete', post('3'))).toBe(false)
    expect(reads).toBe(1)
  })

  it('an attribute onDeny sets on an object without a prototype is gone on the next check', async () => {
    const adapter = people()
    const attributes = Object.assign(Object.create(null), { plan: 'free' })
    adapter.getSubjectAttributes = async () => attributes
    const engine = new IamEngine<string, string, string, string, 'production'>({
      adapter,
      cacheTTL: 3600,
      hooks: { onDeny: (req) => void ((req.subject.attributes as Record<string, unknown>).plan = 'pro') },
      mode: 'production',
    })
    expect(await engine.can('u1', 'read', { attributes: {}, type: 'report' })).toBe(false)
    expect(await engine.can('u1', 'read', { attributes: {}, type: 'report' })).toBe(false)
  })

  it('what explain() returns about the subject is a copy', async () => {
    const engine = new IamEngine<string, string, string, string, 'development'>({
      adapter: people(),
      cacheTTL: 3600,
      mode: 'development',
    })
    const trace = await engine.explain('u1', 'read', { attributes: {}, type: 'report' })
    ;(trace.subject.attributes as Record<string, unknown>).plan = 'pro'
    expect(await engine.can('u1', 'read', { attributes: {}, type: 'report' })).toBe(false)
  })
})

// SECURITY: a development decision names the rule that decided it, and that rule is the one the cached policies hold.
// The table and the interpreter read it on every check until `cacheTTL` ends, so what a hook or a caller writes to a
// decision must stay with that decision.
describe('a write to a decision changes that decision alone', () => {
  type Leaf = { field: string; operator: string; value: unknown }
  type WritableRule = { conditions: { all?: Leaf[]; none?: Leaf[] }; effect: string }
  const SECRET = { attributes: { secret: true }, id: 'd1', type: 'doc' }
  const ARCHIVED = { attributes: { status: 'archived' }, id: 'p1', type: 'post' }
  const LIVE = { attributes: { status: 'live' }, id: 'p2', type: 'post' }
  const store = () =>
    new IamMemoryAdapter<string, string, string, string>({
      assignments: { alice: ['viewer', 'member'] },
      policies: [
        {
          algorithm: 'deny-overrides',
          id: 'no-secret',
          name: 'No secret docs',
          rules: [
            {
              actions: ['read'],
              conditions: { all: [{ field: 'resource.attributes.secret', operator: 'eq', value: true }] },
              effect: 'deny',
              id: 'deny-secret',
              priority: 0,
              resources: ['doc'],
            },
          ],
        },
        {
          algorithm: 'deny-overrides',
          id: 'not-archived',
          name: 'Archived posts are read-only',
          rules: [
            {
              actions: ['update'],
              conditions: {
                none: [{ field: 'resource.attributes.status', operator: 'in', value: ['archived', 'locked'] }],
              },
              effect: 'allow',
              id: 'update-unless-archived',
              priority: 0,
              resources: ['post'],
            },
          ],
        },
      ],
      roles: [
        { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'doc' }] },
        { id: 'member', name: 'Member', permissions: [{ action: 'update', resource: 'post' }] },
      ],
    })
  const engineIn = (mode: AccessControl.Mode, hooks: IamEngineTypes.IHooks = {}) =>
    new IamEngine<string, string, string, string, AccessControl.Mode>({ adapter: store(), cacheTTL: 3600, hooks, mode })
  const devEngine = (hooks: IamEngineTypes.IHooks = {}) =>
    new IamEngine<string, string, string, string, 'development'>({
      adapter: store(),
      cacheTTL: 3600,
      hooks,
      mode: 'development',
    })
  // The types mark a decision read-only, so a hook in TypeScript needs a cast to write to it. In JavaScript it needs none.
  const writable = (rule: AccessControl.IRule | undefined) => rule as unknown as WritableRule
  const redact = (group: WritableRule['conditions']) => {
    for (const leaf of [...(group.all ?? []), ...(group.none ?? [])]) {
      leaf.value = Array.isArray(leaf.value) ? leaf.value.map(() => '[redacted]') : '[redacted]'
    }
  }
  // A condition no request meets, so a deny that gains it no longer applies.
  const NOBODY: Leaf = { field: 'subject.id', operator: 'eq', value: 'nobody' }

  it.each<[string, (rule: WritableRule) => void]>([
    ['its effect', (rule) => void (rule.effect = 'allow')],
    ['its conditions', (rule) => void (rule.conditions = { all: [NOBODY] })],
    ['the list of its conditions', (rule) => void (rule.conditions.all as Leaf[]).push(NOBODY)],
    ['the value of a condition', (rule) => void (((rule.conditions.all as Leaf[])[0] as Leaf).value = false)],
    ['the field of a condition', (rule) => void (((rule.conditions.all as Leaf[])[0] as Leaf).field = 'subject.id')],
  ])(
    'what a caller writes to %s, in the rule check() returned, is not read by the next check',
    async (_what, write) => {
      const engine = devEngine()
      const first = await engine.check('alice', 'read', SECRET)
      expect(first).toMatchObject({ allowed: false, rule: { effect: 'deny', id: 'deny-secret' } })
      write(writable(first.rule))
      expect(await engine.check('alice', 'read', SECRET)).toMatchObject({ allowed: false, rule: { effect: 'deny' } })
      expect(await engine.can('alice', 'read', SECRET)).toBe(false)
    },
  )

  it.each(['afterEvaluate', 'onDeny'] as const)(
    'what %s writes to the rule is not read by the next check',
    async (hook) => {
      const engine = devEngine({
        [hook]: (_req: unknown, d: AccessControl.IDecision) => void (writable(d.rule).effect = 'allow'),
      })
      expect(await engine.can('alice', 'read', SECRET)).toBe(false)
      expect(await engine.can('alice', 'read', SECRET)).toBe(false)
    },
  )

  it('what afterEvaluate writes to the rule in permissions() is not read by the next check', async () => {
    const engine = devEngine({
      afterEvaluate: (_req, d) => {
        if (d.rule) writable(d.rule).conditions = { all: [] }
      },
    })
    expect(await engine.permissions('alice', [{ action: 'update', resource: 'post' }])).toEqual({ 'update:post': true })
    expect(await engine.can('alice', 'update', ARCHIVED)).toBe(false)
  })

  it('a hook that redacts the values of the conditions it logs leaves the policy as it was', async () => {
    const logged: string[] = []
    const engine = devEngine({
      afterEvaluate: (_req, d) => {
        if (d.rule) redact(writable(d.rule).conditions)
        logged.push(JSON.stringify(d.rule?.conditions))
      },
    })
    expect(await engine.can('alice', 'update', ARCHIVED)).toBe(false)
    expect(await engine.can('alice', 'update', LIVE)).toBe(true)
    expect(await engine.can('alice', 'update', ARCHIVED)).toBe(false)
    expect(logged[1]).toContain('[redacted]')
  })

  it.each(['production', 'development'] as const)(
    'a hook that writes allowed changes neither the verdict nor whether onDeny fires (%s)',
    async (mode) => {
      const onDeny = vi.fn()
      const engine = engineIn(mode, {
        afterEvaluate: (_req, d) => void ((d as { allowed: boolean }).allowed = true),
        onDeny,
      })
      const verdictOf = (r: boolean | AccessControl.IDecision) => (typeof r === 'boolean' ? r : r.allowed)
      const subject = { attributes: {}, id: 'alice', roles: ['viewer'] }
      expect(verdictOf(await engine.check('alice', 'read', SECRET))).toBe(false)
      expect(await engine.can('alice', 'read', SECRET)).toBe(false)
      expect(verdictOf(await engine.authorize({ action: 'read', resource: SECRET, subject }))).toBe(false)
      expect(onDeny).toHaveBeenCalledTimes(3)
    },
  )

  it('afterEvaluate and onDeny share one copy, and check() returns another', async () => {
    const seen: AccessControl.IDecision[] = []
    const engine = devEngine({ afterEvaluate: (_req, d) => void seen.push(d), onDeny: (_req, d) => void seen.push(d) })
    const returned = await engine.check('alice', 'read', SECRET)
    expect(seen).toHaveLength(2)
    expect(seen[0]).toBe(seen[1])
    expect(seen[0]).not.toBe(returned)
    expect(seen[0]?.rule).not.toBe(returned.rule)
    expect(seen[0]).toEqual(returned)
  })

  it('what a caller writes to the rule of what explain() returns is not read by the next check', async () => {
    const engine = devEngine()
    writable((await engine.explain('alice', 'read', SECRET)).decision.rule).effect = 'allow'
    expect(await engine.can('alice', 'read', SECRET)).toBe(false)
  })

  it("what a caller writes to a policy's deciding rule in what explain() returns is not read by the next check", async () => {
    const engine = devEngine()
    const traced = (await engine.explain('alice', 'read', SECRET)).policies.find((p) => p.policyId === 'no-secret')
    expect(traced?.decidingRule?.id).toBe('deny-secret')
    writable(traced?.decidingRule).effect = 'allow'
    expect(await engine.can('alice', 'read', SECRET)).toBe(false)
  })

  it('what a caller writes to the list a condition expected, in what explain() returns, is not read by the next check', async () => {
    const engine = devEngine()
    const traced = (await engine.explain('alice', 'update', ARCHIVED)).policies.find(
      (p) => p.policyId === 'not-archived',
    )
    const leaf = traced?.rules[0]?.conditions.children[0]
    expect(leaf).toMatchObject({ expected: ['archived', 'locked'], type: 'condition' })
    ;(leaf as { expected: string[] }).expected.splice(0, 2, 'none')
    expect(await engine.can('alice', 'update', ARCHIVED)).toBe(false)
  })

  // An adapter of your own may read a metadata column as deep as it was written. The copy must reach its end.
  it.each([
    ['deny', false],
    ['allow', true],
  ] as const)('a decision whose %s rule holds metadata 20,000 levels deep is copied whole', async (effect, allowed) => {
    type Nested = { leaf?: true; v?: Nested }
    let metadata: Nested = { leaf: true }
    for (let i = 0; i < 20_000; i++) metadata = { v: metadata }
    const depthOf = (value: unknown) => {
      let depth = 0
      let at = value as Nested | undefined
      for (; at?.v !== undefined; at = at.v) depth++
      return at?.leaf === true ? depth : -1
    }
    const adapter = new IamMemoryAdapter<string, string, string, string>({
      assignments: { alice: ['viewer'] },
      roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'doc' }] }],
    })
    const rule = {
      actions: ['read'],
      conditions: { all: [] },
      effect,
      id: 'deep',
      metadata,
      priority: 0,
      resources: ['doc'],
    }
    // Not what the types allow, but what an adapter that reads a JSON column as it is hands over.
    const stored = [{ algorithm: 'deny-overrides', id: 'deep-meta', name: 'Deep metadata', rules: [rule] }]
    adapter.listPolicies = async () => stored as unknown as AccessControl.IPolicy[]
    const seen: unknown[] = []
    const engine = new IamEngine<string, string, string, string, 'development'>({
      adapter,
      hooks: {
        afterEvaluate: (_req, d) => void seen.push(d.rule?.metadata),
        onDeny: (_req, d) => void seen.push(d.rule?.metadata),
        onError: (err) => void seen.push(err),
      },
      mode: 'development',
    })
    const doc = { attributes: {}, id: 'd1', type: 'doc' }
    const reason = `${allowed ? 'Allowed' : 'Denied'} by rule "deep"`
    const checked = await engine.check('alice', 'read', doc)
    expect({ allowed: checked.allowed, failure: checked.failure, reason: checked.reason }).toEqual({
      allowed,
      failure: undefined,
      reason,
    })
    expect(depthOf(checked.rule?.metadata)).toBe(20_000)
    // Compared by identity alone: a failing `toBe` compares deeply as well, and runs out of stack.
    expect(checked.rule?.metadata === metadata).toBe(false)
    const subject = { attributes: {}, id: 'alice', roles: ['viewer'] }
    const authorized = await engine.authorize({ action: 'read', resource: doc, subject })
    expect({ allowed: authorized.allowed, reason: authorized.reason }).toEqual({ allowed, reason })
    expect(depthOf(authorized.rule?.metadata)).toBe(20_000)
    const explained = await engine.explain('alice', 'read', doc)
    expect({ allowed: explained.decision.allowed, reason: explained.decision.reason }).toEqual({ allowed, reason })
    expect(depthOf(explained.decision.rule?.metadata)).toBe(20_000)
    // `afterEvaluate` for check() and authorize(), and `onDeny` too on a deny. `onError` never.
    expect(seen).toHaveLength(allowed ? 2 : 4)
    for (const copy of seen) {
      expect(depthOf(copy)).toBe(20_000)
      expect(copy === metadata).toBe(false)
    }
  })

  // An adapter of your own may read a column only when it is asked for. No evaluation reads `metadata`, but the copy
  // the caller gets does, so a rule that cannot be copied fails as any other evaluation does.
  it('a rule that cannot be copied denies check() and authorize() as an evaluation error, and neither rejects', async () => {
    const corrupt = new Error('lazy metadata column is corrupt')
    const rule = {
      actions: ['read'],
      conditions: { all: [] },
      effect: 'allow',
      id: 'allow-read',
      priority: 1,
      resources: ['doc'],
    }
    Object.defineProperty(rule, 'metadata', {
      enumerable: true,
      get: () => {
        throw corrupt
      },
    })
    const adapter = new IamMemoryAdapter<string, string, string, string>({})
    const stored = [{ algorithm: 'deny-overrides', id: 'lazy', name: 'Lazy columns', rules: [rule] }]
    adapter.listPolicies = async () => stored as unknown as AccessControl.IPolicy[]
    const errors: unknown[] = []
    const hooked: string[] = []
    const engine = new IamEngine<string, string, string, string, 'development'>({
      adapter,
      hooks: {
        afterEvaluate: (_req, d) => void hooked.push(`afterEvaluate:${d.allowed}`),
        onDeny: () => void hooked.push('onDeny'),
        onError: (err) => void errors.push(err),
      },
      mode: 'development',
    })
    const doc = { attributes: {}, id: 'd1', type: 'doc' }
    const subject = { attributes: {}, id: 'u1', roles: [] }
    const shapeOf = (d: AccessControl.IDecision) => ({ allowed: d.allowed, failure: d.failure, reason: d.reason })
    const denied = { allowed: false, failure: 'evaluation', reason: 'Evaluation error' }
    expect(shapeOf(await engine.check('u1', 'read', doc))).toEqual(denied)
    expect(errors).toEqual([corrupt])
    expect(shapeOf(await engine.authorize({ action: 'read', resource: doc, subject }))).toEqual(denied)
    expect(errors).toEqual([corrupt, corrupt])
    // As on every evaluation error, onError reports it, and neither hook fires.
    expect(hooked).toEqual([])
    // explain() throws, as it does for any stored policy it cannot read.
    await expect(engine.explain('u1', 'read', doc)).rejects.toThrow(corrupt)
    // can() hands out no rule, and production copies none, so both answer from the verdict.
    const quiet = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      expect(await engine.can('u1', 'read', doc)).toBe(true)
    } finally {
      quiet.mockRestore()
    }
    expect(await new IamEngine({ adapter, mode: 'production' }).can('u1', 'read', doc)).toBe(true)
  })

  // can() and permissions() hand out no rule, so a rule that cannot be copied fails the hooks' copy alone. The hooks
  // must not get the cached rule, so they are skipped, and onError hears of it once per check, as for any failed copy.
  it('a rule the hooks cannot copy is reported to onError once per check of can() and permissions()', async () => {
    const corrupt = new Error('lazy metadata column is corrupt')
    const lazy = (effect: string, action: string) => {
      const rule = { actions: [action], conditions: { all: [] }, effect, id: `${effect}-${action}`, priority: 1 }
      Object.defineProperty(rule, 'metadata', {
        enumerable: true,
        get: () => {
          throw corrupt
        },
      })
      return Object.assign(rule, { resources: ['doc'] })
    }
    const adapter = new IamMemoryAdapter<string, string, string, string>({})
    const stored = [
      {
        algorithm: 'deny-overrides',
        id: 'lazy',
        name: 'Lazy columns',
        rules: [lazy('allow', 'read'), lazy('deny', 'delete')],
      },
    ]
    adapter.listPolicies = async () => stored as unknown as AccessControl.IPolicy[]
    const errors: [unknown, string][] = []
    const hooked: string[] = []
    const engine = new IamEngine<string, string, string, string, 'development'>({
      adapter,
      hooks: {
        afterEvaluate: (_req, d) => void hooked.push(`afterEvaluate:${d.allowed}`),
        onDeny: () => void hooked.push('onDeny'),
        onError: (err, req) => void errors.push([err, req.action]),
      },
      mode: 'development',
    })
    const doc = { attributes: {}, id: 'd1', type: 'doc' }
    const quiet = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      expect(await engine.can('u1', 'read', doc)).toBe(true)
      expect(await engine.can('u1', 'delete', doc)).toBe(false)
      expect(errors).toEqual([
        [corrupt, 'read'],
        [corrupt, 'delete'],
      ])
      const checks = [
        { action: 'read', resource: 'doc' },
        { action: 'delete', resource: 'doc' },
      ]
      expect(Object.values(await engine.permissions('u1', checks))).toEqual([true, false])
      expect(errors.slice(2)).toEqual([
        [corrupt, 'read'],
        [corrupt, 'delete'],
      ])
      expect(hooked).toEqual([])
    } finally {
      quiet.mockRestore()
    }
  })

  // An adapter of your own may hand over rules made of a class, such as an ORM's models.
  it('a rule made of a class is copied too, so a hook that redacts it changes no later check', async () => {
    class RuleRow {
      constructor(fields: object) {
        Object.assign(this, fields)
      }
    }
    const leaf = { field: 'resource.attributes.status', operator: 'eq', value: 'locked' }
    const denyLocked = new RuleRow({
      actions: ['read'],
      conditions: { all: [leaf] },
      effect: 'deny',
      id: 'deny-locked',
      priority: 10,
      resources: ['doc'],
    })
    const allowRead = {
      actions: ['read'],
      conditions: { all: [] },
      effect: 'allow',
      id: 'allow-read',
      priority: 1,
      resources: ['doc'],
    }
    const adapter = new IamMemoryAdapter<string, string, string, string>({})
    const stored = [
      { algorithm: 'deny-overrides', id: 'no-locked', name: 'No locked docs', rules: [denyLocked, allowRead] },
    ]
    adapter.listPolicies = async () => stored as unknown as AccessControl.IPolicy[]
    const dev = new IamEngine<string, string, string, string, 'development'>({
      adapter,
      hooks: { onDeny: (_req, d) => redact(writable(d.rule).conditions) },
      mode: 'development',
    })
    const locked = { attributes: { status: 'locked' }, id: 'd1', type: 'doc' }
    const first = await dev.check('alice', 'read', locked)
    expect(first.allowed).toBe(false)
    expect(Object.getPrototypeOf(first.rule)).toBe(Object.prototype)
    expect(await dev.check('bob', 'read', locked)).toMatchObject({
      allowed: false,
      reason: 'Denied by rule "deny-locked"',
    })
    expect(leaf.value).toBe('locked')
    // A redacted copy is the caller's own as well.
    redact(writable(first.rule).conditions)
    expect(await dev.can('carol', 'read', locked)).toBe(false)
    const trace = await dev.explain('dave', 'read', locked)
    redact(writable(trace.decision.rule).conditions)
    redact(writable(trace.policies[0]?.decidingRule).conditions)
    expect(leaf.value).toBe('locked')
    expect(await dev.can('erin', 'read', locked)).toBe(false)
  })
})

// SECURITY: the hooks get a copy of the cached subject. One that cannot be copied, such as one whose attribute has a
// getter that throws, was reported to no one: the copy for `onError` threw again inside the hook's wrapper, and the
// console blamed `onError`. It gets the id and the roles alone instead, and a batch no longer rejects over it.
describe('a subject the hooks cannot copy', () => {
  const column = new Error('getter of a column')
  const roles = [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'doc' }] }]
  const doc = { attributes: {}, id: 'd1', type: 'doc' }
  const reported = { attributes: {}, id: 'u1', roles: ['viewer'] }
  function uncopyable(): IamMemoryAdapter<string, string, string, string> {
    const adapter = new IamMemoryAdapter<string, string, string, string>({ assignments: { u1: ['viewer'] }, roles })
    adapter.getSubjectAttributes = async () =>
      Object.defineProperty({}, 'tier', {
        enumerable: true,
        get: () => {
          throw column
        },
      })
    return adapter
  }
  async function blamed(run: () => Promise<unknown>): Promise<{ blamed: string[]; result: unknown }> {
    const quiet = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const result = await run()
      return { blamed: quiet.mock.calls.map((call) => String(call[0])), result }
    } finally {
      quiet.mockRestore()
    }
  }

  it.each(['production', 'development'] as const)('%s: onError hears of the copy that failed', async (mode) => {
    const seen: unknown[] = []
    const engine = new IamEngine<string, string, string, string, typeof mode>({
      adapter: uncopyable(),
      hooks: {
        afterEvaluate: () => void seen.push('afterEvaluate'),
        onError: (err, req) => void seen.push([err, req.subject]),
      },
      mode,
    })
    // The verdict stands, as the check itself was evaluated, and afterEvaluate is skipped, as for a rule.
    expect(await blamed(() => engine.can('u1', 'read', doc))).toEqual({ blamed: [], result: true })
    expect(seen).toEqual([[column, reported]])
  })

  it('onError hears of an evaluation error with the id and the roles', async () => {
    const down = new Error('policies store down')
    const adapter = uncopyable()
    adapter.listPolicies = async () => {
      throw down
    }
    const seen: unknown[] = []
    const engine = new IamEngine<string, string, string, string>({
      adapter,
      hooks: { onError: (err, req) => void seen.push([err, req.subject]) },
      mode: 'production',
    })
    expect(await blamed(() => engine.can('u1', 'read', doc))).toEqual({ blamed: [], result: false })
    expect(seen).toEqual([[down, reported]])
  })

  it('permissions() denies each check whose copy failed, and resolves', async () => {
    const seen: unknown[] = []
    const engine = new IamEngine<string, string, string, string>({
      adapter: uncopyable(),
      hooks: {
        beforeEvaluate: (req) => req,
        onError: (err, req) => void seen.push([err, req.subject]),
      },
      mode: 'production',
    })
    const checks = [
      { action: 'read', resource: 'doc' },
      { action: 'delete', resource: 'doc' },
    ]
    const map = await blamed(() => engine.permissions('u1', checks).then(Object.values, (err: unknown) => err))
    expect(map).toEqual({ blamed: [], result: [false, false] })
    expect(seen).toEqual([
      [column, reported],
      [column, reported],
    ])
  })

  // As for a subject that could not be loaded: the cached one is never handed out.
  it('can() with beforeEvaluate wired denies, and onError gets the id alone', async () => {
    const seen: unknown[] = []
    const engine = new IamEngine<string, string, string, string>({
      adapter: uncopyable(),
      hooks: { beforeEvaluate: (req) => req, onError: (err, req) => void seen.push([err, req.subject]) },
      mode: 'production',
    })
    expect(await blamed(() => engine.can('u1', 'read', doc))).toEqual({ blamed: [], result: false })
    expect(seen).toEqual([[column, { attributes: {}, id: 'u1', roles: [] }]])
  })
})

// A review's case: the copy a hook gets of the request is made by calls, one a level, so an environment nested deep
// enough ran out of stack, and in permissions() the report of that failure threw again, out of the fail-closed path.
describe('a request nested too deep for the hooks to copy', () => {
  const roles = [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'doc' }] }]
  const nested = (levels: number): Record<string, unknown> => {
    let value: Record<string, unknown> = { leaf: true }
    for (let i = 0; i < levels; i++) value = { next: value }
    return value
  }
  const environment = { deep: nested(20_000) } as unknown as IamRequest.IEnvironment

  it.each(['production', 'development'] as const)('is denied on every path, and reported (%s)', async (mode) => {
    const seen: unknown[] = []
    const engine = new IamEngine<string, string, string, string, typeof mode>({
      adapter: new IamMemoryAdapter<string, string, string, string>({ assignments: { u1: ['viewer'] }, roles }),
      hooks: { beforeEvaluate: (req) => req, onError: (_err, req) => void seen.push(req.environment) },
      mode,
    })
    const map = await engine.permissions(
      'u1',
      [
        { action: 'read', resource: 'doc' },
        { action: 'read', resource: 'doc', resourceId: 'd2' },
      ],
      environment,
    )
    expect(map).toEqual({ 'read:doc': false, 'read:doc:d2': false })
    // What could not be copied is reported as an empty environment.
    expect(seen).toEqual([{}, {}])
    expect(await engine.can('u1', 'read', { attributes: {}, type: 'doc' }, environment)).toBe(false)
    const subject = { attributes: {}, id: 'u1', roles: ['viewer'] }
    const answer = await engine.authorize({
      action: 'read',
      environment,
      resource: { attributes: {}, type: 'doc' },
      subject,
    })
    expect(typeof answer === 'boolean' ? answer : answer.allowed).toBe(false)
    // Control: the same engine allows with an environment it can copy.
    expect(
      await engine.can('u1', 'read', { attributes: {}, type: 'doc' }, {
        deep: nested(10),
      } as unknown as IamRequest.IEnvironment),
    ).toBe(true)
  })
})

// Next 14.0 to 14.1.2 runs middleware with no `performance` global. The engine timed its hooks with
// `performance.now()`, so with `afterEvaluate`, `onDeny` or `onMetrics` wired every check threw: production answered
// with a thrown error, and development denied it as an evaluation error.
describe('the hooks are timed where the runtime has no performance global', () => {
  it.each(['production', 'development'] as const)('and the checks still decide, %s', async (mode) => {
    // The engine imports this when a check first needs it. The test runner needs the clock to fetch a module it has not
    // seen, so it is fetched once before the clock goes.
    await import('../compiled/compiled.compile')
    vi.stubGlobal('performance', undefined)
    vi.resetModules()
    try {
      const { IamEngine: Fresh } = await import('../engine')
      const { IamMemoryAdapter: FreshAdapter } = await import('../../../adapters/memory')
      const durations: number[] = []
      const after: boolean[] = []
      const engine = new Fresh<string, string, string, string, AccessControl.Mode>({
        adapter: new FreshAdapter({
          assignments: { alice: ['viewer'] },
          roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
        }),
        hooks: {
          afterEvaluate: (_req, decision) => void after.push(decision.allowed),
          onDeny: () => {},
          onMetrics: (m) => void durations.push(m.durationMs),
        },
        mode,
      })
      const post = { attributes: {}, type: 'post' }
      expect(await engine.can('alice', 'read', post)).toBe(true)
      expect(await engine.can('alice', 'delete', post)).toBe(false)
      const subject = { attributes: {}, id: 'alice', roles: ['viewer'] }
      const answer = await engine.authorize({ action: 'read', resource: post, subject })
      expect(typeof answer === 'boolean' ? answer : answer.allowed).toBe(true)
      expect(after).toEqual([true, false, true])
      expect(durations.length).toBe(3)
      for (const ms of durations) expect(Number.isFinite(ms)).toBe(true)
    } finally {
      vi.unstubAllGlobals()
    }
  })
})
