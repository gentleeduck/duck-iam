import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamError, metaOf } from '../../errors'
import type { IamRequest } from '../../types'
import { IamEngine } from '../engine'
import { _resetFailOpenWarning } from '../engine.config'

// Matches the empty-adapter fixture pattern from compiled.boundary.test.ts: roles/policies live on the
// adapter, never on the engine config, so `base` only needs a working adapter plus the fields under test.
const adapter = new IamMemoryAdapter({ roles: [], policies: [], assignments: {}, attributes: {} })
const base = { adapter, defaultEffect: 'deny' as const, mode: 'production' as const }

describe('single-field config guards throw IAM_ENGINE_INVALID_CONFIG', () => {
  it.each([
    ['mode', { mode: 'prodution' as never }],
    ['scopeMode', { scopeMode: 'nested' as never }],
    ['scopeCombine', { scopeCombine: 'overide' as never }],
    ['policyCombine', { policyCombine: 'bogus' as never }],
  ])('field %s', (field, override) => {
    try {
      new IamEngine({ ...base, ...override })
      expect.unreachable()
    } catch (err) {
      expect(err).toBeInstanceOf(IamError)
      const meta = metaOf(err as IamError<'IAM_ENGINE_INVALID_CONFIG'>, 'IAM_ENGINE_INVALID_CONFIG')
      expect(meta.field).toBe(field)
    }
  })

  it.each([
    ['maxPolicies', { maxPolicies: 0 }],
    ['maxPolicies', { maxPolicies: Number.NaN }],
    ['maxRoles', { maxRoles: -1 }],
    ['adapterTimeoutMs', { adapterTimeoutMs: -5 }],
    ['hookTimeoutMs', { hookTimeoutMs: Number.POSITIVE_INFINITY }],
    ['maxConcurrentSubjectLoads', { maxConcurrentSubjectLoads: -1 }],
    // Past what `setTimeout` takes, a timer runs after 1 ms. Twice `adapterTimeoutMs` is the late cache clear's delay.
    ['adapterTimeoutMs', { adapterTimeoutMs: 2 ** 30 }],
    ['adapterTimeoutMs', { adapterTimeoutMs: 1e12 }],
    ['hookTimeoutMs', { hookTimeoutMs: 2 ** 31 }],
  ])('numeric field %s', (field, override) => {
    try {
      new IamEngine({ ...base, ...override })
      expect.unreachable()
    } catch (err) {
      const meta = metaOf(err as IamError<'IAM_ENGINE_INVALID_CONFIG'>, 'IAM_ENGINE_INVALID_CONFIG')
      expect(meta.field).toBe(field)
      expect(meta.got).toBe(override[field as keyof typeof override])
    }
  })
})

describe('the longest timeouts setTimeout runs as asked', () => {
  it('are accepted', () => {
    expect(() => new IamEngine({ ...base, adapterTimeoutMs: 2 ** 30 - 1, hookTimeoutMs: 2 ** 31 - 1 })).not.toThrow()
  })
})

describe('cross-field config guards keep their own codes', () => {
  it('IAM_ENGINE_POLICY_COMBINE_INCOMPATIBLE for first-applicable in production', () => {
    try {
      new IamEngine({ ...base, mode: 'production', policyCombine: 'first-applicable' })
      expect.unreachable()
    } catch (err) {
      expect((err as IamError).code).toBe('IAM_ENGINE_POLICY_COMBINE_INCOMPATIBLE')
    }
  })

  it('first-applicable is fine in development', () => {
    expect(() => new IamEngine({ ...base, mode: 'development', policyCombine: 'first-applicable' })).not.toThrow()
  })

  it('IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED for defaultEffect allow without the opt-in', () => {
    try {
      new IamEngine({ ...base, defaultEffect: 'allow' })
      expect.unreachable()
    } catch (err) {
      expect((err as IamError).code).toBe('IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED')
    }
  })

  it('allowFailOpen: true confirms the intent', () => {
    expect(() => new IamEngine({ ...base, defaultEffect: 'allow', allowFailOpen: true })).not.toThrow()
  })
})

/** The meta of the `IAM_ENGINE_INVALID_CONFIG` that `make` throws. */
function invalidConfig(make: () => unknown): IamError.Meta<'IAM_ENGINE_INVALID_CONFIG'> {
  try {
    make()
  } catch (err) {
    expect((err as IamError).code).toBe('IAM_ENGINE_INVALID_CONFIG')
    return metaOf(err as IamError<'IAM_ENGINE_INVALID_CONFIG'>, 'IAM_ENGINE_INVALID_CONFIG')
  }
  return expect.unreachable('expected IAM_ENGINE_INVALID_CONFIG')
}

// Carol is admin at acme and viewer at acme.design. Under `scopeCombine: 'override'` only the most specific level's
// roles apply there, so she may not delete at acme.design; under the default `'union'` she may.
const viewer = { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'document' }] }
const admin = {
  id: 'admin',
  name: 'Admin',
  inherits: ['viewer'],
  permissions: [{ action: 'delete', resource: 'document' }],
}
const doc = { attributes: {}, id: 'd1', type: 'document' }

async function carolMayDelete(engine: IamEngine): Promise<boolean> {
  await engine.admin.assignRole('carol', 'admin', 'acme')
  await engine.admin.assignRole('carol', 'viewer', 'acme.design')
  return engine.can('carol', 'delete', doc, undefined, 'acme.design')
}

function scopedAdapter(): IamMemoryAdapter {
  return new IamMemoryAdapter({ roles: [viewer, admin] })
}

describe('a config built from a class or Object.create keeps every option', () => {
  it('reads scopeCombine a class defines as a getter', async () => {
    const adapter = scopedAdapter()
    class Config {
      adapter = adapter
      scopeMode = 'hierarchical' as const
      get scopeCombine() {
        return 'override' as const
      }
    }
    expect(await carolMayDelete(new IamEngine(new Config()))).toBe(false)
  })

  it('reads scopeCombine inherited from Object.create(defaults)', async () => {
    const defaults = { scopeCombine: 'override' } as const
    const config = Object.assign(Object.create(defaults), { adapter: scopedAdapter(), scopeMode: 'hierarchical' })
    expect(await carolMayDelete(new IamEngine(config))).toBe(false)
  })

  it('reads hooks a class defines as a getter, so a ban the hook adds still denies', async () => {
    const policies = [
      {
        algorithm: 'deny-overrides' as const,
        id: 'suspension',
        name: 'Suspension',
        rules: [
          {
            actions: ['*'],
            conditions: { all: [{ field: 'subject.roles', operator: 'contains' as const, value: 'suspended' }] },
            effect: 'deny' as const,
            id: 'banned',
            priority: 0,
            resources: ['*'],
          },
          {
            actions: ['*'],
            conditions: { all: [] },
            effect: 'allow' as const,
            id: 'rest',
            priority: 0,
            resources: ['*'],
          },
        ],
      },
    ]
    const editor = { id: 'editor', name: 'Editor', permissions: [{ action: 'update', resource: 'post' }] }
    const adapter = new IamMemoryAdapter({ assignments: { u: ['editor'] }, policies, roles: [editor] })
    class Config {
      adapter = adapter
      get hooks() {
        return {
          beforeEvaluate: (req: IamRequest.IAccessRequest) => ({
            ...req,
            subject: { ...req.subject, roles: [...req.subject.roles, 'suspended'] },
          }),
        }
      }
    }
    expect(await new IamEngine(new Config()).can('u', 'update', { attributes: {}, id: 'p1', type: 'post' })).toBe(false)
  })

  it('reads cacheTTL a class defines as a getter, so a revoke in the store is seen', async () => {
    const editor = { id: 'editor', name: 'Editor', permissions: [{ action: 'update', resource: 'post' }] }
    const adapter = new IamMemoryAdapter({ assignments: { w: ['editor'] }, roles: [editor] })
    class Config {
      adapter = adapter
      get cacheTTL() {
        return 0
      }
    }
    const engine = new IamEngine(new Config())
    const post = { attributes: {}, id: 'p1', type: 'post' }
    expect(await engine.can('w', 'update', post)).toBe(true)
    await adapter.revokeRole('w', 'editor')
    expect(await engine.can('w', 'update', post)).toBe(false)
  })

  it('reads an invalidator a class defines as a getter, and subscribes to it', () => {
    let subscribed = 0
    const invalidator = {
      publish: async () => {},
      subscribe: () => {
        subscribed++
        return () => {}
      },
    }
    class Config {
      adapter = adapter
      get invalidator() {
        return invalidator
      }
    }
    new IamEngine(new Config())
    expect(subscribed).toBe(1)
  })

  it('keeps the options in the engine withTransaction builds', async () => {
    const adapter = scopedAdapter()
    Object.assign(adapter, { withClient: () => adapter })
    class Config {
      adapter = adapter
      scopeMode = 'hierarchical' as const
      get scopeCombine() {
        return 'override' as const
      }
    }
    const engine = new IamEngine(new Config())
    await engine.admin.assignRole('carol', 'admin', 'acme')
    await engine.admin.assignRole('carol', 'viewer', 'acme.design')
    const perms = engine.withTransaction({})
    expect(await perms.engine.can('carol', 'delete', doc, undefined, 'acme.design')).toBe(false)
  })

  it('reads each getter once, so a later change reaches neither the engine nor its transactions', async () => {
    const adapter = scopedAdapter()
    Object.assign(adapter, { withClient: () => adapter })
    let combine: 'override' | 'union' = 'override'
    class Config {
      adapter = adapter
      scopeMode = 'hierarchical' as const
      get scopeCombine() {
        return combine
      }
    }
    const engine = new IamEngine(new Config())
    combine = 'union'
    await engine.admin.assignRole('carol', 'admin', 'acme')
    await engine.admin.assignRole('carol', 'viewer', 'acme.design')
    expect(await engine.can('carol', 'delete', doc, undefined, 'acme.design')).toBe(false)
    expect(await engine.withTransaction({}).engine.can('carol', 'delete', doc, undefined, 'acme.design')).toBe(false)
  })
})

describe('the engine refuses a config key it does not read', () => {
  it.each([
    ['scopecombine', 'scopeCombine'],
    ['scopeCombin', 'scopeCombine'],
    ['cacheTtl', 'cacheTTL'],
    ['invalidatr', 'invalidator'],
    ['defaultEfect', 'defaultEffect'],
  ])('%s, naming %s', (key, nearest) => {
    const meta = invalidConfig(() => new IamEngine({ ...base, [key]: 'override' }))
    expect(meta.field).toBe(key)
    expect(meta.nearest).toBe(nearest)
  })

  it('names no nearest key when none is close', () => {
    const meta = invalidConfig(() => new IamEngine({ ...base, totally: 'unknown' } as never))
    expect(meta.field).toBe('totally')
    expect(meta.nearest).toBeUndefined()
  })

  it('refuses a hook at the top level, and says it goes inside hooks', () => {
    const meta = invalidConfig(() => new IamEngine({ ...base, beforeEvaluate: (r: unknown) => r } as never))
    expect(meta.field).toBe('beforeEvaluate')
    expect(meta.nearest).toBe('hooks')
  })

  it('refuses a misspelt getter a class defines', () => {
    class Config {
      adapter = adapter
      get scopecombine() {
        return 'override' as const
      }
    }
    const meta = invalidConfig(() => new IamEngine(new Config()))
    expect(meta.field).toBe('scopecombine')
    expect(meta.nearest).toBe('scopeCombine')
  })

  it('refuses a misspelt key from a parsed JSON config', () => {
    const json = JSON.parse('{"scope_combine":"override","scopeMode":"hierarchical"}')
    expect(invalidConfig(() => new IamEngine({ adapter, ...json })).field).toBe('scope_combine')
  })

  it.each([
    ['null', null],
    ['an array', []],
    ['a string', 'production'],
    ['undefined', undefined],
  ])('refuses a config that is %s', (got, config) => {
    const meta = invalidConfig(() => new IamEngine(config as never))
    expect(meta.field).toBe('config')
    expect(meta.got).toBe(got)
  })

  it('takes a class with a helper method its getters call', async () => {
    const adapter = scopedAdapter()
    class Config {
      adapter = adapter
      scopeMode = 'hierarchical' as const
      get scopeCombine() {
        return this.pick('override')
      }
      pick<T>(value: T): T {
        return value
      }
    }
    expect(await carolMayDelete(new IamEngine(new Config() as never))).toBe(false)
  })
})

describe('the engine refuses null where the default is the wider choice', () => {
  it.each([['scopeMode'], ['scopeCombine']])('%s: null', (field) => {
    const meta = invalidConfig(() => new IamEngine({ ...base, scopeMode: 'hierarchical', [field]: null }))
    expect(meta.field).toBe(field)
  })
})

describe('the engine refuses hooks it cannot call', () => {
  it.each([
    ['beforeEvaluat', 'beforeEvaluate'],
    ['ondeny', 'onDeny'],
    ['onMetric', 'onMetrics'],
  ])('a misspelt hook %s, naming %s', (key, nearest) => {
    const meta = invalidConfig(() => new IamEngine({ ...base, hooks: { [key]: () => {} } as never }))
    expect(meta.field).toBe(`hooks.${key}`)
    expect(meta.nearest).toBe(nearest)
  })

  it.each([
    ['a string', 'deny'],
    ['a number', 1],
    ['a boolean', true],
    ['null', null],
    ['an object', {}],
  ])('a hook that is %s', (got, value) => {
    const meta = invalidConfig(() => new IamEngine({ ...base, hooks: { onDeny: value } as never }))
    expect(meta.field).toBe('hooks.onDeny')
    expect(meta.got).toBe(got)
  })

  it.each([
    ['a string', 'hooks'],
    ['an array', []],
    ['a function', () => {}],
  ])('hooks that are %s', (got, hooks) => {
    const meta = invalidConfig(() => new IamEngine({ ...base, hooks: hooks as never }))
    expect(meta.field).toBe('hooks')
    expect(meta.got).toBe(got)
  })

  it('refuses a misspelt hook a class defines as a method', () => {
    class Hooks {
      onDney() {}
    }
    const meta = invalidConfig(() => new IamEngine({ ...base, hooks: new Hooks() as never }))
    expect(meta.field).toBe('hooks.onDney')
    expect(meta.nearest).toBe('onDeny')
  })

  it('calls a hook a class defines as a method', async () => {
    const denied: string[] = []
    class Hooks {
      onDeny(req: IamRequest.IAccessRequest) {
        denied.push(req.subject.id)
      }
    }
    const engine = new IamEngine({ ...base, hooks: new Hooks() })
    expect(await engine.can('nobody', 'read', { attributes: {}, id: 'p1', type: 'post' })).toBe(false)
    expect(denied).toEqual(['nobody'])
  })

  it('takes hooks: undefined and hooks: null as no hooks', () => {
    expect(() => new IamEngine({ ...base, hooks: undefined })).not.toThrow()
    expect(() => new IamEngine({ ...base, hooks: null as never })).not.toThrow()
  })

  it('takes a hook set to undefined', () => {
    expect(() => new IamEngine({ ...base, hooks: { onDeny: undefined } })).not.toThrow()
  })
})

describe('the fail-open warning is reported once per process', () => {
  function warningsOf(make: () => void): string[] {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      make()
      return warn.mock.calls.map((args) => args.map(String).join(' ')).filter((w) => w.includes('fail-open'))
    } finally {
      warn.mockRestore()
    }
  }

  it('by the first engine configured so, and not by the engines its transactions build', () => {
    _resetFailOpenWarning()
    const failOpen = { ...base, allowFailOpen: true, defaultEffect: 'allow' as const }
    const txAdapter = new IamMemoryAdapter({})
    Object.assign(txAdapter, { withClient: () => txAdapter })
    const warnings = warningsOf(() => {
      const engine = new IamEngine({ ...failOpen, adapter: txAdapter })
      engine.withTransaction({})
      engine.withTransaction({})
      new IamEngine(failOpen)
    })
    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain('Reported once per process')
  })
})
