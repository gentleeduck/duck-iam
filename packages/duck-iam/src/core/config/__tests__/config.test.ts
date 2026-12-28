import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { type IamError, metaOf } from '../../errors'
import { createIam } from '../config'
import { type IamKnownOptions, type IamOptionsProblem, iamOptionsProblem, iamReadOptions } from '../read-options'

describe('createIam()', () => {
  const config = createIam({
    actions: ['read', 'create', 'update', 'delete'] as const,
    resources: ['post', 'comment'] as const,
    scopes: ['org-1', 'org-2'] as const,
  })

  it('exposes actions, resources, and scopes', () => {
    expect(config.actions).toEqual(['read', 'create', 'update', 'delete'])
    expect(config.resources).toEqual(['post', 'comment'])
    expect(config.scopes).toEqual(['org-1', 'org-2'])
  })

  it('defineRole returns a RoleBuilder with correct content', () => {
    const role = config.defineRole('viewer').grant('read', 'post').build()
    expect(role.id).toBe('viewer')
    expect(role.permissions).toEqual([{ action: 'read', resource: 'post' }])
  })

  it('policy returns a PolicyBuilder', () => {
    const p = config.definePolicy('test-policy').name('Test').build()
    expect(p.id).toBe('test-policy')
    expect(p.name).toBe('Test')
  })

  it('defineRule returns a RuleBuilder with correct actions/resources', () => {
    const rule = config.defineRule('r1').on('read').of('post').build()
    expect(rule.id).toBe('r1')
    expect(rule.actions).toEqual(['read'])
    expect(rule.resources).toEqual(['post'])
  })

  it('when returns a When builder with correct condition', () => {
    const group = config.when().eq('action', 'read').buildAll()
    expect(group.all).toEqual([{ field: 'action', operator: 'eq', value: 'read' }])
  })

  it('checks() returns the exact input array unchanged', () => {
    const input = [
      { action: 'read', resource: 'post' },
      { action: 'create', resource: 'comment' },
    ] as const
    const result = config.checks(input)
    expect(result).toBe(input) // same reference
  })

  it('validateRoles() validates role definitions', () => {
    const result = config.validateRoles([
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'editor', name: 'Editor', inherits: ['viewer'], permissions: [] },
    ])
    expect(result.valid).toBe(true)
    expect(result.issues.filter((i) => i.type === 'error')).toHaveLength(0)
  })

  it('validateRoles() detects dangling inherits', () => {
    const result = config.validateRoles([{ id: 'editor', name: 'Editor', inherits: ['nonexistent'], permissions: [] }])
    expect(result.valid).toBe(false)
    expect(result.issues.some((i) => i.code === 'DANGLING_INHERIT')).toBe(true)
  })

  it('validatePolicy() validates a valid policy', () => {
    const result = config.validatePolicy({
      id: 'p1',
      name: 'Test',
      algorithm: 'deny-overrides',
      rules: [],
    })
    expect(result.valid).toBe(true)
  })

  it('validatePolicy() rejects invalid input', () => {
    const result = config.validatePolicy({ id: '', name: '' })
    expect(result.valid).toBe(false)
  })

  it('defaults scopes to empty array when not provided', () => {
    const noScopes = createIam({
      actions: ['read'] as const,
      resources: ['post'] as const,
    })
    expect(noScopes.scopes).toEqual([])
  })

  it('defaults roles to empty array when not provided', () => {
    const noRoles = createIam({
      actions: ['read'] as const,
      resources: ['post'] as const,
    })
    expect(noRoles.roles).toEqual([])
  })
})

describe('createIam() — uncovered surface', () => {
  const config = createIam({
    actions: ['read', 'create', 'update', 'delete'] as const,
    resources: ['post', 'comment'] as const,
    scopes: ['org-1', 'org-2'] as const,
    roles: ['viewer', 'editor'] as const,
  })

  it('exposes declared roles', () => {
    const withRoles = createIam({
      actions: ['read'] as const,
      resources: ['post'] as const,
      roles: ['viewer', 'admin'] as const,
    })
    expect(withRoles.roles).toEqual(['viewer', 'admin'])
  })

  it('createEngine returns an IamEngine wired to the given adapter', async () => {
    const adapter = new IamMemoryAdapter<
      'read' | 'create' | 'update' | 'delete',
      'post' | 'comment',
      'viewer' | 'editor',
      'org-1' | 'org-2'
    >()
    const engine = config.createEngine({ adapter, mode: 'development' })

    await engine.admin.saveRole({ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] })
    await engine.admin.assignRole('u1', 'viewer')

    expect(await engine.can('u1', 'read', { type: 'post', attributes: {} })).toBe(true)
    expect(await engine.can('u1', 'read', { type: 'comment', attributes: {} })).toBe(false)
    expect(await engine.can('u2', 'read', { type: 'post', attributes: {} })).toBe(false)
  })

  it('definePolicy returns a builder whose rules are constrained to the config', () => {
    const p = config
      .definePolicy('p1')
      .rule('r1', (r) => r.deny().on('delete').of('post'))
      .build()
    expect(p.rules[0]!.effect).toBe('deny')
    expect(p.rules[0]!.actions).toEqual(['delete'])
  })

  it('defineRole propagates scope onto the built role', () => {
    const role = config.defineRole('editor').scope('org-1').grant('update', 'post').build()
    expect(role.scope).toBe('org-1')
  })

  it('validateRoles() reports circular inheritance as a warning, not an error', () => {
    const result = config.validateRoles([
      { id: 'viewer', name: 'Viewer', inherits: ['editor'], permissions: [] },
      { id: 'editor', name: 'Editor', inherits: ['viewer'], permissions: [] },
    ])
    const circular = result.issues.filter((i) => i.code === 'CIRCULAR_INHERIT')
    expect(circular.length).toBeGreaterThan(0)
    expect(circular.every((i) => i.type === 'warning')).toBe(true)
    expect(result.valid).toBe(true)
  })

  it('scopes/roles default to [] independently of one another', () => {
    const onlyRoles = createIam({
      actions: ['read'] as const,
      resources: ['post'] as const,
      roles: ['viewer'] as const,
    })
    expect(onlyRoles.scopes).toEqual([])
    expect(onlyRoles.roles).toEqual(['viewer'])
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

describe('createIam() refuses a key it does not read', () => {
  const vocabulary = { actions: ['read'] as const, resources: ['post'] as const }

  it('an engine option, and says it goes to createEngine', () => {
    const meta = invalidConfig(() => createIam({ ...vocabulary, scopeCombine: 'override' } as never))
    expect(meta.field).toBe('scopeCombine')
    expect(meta.constraint).toContain('createEngine')
  })

  it('a misspelt key, naming the one it was meant as', () => {
    const meta = invalidConfig(() => createIam({ actions: ['read'], resource: ['post'], resources: ['post'] } as never))
    expect(meta.field).toBe('resource')
    expect(meta.nearest).toBe('resources')
  })

  it('an input that is not an object', () => {
    expect(invalidConfig(() => createIam(null as never)).field).toBe('createIam')
  })

  it('reads the vocabulary a class defines as getters', () => {
    class Vocabulary {
      get actions() {
        return ['read'] as const
      }
      get resources() {
        return ['post'] as const
      }
      get scopes() {
        return ['org-1'] as const
      }
    }
    const access = createIam(new Vocabulary())
    expect(access.actions).toEqual(['read'])
    expect(access.scopes).toEqual(['org-1'])
    expect(
      access.validateRoles([{ id: 'r', name: 'R', permissions: [{ action: 'read', resource: 'post' }] }]).valid,
    ).toBe(true)
  })

  it('takes the phantom context key', () => {
    expect(() => createIam({ ...vocabulary, context: {} as { user: { id: string } } })).not.toThrow()
  })
})

// The one reader for option objects: an engine config, a server setup, an adapter's or an invalidator's options.
interface IOptions {
  readonly mode?: 'flat' | 'hierarchical'
  readonly combine?: 'union' | 'override'
  readonly ttl?: number
  readonly hooks?: object
}

const KNOWN: IamKnownOptions<IOptions> = { combine: true, hooks: true, mode: true, ttl: true }

class Refused extends Error {
  constructor(readonly problem: IamOptionsProblem) {
    super(problem.reason)
  }
}

function refuse(problem: IamOptionsProblem): never {
  throw new Refused(problem)
}

function read(input: unknown, methodsAreOptions = false): IOptions {
  return iamReadOptions<IOptions>(input, KNOWN, refuse, { methodsAreOptions })
}

function problemOf(run: () => unknown): IamOptionsProblem {
  try {
    run()
  } catch (error) {
    if (error instanceof Refused) return error.problem
    throw error
  }
  throw new Error('expected a refusal')
}

describe('iamReadOptions reads every option a config holds, however it was built', () => {
  it('copies a plain object into a new one', () => {
    const input = { combine: 'override', mode: 'hierarchical', ttl: 5 } as const
    const copy = read(input)
    expect(copy).toEqual(input)
    expect(copy).not.toBe(input)
    expect(Object.getPrototypeOf(copy)).toBe(Object.prototype)
  })

  it('reads a getter a class defines', () => {
    class Config {
      get mode() {
        return 'hierarchical' as const
      }
      get combine() {
        return 'override' as const
      }
    }
    expect(read(new Config())).toEqual({ combine: 'override', mode: 'hierarchical' })
  })

  it('reads the fields a class instance holds and the ones its parent class defines', () => {
    class Base {
      get ttl() {
        return 5
      }
    }
    class Config extends Base {
      mode = 'hierarchical' as const
    }
    expect(read(new Config())).toEqual({ mode: 'hierarchical', ttl: 5 })
  })

  it('reads an option inherited from Object.create(defaults)', () => {
    const defaults = { combine: 'override', mode: 'hierarchical' }
    const input = Object.create(defaults)
    input.ttl = 5
    expect(read(input)).toEqual({ combine: 'override', mode: 'hierarchical', ttl: 5 })
  })

  it('reads an option defined as not enumerable', () => {
    const input = Object.defineProperty({}, 'combine', { value: 'override' })
    expect(read(input)).toEqual({ combine: 'override' })
  })

  it('reads a null-prototype object', () => {
    const input = Object.assign(Object.create(null), { combine: 'override' })
    expect(read(input)).toEqual({ combine: 'override' })
  })

  it('calls each getter once, so a value that changes between reads is read as it was', () => {
    let reads = 0
    const input = {
      get ttl() {
        reads++
        return reads
      },
    }
    const copy = read(input)
    expect(reads).toBe(1)
    expect(copy.ttl).toBe(1)
    expect(copy.ttl).toBe(1)
  })

  it('leaves out an option that is undefined, so a default still applies', () => {
    const copy = read({ combine: undefined, mode: 'flat' })
    expect(copy).toEqual({ mode: 'flat' })
    expect(Object.hasOwn(copy, 'combine')).toBe(false)
  })

  it('never reads a value Object.prototype holds', () => {
    const proto = Object.prototype as Record<string, unknown>
    proto.combine = 'union'
    try {
      expect(read({ mode: 'hierarchical' })).toEqual({ mode: 'hierarchical' })
      class Config {
        get mode() {
          return 'hierarchical' as const
        }
      }
      expect(read(new Config())).toEqual({ mode: 'hierarchical' })
    } finally {
      delete proto.combine
    }
  })

  it('keeps the value itself, not a copy of it', () => {
    const hooks = { onDeny: () => {} }
    expect(read({ hooks }).hooks).toBe(hooks)
  })

  it('lets a throwing getter throw', () => {
    const input = {
      get ttl(): number {
        throw new Error('no ttl')
      },
    }
    expect(() => read(input)).toThrow('no ttl')
  })
})

describe('iamReadOptions refuses an option it does not know, wherever the config holds it', () => {
  it('names the key and the known one it was most likely meant as', () => {
    expect(problemOf(() => read({ combin: 'override' }))).toEqual({
      key: 'combin',
      nearest: 'combine',
      reason: 'unknown-option',
    })
  })

  it('names a key that differs only in case', () => {
    expect(problemOf(() => read({ TTL: 5 }))).toMatchObject({ key: 'TTL', nearest: 'ttl' })
  })

  it('names no nearest key when none is close', () => {
    expect(problemOf(() => read({ somethingElse: 1 }))).toEqual({
      key: 'somethingElse',
      nearest: undefined,
      reason: 'unknown-option',
    })
  })

  it('refuses a misspelt getter a class defines', () => {
    class Config {
      get combin() {
        return 'override' as const
      }
    }
    expect(problemOf(() => read(new Config()))).toMatchObject({ key: 'combin', nearest: 'combine' })
  })

  it('refuses a field a class instance holds that is no option', () => {
    class Config {
      constructor(readonly env: object) {}
      get mode() {
        return 'flat' as const
      }
    }
    expect(problemOf(() => read(new Config({})))).toMatchObject({ key: 'env', reason: 'unknown-option' })
  })

  it('refuses a misspelt key inherited from Object.create(defaults)', () => {
    const input = Object.create({ combin: 'override' })
    expect(problemOf(() => read(input))).toMatchObject({ key: 'combin', nearest: 'combine' })
  })

  it('refuses an own key that is not enumerable on a class instance', () => {
    class Config {}
    const input = Object.defineProperty(new Config(), 'combin', { value: 'override' })
    expect(problemOf(() => read(input))).toMatchObject({ key: 'combin' })
  })

  it('passes a class constructor and the methods a class defines, as no option is a function', () => {
    class Config {
      get mode() {
        return this.pick()
      }
      pick() {
        return 'hierarchical' as const
      }
    }
    expect(read(new Config())).toEqual({ mode: 'hierarchical' })
  })

  it('refuses a method a class defines when the options are themselves functions', () => {
    class Hooks {
      combin() {}
    }
    expect(problemOf(() => read(new Hooks(), true))).toMatchObject({ key: 'combin', nearest: 'combine' })
  })

  it('reads a known method a class defines when the options are themselves functions', () => {
    class Hooks {
      hooks() {}
    }
    const copy = read(new Hooks(), true)
    expect(typeof copy.hooks).toBe('function')
  })

  it('ignores a key Object.prototype holds', () => {
    const proto = Object.prototype as Record<string, unknown>
    proto.polluted = true
    try {
      expect(read({ mode: 'flat' })).toEqual({ mode: 'flat' })
    } finally {
      delete proto.polluted
    }
  })

  it('ignores a symbol key', () => {
    expect(read({ [Symbol('tag')]: 1, mode: 'flat' })).toEqual({ mode: 'flat' })
  })
})

describe('iamReadOptions refuses options that are not an object', () => {
  it.each([
    [null, 'null'],
    [undefined, 'undefined'],
    [[], 'an array'],
    ['mode', 'a string'],
    [5, 'a number'],
    [() => ({}), 'a function'],
  ])('%s', (input, got) => {
    expect(problemOf(() => read(input))).toEqual({ got, reason: 'not-an-object' })
  })
})

describe('iamOptionsProblem', () => {
  it('answers undefined for options it would read', () => {
    expect(iamOptionsProblem({ mode: 'flat' }, KNOWN)).toBeUndefined()
  })

  it('answers the same problem iamReadOptions refuses with', () => {
    expect(iamOptionsProblem({ combin: 1 }, KNOWN)).toEqual({
      key: 'combin',
      nearest: 'combine',
      reason: 'unknown-option',
    })
  })

  it('reads no option, so no getter runs', () => {
    let reads = 0
    const input = {
      get ttl() {
        reads++
        return 5
      },
    }
    expect(iamOptionsProblem(input, KNOWN)).toBeUndefined()
    expect(reads).toBe(0)
  })
})

describe('iamReadOptions still throws when refuse returns', () => {
  it('throws a TypeError', () => {
    const lax = (() => undefined) as unknown as (problem: IamOptionsProblem) => never
    expect(() => iamReadOptions<IOptions>({ combin: 1 }, KNOWN, lax)).toThrow(TypeError)
  })
})
