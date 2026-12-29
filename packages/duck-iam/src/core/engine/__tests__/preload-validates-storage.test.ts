import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { hasIamErrorCode, type IamError, metaOf } from '../../errors'
import type { AccessControl } from '../../types'
import { preloadEngine } from '../engine.lifecycle'
import { IamEngine } from '../index'

function preloadFailure(promise: Promise<unknown>): Promise<IamError<'IAM_ENGINE_PRELOAD_VALIDATION_FAILED'>> {
  return promise.then(
    () => {
      throw new Error('expected preload() to throw')
    },
    (err: unknown) => {
      expect(hasIamErrorCode(err, 'IAM_ENGINE_PRELOAD_VALIDATION_FAILED')).toBe(true)
      return err as IamError<'IAM_ENGINE_PRELOAD_VALIDATION_FAILED'>
    },
  )
}

/** Rows the write gate never saw: a migration, a seed script, a restore, another service writing the same table. */
class Planted extends IamMemoryAdapter {
  readonly extraPolicies: AccessControl.IPolicy[] = []
  readonly extraRoles: AccessControl.IRole[] = []
  override async listPolicies() {
    return [...(await super.listPolicies()), ...this.extraPolicies]
  }
  override async listRoles() {
    return [...(await super.listRoles()), ...this.extraRoles]
  }
}

const ALLOW_READ: AccessControl.IRule = {
  actions: ['read'],
  conditions: { all: [] },
  effect: 'allow',
  id: 'allow-read',
  priority: 1,
  resources: ['post'],
}

const deny = (action: string): AccessControl.IRule => ({
  actions: [action],
  conditions: { all: [] },
  effect: 'deny',
  id: 'deny-read',
  priority: 100,
  resources: ['post'],
})

const policy = (id: string, denyAction: string): AccessControl.IPolicy => ({
  algorithm: 'deny-overrides',
  description: '',
  id,
  name: id,
  rules: [ALLOW_READ, deny(denyAction)],
  version: 1,
})

/** A trailing newline on the action, the shape a seed script or a CSV import leaves behind. */
const INVALID = policy('planted', 'read\n')
/** The same policy, minus the newline: the write path accepts it and the deny fires. */
const VALID = policy('control', 'read')

const INVALID_ROLE: AccessControl.IRole = {
  description: '',
  id: 'bad',
  inherits: [],
  name: 'bad',
  permissions: [{ action: 'read\n', resource: 'post' }],
}

const engineOn = (adapter: Planted) => new IamEngine({ adapter, cacheTTL: 0, mode: 'production' })

describe('preload is the only check on rows the write path never saw', () => {
  it('the write path refuses the invalid policy outright', async () => {
    await expect(new Planted().savePolicy(INVALID)).rejects.toThrow('IAM_VALIDATION_FAILED')
  })

  it('CONTROL: without the newline the same deny fires', async () => {
    const adapter = new Planted()
    await adapter.savePolicy(VALID)
    expect(await engineOn(adapter).can('u1', 'read', { attributes: {}, type: 'post' })).toBe(false)
  })

  it('read from storage the invalid policy evaluates, and its deny silently never fires', async () => {
    const adapter = new Planted()
    adapter.extraPolicies.push(INVALID)
    expect(await engineOn(adapter).can('u1', 'read', { attributes: {}, type: 'post' })).toBe(true)
  })

  it('preload() without the flag does not notice', async () => {
    const adapter = new Planted()
    adapter.extraPolicies.push(INVALID)
    await expect(engineOn(adapter).preload()).resolves.toBeUndefined()
  })

  it('preload({ validator: true }) throws, naming the policy and the reason', async () => {
    const adapter = new Planted()
    adapter.extraPolicies.push(INVALID)
    const err = await preloadFailure(engineOn(adapter).preload({ validator: true }))
    const meta = metaOf(err, 'IAM_ENGINE_PRELOAD_VALIDATION_FAILED')
    expect(meta.count).toBe(1)
    expect(meta.problems[0]).toMatch(/policy "planted": .*control characters/)
  })

  it.each(['development', 'production'] as const)(
    'accepts roles with more permissions between them than one policy may have rules (mode: %s)',
    async (mode) => {
      // The engine folds every role permission into one generated policy, which no operator wrote or can split.
      const roles = Array.from({ length: 400 }, (_, i) => ({
        id: `role-${i}`,
        name: `Role ${i}`,
        permissions: ['read', 'write', 'share'].map((action) => ({ action, resource: `doc-${i}` })),
      }))
      const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles }), mode })
      await expect(engine.preload({ validator: true })).resolves.toBeUndefined()
    },
  )

  it('a planted role is checked too', async () => {
    const adapter = new Planted()
    adapter.extraRoles.push({ ...INVALID_ROLE, id: 'good', permissions: [] }, INVALID_ROLE)
    const err = await preloadFailure(engineOn(adapter).preload({ validator: true }))
    const meta = metaOf(err, 'IAM_ENGINE_PRELOAD_VALIDATION_FAILED')
    expect(meta.problems.some((p) => p.includes('role "bad"'))).toBe(true)
  })

  it('counts every offender exactly and names at most ten', async () => {
    const adapter = new Planted()
    for (let i = 0; i < 12; i++) adapter.extraPolicies.push(policy(`planted-${i}`, 'read\n'))
    const err = await preloadFailure(engineOn(adapter).preload({ validator: true }))
    const meta = metaOf(err, 'IAM_ENGINE_PRELOAD_VALIDATION_FAILED')
    expect(meta.count).toBe(12)
    expect(meta.problems).toHaveLength(10)
    expect(meta.problems.every((p) => p.includes('policy "planted-'))).toBe(true)
  })

  it.each([
    { mode: 'production' },
    { mode: 'development' },
    { mode: 'development', policyCombine: 'first-applicable' },
  ] as const)('names every row that no table can be built with, not only the first: %j', async (config) => {
    const adapter = new Planted()
    adapter.extraPolicies.push(
      ...([null, VALID, { ...VALID, id: 'ruleless', rules: 'none' }] as unknown as AccessControl.IPolicy[]),
    )
    adapter.extraRoles.push(
      ...([
        { ...INVALID_ROLE, inherits: 'good' },
        null,
        { id: 7, permissions: [] },
      ] as unknown as AccessControl.IRole[]),
    )
    const heard: unknown[] = []
    const onPolicyError = (_err: Error, policyId: string) => heard.push(policyId)
    const engine = new IamEngine({ ...config, adapter, hooks: { onPolicyError } })
    const err = await preloadFailure(engine.preload({ validator: true }))
    expect(metaOf(err, 'IAM_ENGINE_PRELOAD_VALIDATION_FAILED')).toEqual({
      count: 5,
      problems: [
        'policy at index 0: Policy must be a non-null object',
        'policy "ruleless": Policy must have a "rules" array',
        expect.stringMatching(/^role "bad": .*control characters; "inherits" must be an array/),
        'role at index 1: Role must be a non-null object',
        'role at index 2: Role must have a non-empty string "id"; "name" must be text with a character other than white space, which the SQL stores refuse',
      ],
    })
    // Each list is refused as it loads, so each is reported: the policies by the row, the roles as the RBAC policy.
    expect([...heard].sort()).toEqual(['<unnamed>', '__rbac__'])
  })

  it('throws what else keeps the checks from being ready, once every row is valid', async () => {
    const failed = new Error('no table')
    const args = {
      loadForChecks: () => Promise.reject(failed),
      loadPolicies: async () => [VALID],
      loadRoles: async () => [],
    }
    for (const loadValidator of [true, false]) {
      await expect(preloadEngine({ ...args, loadValidator })).rejects.toBe(failed)
    }
  })

  it('gives every reason a row is refused for', async () => {
    const adapter = new Planted()
    const permissions = ['read\n', 'write\n'].map((action) => ({ action, resource: 'post' }))
    adapter.extraRoles.push({ ...INVALID_ROLE, permissions })
    const err = await preloadFailure(engineOn(adapter).preload({ validator: true }))
    const { problems } = metaOf(err, 'IAM_ENGINE_PRELOAD_VALIDATION_FAILED')
    const reasons = problems.filter((p) => p.startsWith('role ')).map((p) => p.split('; ').length)
    expect(reasons).toEqual([2])
  })

  it('reports the errors on an offending row, not its warnings', async () => {
    const adapter = new Planted()
    adapter.extraPolicies.push({
      ...INVALID,
      rules: [
        { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'god', priority: 1, resources: ['*'] },
        deny('read\n'),
      ],
    })
    const err = await preloadFailure(engineOn(adapter).preload({ validator: true }))
    const meta = metaOf(err, 'IAM_ENGINE_PRELOAD_VALIDATION_FAILED')
    expect(meta.problems.some((p) => p.includes('control characters'))).toBe(true)
    expect(meta.problems.some((p) => p.includes('broadest possible grant'))).toBe(false)
  })

  it('a clean store preloads with the flag on', async () => {
    const adapter = new Planted()
    await adapter.savePolicy(VALID)
    await expect(engineOn(adapter).preload({ validator: true })).resolves.toBeUndefined()
  })
})

// Each stored role was checked alone, so what is wrong only between roles passed: a parent misspelt in `inherits`, two
// rows with one id, a chain longer than the engine follows. A deny aimed at the parent then stops applying to whoever
// holds the child, and preload said the store was sound.
describe('preload({ validator: true }) checks the roles against each other', () => {
  const role = (id: string, inherits: string[] = []): AccessControl.IRole => ({
    id,
    inherits,
    name: id,
    permissions: [{ action: 'read', resource: 'post' }],
  })

  it('names a role whose parent does not exist', async () => {
    const adapter = new Planted()
    adapter.extraRoles.push(role('member'), role('contractor', ['membr']))
    const err = await preloadFailure(engineOn(adapter).preload({ validator: true }))
    expect(metaOf(err, 'IAM_ENGINE_PRELOAD_VALIDATION_FAILED')).toEqual({
      count: 1,
      problems: ['role "contractor": Role "contractor" inherits from "membr" which does not exist'],
    })
  })

  it('names a role id stored twice', async () => {
    const adapter = new Planted()
    adapter.extraRoles.push(role('member'), role('member'))
    const err = await preloadFailure(engineOn(adapter).preload({ validator: true }))
    expect(metaOf(err, 'IAM_ENGINE_PRELOAD_VALIDATION_FAILED')).toEqual({
      count: 1,
      problems: ['role "member": Duplicate role ID "member"'],
    })
  })

  it('names a role that inherits from further up than the engine follows', async () => {
    const adapter = new Planted()
    const chain = Array.from({ length: 120 }, (_, i) => role(`r${i}`, i === 0 ? [] : [`r${i - 1}`]))
    adapter.extraRoles.push(...chain)
    const err = await preloadFailure(engineOn(adapter).preload({ validator: true }))
    const meta = metaOf(err, 'IAM_ENGINE_PRELOAD_VALIDATION_FAILED')
    expect(meta.count).toBeGreaterThan(0)
    expect(meta.problems.every((p) => /^role "r\d+": Role "r\d+" inherits "r\d+" from more than/.test(p))).toBe(true)
  })

  it("joins a role's own errors and its errors against the others into one line", async () => {
    const adapter = new Planted()
    adapter.extraRoles.push({ ...INVALID_ROLE, inherits: ['missing'] })
    const err = await preloadFailure(engineOn(adapter).preload({ validator: true }))
    const { count, problems } = metaOf(err, 'IAM_ENGINE_PRELOAD_VALIDATION_FAILED')
    expect(count).toBe(1)
    expect(problems[0]).toMatch(/^role "bad": .*control characters.*; Role "bad" inherits from "missing"/)
  })

  it('CONTROL: roles that inherit from each other as they should preload', async () => {
    const adapter = new Planted()
    adapter.extraRoles.push(role('member'), role('contractor', ['member']))
    await expect(engineOn(adapter).preload({ validator: true })).resolves.toBeUndefined()
  })
})

// The validator's warnings, the address spelling a deny on `environment.ip` can miss among them, reached an app only
// through validatePolicy. preload({ validator: true }) checked every stored row and kept them to itself.
describe('preload({ validator: true }) says which stored rows have warnings', () => {
  const broad = (id: string): AccessControl.IPolicy => ({
    ...VALID,
    id,
    rules: [{ actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'god', priority: 1, resources: ['*'] }],
  })

  function preloadWarned(adapter: Planted): Promise<string[]> {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    return engineOn(adapter)
      .preload({ validator: true })
      .then(() => warn.mock.calls.map((args) => args.map(String).join(' ')))
      .finally(() => warn.mockRestore())
  }

  it('in one line, naming the row and the warning', async () => {
    const adapter = new Planted()
    adapter.extraPolicies.push(broad('everything'))
    const lines = await preloadWarned(adapter)
    expect(lines).toHaveLength(1)
    expect(lines[0]).toMatch(/1 stored row has warnings.*policy "everything": .*broadest possible grant/)
  })

  it('counts every such row and names at most ten', async () => {
    const adapter = new Planted()
    for (let i = 0; i < 12; i++) adapter.extraPolicies.push(broad(`broad-${i}`))
    const lines = await preloadWarned(adapter)
    expect(lines).toHaveLength(1)
    expect(lines[0]).toContain('12 stored rows have warnings')
    expect(lines[0]?.match(/policy "broad-/g)).toHaveLength(10)
  })

  it('names a role that only the check across roles warns about', async () => {
    const adapter = new Planted()
    adapter.extraRoles.push({
      id: 'a',
      inherits: ['b'],
      name: 'a',
      permissions: [{ action: 'read', resource: 'post' }],
    })
    adapter.extraRoles.push({
      id: 'b',
      inherits: ['a'],
      name: 'b',
      permissions: [{ action: 'read', resource: 'post' }],
    })
    const lines = await preloadWarned(adapter)
    expect(lines).toHaveLength(1)
    expect(lines[0]).toMatch(/role "a": Circular inheritance/)
  })

  it('CONTROL: a store with no warnings logs nothing', async () => {
    const adapter = new Planted()
    await adapter.savePolicy(VALID)
    expect(await preloadWarned(adapter)).toEqual([])
  })

  it('CONTROL: without the flag nothing is checked, so nothing is said', async () => {
    const adapter = new Planted()
    adapter.extraPolicies.push(broad('everything'))
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      await engineOn(adapter).preload()
      expect(warn).not.toHaveBeenCalled()
    } finally {
      warn.mockRestore()
    }
  })
})
