import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { hasIamErrorCode, type IamError, metaOf } from '../../errors'
import { MAX_INHERITANCE_DEPTH } from '../../rbac'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

// A person holds every role their own roles inherit. When that list was cut short at 32 levels, the roles below the cut
// still granted everything, and a deny on the role above it never applied.

const POST = { attributes: {}, type: 'post' }
const READ_POST = [{ action: 'read', resource: 'post' }]

/** `staff` inherits its way up to `banned`, which is `levels` above it. `editor` stands on its own. */
function catalog(levels: number): AccessControl.IRole[] {
  const id = (level: number) => (level === 0 ? 'staff' : level === levels ? 'banned' : `step-${level}`)
  return [
    { id: 'editor', name: 'Editor', permissions: READ_POST },
    ...Array.from({ length: levels + 1 }, (_, level) => ({
      id: id(level),
      name: id(level),
      permissions: level === 0 ? READ_POST : [],
      ...(level < levels && { inherits: [id(level + 1)] }),
    })),
  ]
}

const DENIES: Record<string, AccessControl.IPolicy> = {
  'a condition on `subject.roles`': {
    algorithm: 'deny-overrides',
    id: 'ban',
    name: 'Ban',
    rules: [
      { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'ok', priority: 0, resources: ['*'] },
      {
        actions: ['*'],
        conditions: { all: [{ field: 'subject.roles', operator: 'contains', value: 'banned' }] },
        effect: 'deny',
        id: 'no',
        priority: 0,
        resources: ['*'],
      },
    ],
  },
  '`targets.roles`': {
    algorithm: 'deny-overrides',
    id: 'ban',
    name: 'Ban',
    rules: [{ actions: ['*'], conditions: { all: [] }, effect: 'deny', id: 'no', priority: 0, resources: ['*'] }],
    targets: { roles: ['banned'] },
  },
}

const ENGINES: Record<string, { mode: AccessControl.Mode; policyCombine?: AccessControl.PolicyCombine }> = {
  production: { mode: 'production' },
  development: { mode: 'development' },
  'first-applicable': { mode: 'development', policyCombine: 'first-applicable' },
}

const CASES = Object.keys(ENGINES).flatMap((engine) => Object.keys(DENIES).map((deny) => ({ deny, engine })))

function build(levels: number, name: string, deny: string, scope?: string) {
  const adapter = new IamMemoryAdapter({ policies: [DENIES[deny] as AccessControl.IPolicy], roles: catalog(levels) })
  const errors: Error[] = []
  const failures: unknown[] = []
  const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
    adapter,
    ...ENGINES[name],
    hooks: {
      onDeny: (_req, decision) => {
        failures.push(decision.failure)
      },
      onError: (err) => {
        errors.push(err)
      },
    },
  })
  return {
    engine,
    errors,
    failures,
    ready: Promise.all([adapter.assignRole('u1', 'staff', scope), adapter.assignRole('u2', 'editor')]),
  }
}

const metas = (errors: Error[]) =>
  errors.map((err) => metaOf(err as IamError<'IAM_INHERITANCE_TOO_DEEP'>, 'IAM_INHERITANCE_TOO_DEEP'))
const TOO_DEEP = { inherited: 'banned', limit: MAX_INHERITANCE_DEPTH, roleId: 'staff' }

describe.each(CASES)('$engine: a deny by $deny', ({ deny, engine: name }) => {
  it('applies to whoever inherits the role over as many levels as are allowed', async () => {
    const { engine, errors, failures, ready } = build(MAX_INHERITANCE_DEPTH, name, deny)
    await ready
    expect(await engine.getEffectiveRoles('u1')).toHaveLength(MAX_INHERITANCE_DEPTH + 1)
    expect(await engine.can('u1', 'read', POST)).toBe(false)
    // Denied by the policy, not by a failure.
    expect(errors).toEqual([])
    expect(failures).toEqual([undefined])
  })

  it('is not missed one level further up: every check is refused and says why', async () => {
    const { engine, errors, failures, ready } = build(MAX_INHERITANCE_DEPTH + 1, name, deny)
    await ready
    expect(await engine.can('u1', 'read', POST)).toBe(false)
    expect(await engine.check('u1', 'read', POST)).toSatisfy((r) => r === false || r.allowed === false)
    expect(Object.values(await engine.permissions('u1', [{ action: 'read', resource: 'post' }]))).toEqual([false])
    expect(metas(errors)).toEqual([TOO_DEEP, TOO_DEEP, TOO_DEEP])
    expect(failures).toEqual(['resolution', 'resolution', 'resolution'])
    await expect(engine.getEffectiveRoles('u1')).rejects.toThrow('IAM_INHERITANCE_TOO_DEEP')
  })

  it('is not missed for a role held in one scope', async () => {
    const { engine, errors, ready } = build(MAX_INHERITANCE_DEPTH + 1, name, deny, 'org-1')
    await ready
    expect(await engine.can('u1', 'read', POST, undefined, 'org-1')).toBe(false)
    expect(metas(errors)).toEqual([TOO_DEEP])
  })

  it('leaves everybody else alone', async () => {
    const { engine, errors, ready } = build(MAX_INHERITANCE_DEPTH + 1, name, deny)
    await ready
    expect(await engine.can('u2', 'read', POST)).toBe(true)
    expect(errors).toEqual([])
  })
})

it('explain() refuses as well, instead of tracing an allow the engine would not give', async () => {
  const adapter = new IamMemoryAdapter({ roles: catalog(MAX_INHERITANCE_DEPTH + 1) })
  await adapter.assignRole('u1', 'staff')
  const engine = new IamEngine({ adapter, mode: 'development' })
  await expect(engine.explain('u1', 'read', POST)).rejects.toSatisfy((err) =>
    hasIamErrorCode(err, 'IAM_INHERITANCE_TOO_DEEP'),
  )
})

it('lets the person back in once the chain is shorter', async () => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  const adapter = new IamMemoryAdapter({ roles: catalog(MAX_INHERITANCE_DEPTH + 1) })
  await adapter.assignRole('u1', 'staff')
  const engine = new IamEngine({ adapter, mode: 'production' })
  expect(await engine.can('u1', 'read', POST)).toBe(false)
  await engine.admin.saveRole({ id: 'step-1', name: 'step-1', permissions: [] })
  expect(await engine.can('u1', 'read', POST)).toBe(true)
})
