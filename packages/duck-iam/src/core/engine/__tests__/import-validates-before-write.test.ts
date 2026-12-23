import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { hasIamErrorCode, type IamError, metaOf } from '../../errors'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

const goodPolicy = (id: string): AccessControl.IPolicy => ({
  id,
  name: id,
  algorithm: 'deny-overrides',
  rules: [
    { id: `${id}-r`, effect: 'deny', priority: 1, actions: ['read'], resources: ['post'], conditions: { all: [] } },
  ],
})

const goodRole = (id: string): AccessControl.IRole => ({ id, name: id, permissions: [] })

function engineWith(policies: AccessControl.IPolicy[], roles: AccessControl.IRole[] = []) {
  const adapter = new IamMemoryAdapter({ assignments: {}, policies, roles })
  return { adapter, engine: new IamEngine({ adapter }) }
}

const snapshot = (policies: unknown[], roles: unknown[] = []) => ({ schemaVersion: 1, policies, roles }) as never

describe('admin.import validates the whole snapshot before writing', () => {
  it.each([
    ['policy', [goodPolicy('p1'), goodPolicy('p2'), { id: 'broken' }], [goodRole('r1')]],
    ['role', [goodPolicy('p1')], [goodRole('r1'), goodRole('r2'), { id: 'broken' }]],
  ])('a bad %s late in the list writes none of the earlier rows', async (_kind, policies, roles) => {
    const { adapter, engine } = engineWith([])
    await expect(engine.admin.import(snapshot(policies, roles))).rejects.toThrow('IAM_VALIDATION_FAILED')
    expect(await adapter.listPolicies()).toHaveLength(0)
    expect(await adapter.listRoles()).toHaveLength(0)
  })

  it('replace mode does not delete the existing set when the incoming set is invalid', async () => {
    const { adapter, engine } = engineWith([goodPolicy('existing')])
    await expect(engine.admin.import(snapshot([{ id: 'broken' }]), { mode: 'replace' })).rejects.toThrow()
    const remaining = await adapter.listPolicies()
    expect(remaining.map((p) => p.id)).toEqual(['existing'])
  })

  // SECURITY: the adapter stores a copy, which holds only an object's own enumerable data. Checked as given, a condition
  // written as a class passed and was stored as `{}`, after replace mode had deleted the stored rows.
  it('replace mode refuses a row whose copy would lose its condition, before it deletes anything', async () => {
    class OwnerOnly {
      get field(): string {
        return 'resource.attributes.ownerId'
      }
      get operator(): string {
        return 'eq'
      }
      get value(): string {
        return '$subject.id'
      }
    }
    const { adapter, engine } = engineWith([goodPolicy('existing')])
    const incoming = goodPolicy('incoming')
    const lossy = {
      ...incoming,
      rules: incoming.rules.map((rule) => ({ ...rule, conditions: { all: [new OwnerOnly()] } })),
    }
    await expect(engine.admin.import(snapshot([lossy]), { mode: 'replace' })).rejects.toThrow('IAM_VALIDATION_FAILED')
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['existing'])
  })

  // 6.0.0 threw the runtime's own error for these from the adapter's save, after replace mode had deleted the stored rows.
  it.each<[string, () => unknown]>([
    [
      'a bigint in metadata, which JSON cannot write',
      () => {
        const incoming = goodPolicy('incoming')
        return { ...incoming, rules: incoming.rules.map((rule) => ({ ...rule, metadata: { n: 1n } })) }
      },
    ],
    ['no copy, being a Proxy', () => new Proxy(goodPolicy('incoming'), {})],
  ])('replace mode refuses a row with %s, before it deletes anything', async (_label, incoming) => {
    const { adapter, engine } = engineWith([goodPolicy('existing')])
    const err = await engine.admin.import(snapshot([incoming()]), { mode: 'replace' }).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')).toBe(true)
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['existing'])
  })

  it('a valid snapshot still applies in full', async () => {
    const { adapter, engine } = engineWith([])
    const incoming = snapshot([goodPolicy('p1'), goodPolicy('p2')], [goodRole('r1'), goodRole('r2')])
    expect(await engine.admin.import(incoming)).toMatchObject({ policiesAdded: 2, rolesAdded: 2 })
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(['p1', 'p2'])
    expect((await adapter.listRoles()).map((r) => r.id)).toEqual(['r1', 'r2'])
  })

  it('replace mode leaves exactly the incoming rows', async () => {
    const ids = ['drop-1', 'keep-1', 'drop-2', 'keep-2', 'keep-3', 'drop-3']
    const kept = ids.filter((id) => id.startsWith('keep'))
    const { adapter, engine } = engineWith(ids.map(goodPolicy), ids.map(goodRole))
    const result = await engine.admin.import(snapshot(kept.map(goodPolicy), kept.map(goodRole)), { mode: 'replace' })
    expect(result).toEqual({ policiesAdded: 3, policiesDeleted: 3, rolesAdded: 3, rolesDeleted: 3 })
    expect((await adapter.listPolicies()).map((p) => p.id)).toEqual(kept)
    expect((await adapter.listRoles()).map((r) => r.id)).toEqual(kept)
  })

  it.each([
    ['policies', snapshot({} as never)],
    ['roles', snapshot([], {} as never)],
  ])('rejects a non-array %s field before touching the adapter', async (field, bad) => {
    const { adapter, engine } = engineWith([goodPolicy('existing')])
    const err = await engine.admin.import(bad, { mode: 'replace' }).then(
      () => {
        throw new Error('expected import() to throw')
      },
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_ENGINE_SNAPSHOT_FIELD_INVALID')).toBe(true)
    expect(
      metaOf(err as IamError<'IAM_ENGINE_SNAPSHOT_FIELD_INVALID'>, 'IAM_ENGINE_SNAPSHOT_FIELD_INVALID').field,
    ).toBe(field)
    expect(await adapter.listPolicies()).toHaveLength(1)
  })
})
