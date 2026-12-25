import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

// deletePolicy and deleteRole refuse an id over 1,024 characters, so a row saved with one could never be deleted
// through the engine. The write paths now refuse it too. Reads and the validators take what a store holds.

const policy = (id: string): AccessControl.IPolicy => ({ algorithm: 'deny-overrides', id, name: 'p', rules: [] })
const role = (id: string): AccessControl.IRole => ({ id, name: 'r', permissions: [] })
const engine = () => new IamEngine({ adapter: new IamMemoryAdapter(), mode: 'production' })
const TOO_LONG = 'x'.repeat(1025)
const LONGEST = 'x'.repeat(1024)
const refusal = { code: 'IAM_ENGINE_PARAM_INVALID', meta: { length: 1025, name: 'id', reason: 'too-long' } }

describe('an id over 1,024 characters', () => {
  it('is refused by savePolicy, which writes nothing', async () => {
    const e = engine()
    await expect(e.admin.savePolicy(policy(TOO_LONG))).rejects.toMatchObject(refusal)
    expect(await e.admin.listPolicies()).toEqual([])
  })

  it('is refused by saveRole, which writes nothing', async () => {
    const e = engine()
    await expect(e.admin.saveRole(role(TOO_LONG))).rejects.toMatchObject(refusal)
    expect(await e.admin.listRoles()).toEqual([])
  })

  it('is refused by import, which writes nothing', async () => {
    const e = engine()
    const snapshot = {
      exportedAt: new Date(0).toISOString(),
      policies: [],
      roles: [role(TOO_LONG)],
      schemaVersion: 1 as const,
    }
    // The refusal names the row by its place in the snapshot.
    await expect(e.admin.import(snapshot)).rejects.toMatchObject({
      ...refusal,
      meta: { ...refusal.meta, name: 'roles[0].id' },
    })
    expect(await e.admin.listRoles()).toEqual([])
  })
})

describe('an id of exactly 1,024 characters', () => {
  it('saves and deletes', async () => {
    const e = engine()
    await e.admin.savePolicy(policy(LONGEST))
    await e.admin.saveRole(role(LONGEST))
    await e.admin.deletePolicy(LONGEST)
    await e.admin.deleteRole(LONGEST)
    expect([await e.admin.listPolicies(), await e.admin.listRoles()]).toEqual([[], []])
  })
})
