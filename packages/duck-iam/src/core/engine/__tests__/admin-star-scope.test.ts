import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl, IamAdapter } from '../../types'
import { IamEngine } from '../engine'

// On an assignment `'*'` is matched literally and grants nothing, so admin refuses it in the pre-pass before any
// write. Revoking or moving a `'*'` row must stay open.
function engineWith() {
  const adapter = new IamMemoryAdapter<string, string, string, string>({
    roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'post' }] }],
  })
  return { adapter, engine: new IamEngine({ adapter, mode: 'development' }) }
}

describe('admin refuses a "*" scope on a grant', () => {
  it('rejects the single-row assign', async () => {
    const { adapter, engine } = engineWith()
    await expect(engine.admin.assignRole('u1', 'reader', '*')).rejects.toThrow('IAM_SCOPE_INVALID')
    expect(await adapter.getSubjectScopedRoles('u1')).toEqual([])
  })

  it('rejects the whole batch before writing any row', async () => {
    const { adapter, engine } = engineWith()
    await expect(
      engine.admin.assignRoles([
        { roleId: 'reader', scope: 'org-1', subjectId: 'u1' },
        { roleId: 'reader', scope: '*', subjectId: 'u2' },
      ]),
    ).rejects.toThrow('IAM_SCOPE_INVALID')
    // The good row before the bad one has not landed, so retrying the fixed batch cannot double-apply it.
    expect(await adapter.getSubjectScopedRoles('u1')).toEqual([])
    expect(await adapter.getSubjectScopedRoles('u2')).toEqual([])
  })

  it('rejects a "*" destination on updateAssignmentScope', async () => {
    const { engine } = engineWith()
    await expect(engine.admin.updateAssignmentScope('u1', 'reader', 'org-1', '*')).rejects.toThrow('IAM_SCOPE_INVALID')
  })

  // Controls, and the directions that must stay open.
  it('accepts an ordinary scope, singly and in a batch', async () => {
    const { adapter, engine } = engineWith()
    await engine.admin.assignRole('u1', 'reader', 'org-1')
    await engine.admin.assignRoles([{ roleId: 'reader', scope: 'org-2', subjectId: 'u2' }])
    expect(await adapter.getSubjectScopedRoles('u1')).toEqual([{ role: 'reader', scope: 'org-1' }])
    expect(await adapter.getSubjectScopedRoles('u2')).toEqual([{ role: 'reader', scope: 'org-2' }])
  })

  it('accepts an omitted scope, which is how a global grant is spelled', async () => {
    const { adapter, engine } = engineWith()
    await engine.admin.assignRole('u1', 'reader')
    expect(await adapter.getSubjectRoles('u1')).toEqual(['reader'])
  })

  it('still revokes a "*" row, singly and in a batch', async () => {
    const { engine } = engineWith()
    await expect(engine.admin.revokeRole('u1', 'reader', '*')).resolves.not.toThrow()
    await expect(engine.admin.revokeRoles([{ roleId: 'reader', scope: '*', subjectId: 'u1' }])).resolves.toMatchObject({
      applied: 1,
    })
  })

  it('still moves a "*" row off, which is the repair path', async () => {
    const { engine } = engineWith()
    await expect(engine.admin.updateAssignmentScope('u1', 'reader', '*', 'org-1')).resolves.not.toThrow()
  })
})

// SECURITY: an adapter with no `getSubjectScopedRoles` never shows the engine a scoped grant, so a grant written in a
// scope, such as a suspension held there, would never apply. The admin refuses to write one, before any row.
describe('admin refuses a scoped grant the adapter cannot read back', () => {
  /** Keeps grants as it is told, but has no `getSubjectScopedRoles`, as the skeleton of adapters-runtime.md had none. */
  class NoScopedReads implements IamAdapter.IAdapter {
    readonly grants: { roleId: string; scope?: string; subjectId: string }[] = []
    async listPolicies(): Promise<AccessControl.IPolicy[]> {
      return []
    }
    async getPolicy(): Promise<AccessControl.IPolicy | null> {
      return null
    }
    async savePolicy(): Promise<void> {}
    async deletePolicy(): Promise<void> {}
    async listRoles(): Promise<AccessControl.IRole[]> {
      return [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'post' }] }]
    }
    // A batch grant asks for each role before its first write, so this answers as `listRoles` does.
    async getRole(id: string): Promise<AccessControl.IRole | null> {
      return (await this.listRoles()).find((r) => r.id === id) ?? null
    }
    async saveRole(): Promise<void> {}
    async deleteRole(): Promise<void> {}
    async getSubjectRoles(subjectId: string): Promise<string[]> {
      return this.grants.filter((g) => g.subjectId === subjectId && g.scope === undefined).map((g) => g.roleId)
    }
    async assignRole(subjectId: string, roleId: string, scope?: string): Promise<void> {
      this.grants.push({ roleId, subjectId, ...(scope === undefined ? {} : { scope }) })
    }
    async revokeRole(subjectId: string, roleId: string, scope?: string): Promise<void> {
      const at = this.grants.findIndex((g) => g.subjectId === subjectId && g.roleId === roleId && g.scope === scope)
      if (at !== -1) this.grants.splice(at, 1)
    }
    async getSubjectAttributes(): Promise<Record<string, never>> {
      return {}
    }
    async setSubjectAttributes(): Promise<void> {}
  }
  const blind = () => {
    const adapter = new NoScopedReads()
    return { adapter, engine: new IamEngine({ adapter, mode: 'development' }) }
  }

  it('refuses the single-row assign, and a batch before any row', async () => {
    const { adapter, engine } = blind()
    await expect(engine.admin.assignRole('u1', 'reader', 'org-1')).rejects.toThrow('IAM_ASSIGN_OPTIONS_UNSUPPORTED')
    await expect(
      engine.admin.assignRoles([
        { roleId: 'reader', subjectId: 'u1' },
        { roleId: 'reader', scope: 'org-1', subjectId: 'u2' },
      ]),
    ).rejects.toThrow('IAM_ASSIGN_OPTIONS_UNSUPPORTED')
    expect(adapter.grants).toEqual([])
  })

  it('refuses a move into a scope, singly and in a batch', async () => {
    const { adapter, engine } = blind()
    await engine.admin.assignRole('u1', 'reader')
    await expect(engine.admin.updateAssignmentScope('u1', 'reader', undefined, 'org-1')).rejects.toThrow(
      'IAM_ASSIGN_OPTIONS_UNSUPPORTED',
    )
    await expect(
      engine.admin.moveRoleScopes([{ roleId: 'reader', subjectId: 'u1', toScope: 'org-1' }]),
    ).rejects.toThrow('IAM_ASSIGN_OPTIONS_UNSUPPORTED')
    expect(adapter.grants).toEqual([{ roleId: 'reader', subjectId: 'u1' }])
  })

  // Controls: what it can read back is written, and a revoke by scope stays open.
  it('writes a global grant, and revokes by scope', async () => {
    const { adapter, engine } = blind()
    await engine.admin.assignRole('u1', 'reader')
    await engine.admin.assignRoles([{ roleId: 'reader', subjectId: 'u2' }])
    await expect(engine.admin.revokeRole('u1', 'reader', 'org-1')).resolves.not.toThrow()
    expect(adapter.grants).toEqual([
      { roleId: 'reader', subjectId: 'u1' },
      { roleId: 'reader', subjectId: 'u2' },
    ])
    expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(true)
  })
})
