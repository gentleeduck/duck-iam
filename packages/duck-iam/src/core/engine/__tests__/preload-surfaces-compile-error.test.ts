import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

// A table that cannot be built denies every check, so boot and the health probe must both say so. A role count is
// never such a reason.
const rolesOf = (n: number): AccessControl.IRole[] =>
  Array.from({ length: n }, (_, i) => ({
    id: `role-${i}`,
    name: `Role ${i}`,
    permissions: [{ action: 'read', resource: 'post' }],
  }))

/** `rules` missing: impossible by type but possible from a stored row, which is what the cast manufactures. */
const MALFORMED = { algorithm: 'deny-overrides', id: 'bad', name: 'bad' } as unknown as AccessControl.IPolicy

describe.each(['development', 'production'] as const)('mode: %s', (mode) => {
  const engineOf = (policies: AccessControl.IPolicy[], roles: AccessControl.IRole[]) =>
    new IamEngine({ adapter: new IamMemoryAdapter({ assignments: {}, policies, roles }), mode })

  it('a policy the table cannot compile fails preload and turns the health check red', async () => {
    await expect(engineOf([MALFORMED], rolesOf(1)).preload()).rejects.toThrow()
    const health = await engineOf([MALFORMED], rolesOf(1)).healthCheck()
    expect(health.ok).toBe(false)
    expect(health.lastError).toBe('IAM_POLICY_COMPILE_FAILED')
  })

  // Walked as a list, the text 'viewer' is six parents, one of them the role `v`.
  it('a role that inherits by text grants nobody anything, and says so', async () => {
    const roles = [
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'editor', inherits: 'viewer', name: 'Editor', permissions: [{ action: 'edit', resource: 'post' }] },
      { id: 'v', name: 'V', permissions: [{ action: 'delete', resource: 'post' }] },
    ] as unknown as AccessControl.IRole[]
    const engine = new IamEngine({ adapter: new IamMemoryAdapter({ assignments: { u1: ['editor'] }, roles }), mode })
    for (const action of ['delete', 'read', 'edit']) {
      expect(await engine.can('u1', action, { attributes: {}, type: 'post' }), action).toBe(false)
    }
    expect(await engine.healthCheck()).toMatchObject({ lastError: 'IAM_POLICY_COMPILE_FAILED', ok: false })
    await expect(engineOf([], roles).preload()).rejects.toThrow()
  })

  it.each([1, 32, 33, 1_000])('%i roles preload, report healthy and say nothing', async (count) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const engine = engineOf([], rolesOf(count))
      // Development mode warns about itself when an engine is built; only what follows counts.
      warn.mockClear()
      await expect(engine.preload()).resolves.toBeUndefined()
      const health = await engine.healthCheck()
      expect(health.ok).toBe(true)
      expect(health.compiledTable).toBeUndefined()
      expect(warn).not.toHaveBeenCalled()
    } finally {
      warn.mockRestore()
    }
  })
})
