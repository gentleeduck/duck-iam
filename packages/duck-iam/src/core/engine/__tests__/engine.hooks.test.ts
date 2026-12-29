import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl, IamRequest } from '../../types'
import { IamEngine } from '../engine'
import { emitMetrics, safeHookCall } from '../engine.hooks'
import type { IamEngineTypes } from '../engine.types'

describe('safeHookCall', () => {
  it('awaits + returns void on normal completion', async () => {
    const fn = vi.fn(async () => {})
    await safeHookCall(fn, 'onAfter')
    expect(fn).toHaveBeenCalled()
  })

  it('swallows sync throws so the calling decision stays uncorrupted', async () => {
    const fn = () => {
      throw new Error('boom')
    }
    await expect(safeHookCall(fn, 'onError')).resolves.toBeUndefined()
  })

  it('swallows async rejects', async () => {
    const fn = async () => {
      throw new Error('boom')
    }
    await expect(safeHookCall(fn, 'onMetrics')).resolves.toBeUndefined()
  })

  it('survives a console.error that itself throws (closed-stdout case)', async () => {
    const orig = console.error
    console.error = () => {
      throw new Error('stdout closed')
    }
    try {
      const fn = () => {
        throw new Error('boom')
      }
      await expect(safeHookCall(fn, 'onError')).resolves.toBeUndefined()
    } finally {
      console.error = orig
    }
  })
})

describe('emitMetrics', () => {
  it('no-ops when no hook configured', () => {
    expect(() => emitMetrics({}, fakeReq(), true, 0, false, 'production')).not.toThrow()
  })

  it('passes through the request shape', () => {
    const onMetrics = vi.fn()
    emitMetrics({ onMetrics }, fakeReq('alice', 'read', 'post'), true, performance.now() - 10, false, 'development')
    expect(onMetrics).toHaveBeenCalledWith(
      expect.objectContaining({
        subjectId: 'alice',
        action: 'read',
        resource: 'post',
        allowed: true,
        mode: 'development',
        failOpen: false,
      }),
    )
    expect(onMetrics.mock.calls[0]?.[0].durationMs).toBeGreaterThanOrEqual(0)
  })

  it('swallows hook throws (preserves fail-closed deny path)', () => {
    const onMetrics = () => {
      throw new Error('boom')
    }
    expect(() => emitMetrics({ onMetrics }, fakeReq(), false, 0, true, 'production')).not.toThrow()
  })
})

function fakeReq(subjectId = 's', action = 'a', resourceType = 'r'): IamRequest.IAccessRequest<string, string, string> {
  return {
    subject: { id: subjectId, roles: [], attributes: {} },
    action,
    resource: { type: resourceType, attributes: {} },
  }
}

// A hook given as a method of a class instance reads its own fields through `this`. Taken off the hooks object and
// called bare, `this` was undefined, so `onPolicyError` and `onMetrics` threw, and the throw was swallowed with no log.
describe('hooks of a class instance keep `this`, and a throwing onPolicyError is logged once', () => {
  // Its fields are private, as the engine refuses a hooks object with a key that names no hook.
  class Tracker {
    readonly #seen: { policyErrors: string[]; metrics: string[] }
    constructor(seen: { policyErrors: string[]; metrics: string[] }) {
      this.#seen = seen
    }
    onPolicyError(err: Error, policyId: string): void {
      this.#seen.policyErrors.push(`${policyId}|${err.message.slice(0, 40)}`)
    }
    onMetrics(m: { action: string }): void {
      this.#seen.metrics.push(m.action)
    }
  }

  const policies = (): AccessControl.IPolicy[] => [
    {
      algorithm: 'deny-overrides',
      id: 'guard',
      name: 'Guard',
      rules: [{ actions: ['*'], conditions: { all: [] }, effect: 'deny', id: 'd', priority: 0, resources: ['*'] }],
      targets: { roles: ['ghost'] },
    },
  ]

  it.each(['production', 'development'] as const)('%s', async (mode) => {
    const seen = { metrics: [] as string[], policyErrors: [] as string[] }
    const hooks = new Tracker(seen)
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({
        assignments: { u1: ['viewer'] },
        policies: policies(),
        roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
      }),
      hooks: hooks as unknown as IamEngineTypes.IHooks,
      mode,
    })
    await engine.can('u1', 'read', { attributes: {}, type: 'post' })
    expect(seen.policyErrors.length).toBe(1)
    expect(seen.policyErrors[0]).toContain('guard|')
    expect(seen.metrics).toEqual(['read'])
  })

  it('logs an onPolicyError that throws, once per hook', async () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({
          assignments: { u1: ['viewer'] },
          policies: [...policies(), { ...(policies()[0] as AccessControl.IPolicy), id: 'guard-2' }],
          roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
        }),
        hooks: {
          onPolicyError: () => {
            throw new Error('tracker down')
          },
        },
      })
      expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(true)
      const logged = error.mock.calls.filter((call) => String(call[0]).includes('onPolicyError'))
      expect(logged.length).toBe(1)
    } finally {
      error.mockRestore()
    }
  })
})
