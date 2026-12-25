import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

// The engine reads what a failed call rejected with: whether it is an Error, its code, its text. A value that throws
// when it is read, such as a proxy or an error whose `code` is a throwing getter, threw again inside the engine. A
// check then rejected instead of denying, and from an admin write the throw left a rejection nobody handled, which
// ends Node. Now a check denies and reports, and an admin write rejects for its caller alone.

const POST = { attributes: {}, id: 'p1', type: 'post' }
const ROLES: AccessControl.IRole[] = [{ id: 'reader', name: 'R', permissions: [{ action: 'read', resource: 'post' }] }]

const thrower = (): never => {
  throw new Error('read me not')
}
const UNREADABLE = [
  [
    'a proxy that throws on every read',
    () =>
      new Proxy(
        {},
        { get: thrower, getOwnPropertyDescriptor: thrower, getPrototypeOf: thrower, has: thrower, ownKeys: thrower },
      ),
  ],
  [
    'an error whose fields throw',
    () =>
      Object.defineProperties(new Error('x'), {
        code: { get: thrower },
        meta: { get: thrower },
        name: { get: thrower },
      }),
  ],
] as const

/** A memory store whose `method` rejects with `value`, after `ms` when given, and works otherwise. */
function rejecting(method: string, value: () => unknown, ms?: number): IamMemoryAdapter {
  const inner = new IamMemoryAdapter({ assignments: { u1: ['reader'] }, roles: ROLES })
  return new Proxy(inner, {
    get(target, prop, receiver) {
      const own = Reflect.get(target, prop, receiver)
      if (prop !== method) return typeof own === 'function' ? own.bind(target) : own
      return () =>
        ms === undefined
          ? Promise.reject(value())
          : new Promise((_resolve, reject) => setTimeout(() => reject(value()), ms))
    },
  })
}

const unhandled: unknown[] = []
const onUnhandled = (reason: unknown): void => {
  unhandled.push(reason)
}
beforeEach(() => {
  unhandled.length = 0
  process.on('unhandledRejection', onUnhandled)
})
afterEach(() => {
  process.off('unhandledRejection', onUnhandled)
})
const settle = (ms = 20): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms))

describe.each(UNREADABLE)('a rejection with %s', (_label, value) => {
  it.each(['getSubjectRoles', 'listPolicies'])('from %s: can() denies, and onError hears of it', async (method) => {
    const errors: unknown[] = []
    const engine = new IamEngine({
      adapter: rejecting(method, value),
      hooks: { onError: (err) => void errors.push(err) },
      mode: 'production',
    })

    expect(await engine.can('u1', 'read', POST)).toBe(false)
    expect(errors).toHaveLength(1)
    expect(errors[0]).toBeInstanceOf(Error)
  })

  it('from getSubjectRoles: check() denies with a decision, and permissions() denies each entry', async () => {
    const dev = new IamEngine({ adapter: rejecting('getSubjectRoles', value), mode: 'development' })
    expect((await dev.check('u1', 'read', POST)).allowed).toBe(false)

    const engine = new IamEngine({ adapter: rejecting('getSubjectRoles', value), mode: 'production' })
    expect(Object.values(await engine.permissions('u1', [{ action: 'read', resource: 'post' }]))).toEqual([false])
  })

  it('from an admin write: the write rejects for its caller, and nothing is left unhandled', async () => {
    const engine = new IamEngine({ adapter: rejecting('assignRole', value), mode: 'production' })

    expect(
      await engine.admin.assignRole('u1', 'reader').then(
        () => 'resolved',
        () => 'rejected',
      ),
    ).toBe('rejected')
    await settle()
    expect(unhandled).toEqual([])
  })

  it('from an admin write that settles after its timeout: nothing is left unhandled', async () => {
    const engine = new IamEngine({
      adapter: rejecting('assignRole', value, 30),
      adapterTimeoutMs: 5,
      mode: 'production',
    })

    expect(
      await engine.admin.assignRole('u1', 'reader').then(
        () => 'resolved',
        () => 'rejected',
      ),
    ).toBe('rejected')
    await settle(60)
    expect(unhandled).toEqual([])
  })
})

it('a check that cannot read its rejection reports it as IAM_ENGINE_REJECTION_UNREADABLE', async () => {
  const errors: unknown[] = []
  const engine = new IamEngine({
    adapter: rejecting('getSubjectRoles', UNREADABLE[0][1]),
    hooks: { onError: (err) => void errors.push(err) },
    mode: 'production',
  })

  expect(await engine.can('u1', 'read', POST)).toBe(false)
  expect(errors[0]).toMatchObject({ code: 'IAM_ENGINE_REJECTION_UNREADABLE' })
})
