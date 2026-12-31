import { runInNewContext } from 'node:vm'
import { describe, expect, it } from 'vitest'
import { IamHttpAdapter } from '../../adapters/http'
import { IamMemoryAdapter } from '../../adapters/memory'
import { iamOptionsProblem } from '../../core/config/read-options'
import { IamEngine } from '../../core/engine'
import { iamAttributesProblem } from '../attributes'

// A plain object made in another realm, as `structuredClone` gives one under Vitest's `vmThreads` pool, or `vm` and an
// iframe do, has that realm's `Object.prototype`, which holds no option, no field and no seed. The option reader walked
// past it to its `__proto__` accessor and its methods, and the plain-bag checks took it for a class, so engine options,
// hooks, adapter options, memory seeds and attribute bags were refused. A bag with a symbol key was refused too, though
// nothing reads a symbol key: conditions name fields by text, and a copy or JSON leaves it out.

/** `source`, an object literal, evaluated in a realm of its own, with `inject` in scope. */
function foreign<T>(source: string, inject: Record<string, unknown> = {}): T {
  return runInNewContext(`(${source})`, inject) as T
}

const ROLES = [{ id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] }]

describe('a plain object of another realm is read as one', () => {
  it('is a foreign object, not one of this realm', () => {
    const made = foreign<object>('{}')
    expect(Object.getPrototypeOf(made)).not.toBe(Object.prototype)
  })

  it('as engine options and hooks', async () => {
    const adapter = new IamMemoryAdapter({ assignments: { u1: ['editor'] }, roles: ROLES })
    const options = foreign<object>('{ adapter, cacheTTL: 0, hooks: { beforeEvaluate: (req) => req } }', { adapter })
    const engine = new IamEngine(options as never)
    expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(true)
  })

  it('as a memory seed, its records included', async () => {
    const seed = foreign<object>('{ assignments: { u1: ["editor"] }, attributes: { u1: { plan: "pro" } }, roles }', {
      roles: ROLES,
    })
    const engine = new IamEngine({ adapter: new IamMemoryAdapter(seed as never), cacheTTL: 0 })
    expect(await engine.can('u1', 'read', { attributes: {}, type: 'post' })).toBe(true)
  })

  it('as an attribute bag an adapter stores', async () => {
    const adapter = new IamMemoryAdapter({ roles: ROLES })
    await adapter.setSubjectAttributes('u1', foreign('{ plan: "pro", seats: 3 }'))
    expect(await adapter.getSubjectAttributes('u1')).toEqual({ plan: 'pro', seats: 3 })
  })

  it('as HTTP adapter options, its headers included', () => {
    const options = foreign<object>('{ baseUrl: "https://iam.test", headers: { authorization: "Bearer x" } }')
    expect(() => new IamHttpAdapter(options as never)).not.toThrow()
  })

  it('and its unknown option is still named, not its realm', () => {
    expect(iamOptionsProblem(foreign('{ cacheTtl: 0 }'), { cacheTTL: true })).toMatchObject({
      key: 'cacheTtl',
      reason: 'unknown-option',
    })
  })
})

describe('a bag with a symbol key is read without it', () => {
  it('is stored as its text keys', async () => {
    const adapter = new IamMemoryAdapter({ roles: ROLES })
    await adapter.setSubjectAttributes('u1', { [Symbol('orm')]: 1, plan: 'pro' })
    expect(await adapter.getSubjectAttributes('u1')).toEqual({ plan: 'pro' })
  })
})

// SECURITY: what the checks refuse for a reason stays refused.
describe('control: an object that is not plain is still refused', () => {
  it('a bag inheriting from a prototype that is no Object.prototype', () => {
    const proto = Object.create(null)
    proto.plan = 'pro'
    expect(iamAttributesProblem(Object.create(proto))).toEqual({ reason: 'not-plain' })
  })

  // A fetch cannot send a header named by a symbol, and `Headers` throws on one, so it is refused before any request.
  it('HTTP headers with a symbol key', () => {
    const headers = { authorization: 'Bearer x', [Symbol('trace')]: 'x' }
    expect(() => new IamHttpAdapter({ baseUrl: 'https://iam.test', headers })).toThrow('IAM_HTTP_OPTION_INVALID')
  })

  it('a bag with a text key that is not enumerable', () => {
    const bag = { plan: 'pro' }
    Object.defineProperty(bag, 'banned', { enumerable: false, value: true })
    expect(iamAttributesProblem(bag)).toEqual({ reason: 'not-plain' })
  })

  it('a class instance as options, with a key of its own the reader does not know', () => {
    class Options {
      cacheTtl = 0
    }
    expect(iamOptionsProblem(new Options(), { cacheTTL: true })).toMatchObject({ key: 'cacheTtl' })
  })

  it('a foreign object built on Object.create of a foreign object', () => {
    const made = foreign<object>('Object.create({ plan: "pro" })')
    expect(iamAttributesProblem(made)).toEqual({ reason: 'not-plain' })
  })
})
