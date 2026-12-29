import { describe, expect, it } from 'vitest'
import { IamEngine } from '../../../core/engine/engine'
import type { IamPrimitives } from '../../../core/types'
import { type IamMemory, IamMemoryAdapter } from '../index'

describe('IamMemoryAdapter direct-call input shape', () => {
  it('rejects a string attrs value (the spread-to-chars class)', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>()
    await expect(
      adapter.setSubjectAttributes('user-1', 'admin=true' as unknown as IamPrimitives.Attributes),
    ).rejects.toThrow('IAM_ATTRIBUTES_INVALID')
  })

  it('rejects an array attrs value', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>()
    await expect(
      adapter.setSubjectAttributes('user-1', [1, 2, 3] as unknown as IamPrimitives.Attributes),
    ).rejects.toThrow('IAM_ATTRIBUTES_INVALID')
  })

  it('rejects a null attrs value', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>()
    await expect(adapter.setSubjectAttributes('user-1', null as unknown as IamPrimitives.Attributes)).rejects.toThrow(
      'IAM_ATTRIBUTES_INVALID',
    )
  })

  it('rejects a number attrs value', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>()
    await expect(adapter.setSubjectAttributes('user-1', 42 as unknown as IamPrimitives.Attributes)).rejects.toThrow(
      'IAM_ATTRIBUTES_INVALID',
    )
  })

  it('rejects a boolean attrs value', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>()
    await expect(adapter.setSubjectAttributes('user-1', true as unknown as IamPrimitives.Attributes)).rejects.toThrow(
      'IAM_ATTRIBUTES_INVALID',
    )
  })

  it('accepts a valid object', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>()
    await adapter.setSubjectAttributes('user-1', { tier: 'gold', verified: true })
    const attrs = await adapter.getSubjectAttributes('user-1')
    expect(attrs).toEqual({ tier: 'gold', verified: true })
  })

  it('does not corrupt existing attributes on a rejected call', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>()
    await adapter.setSubjectAttributes('user-1', { tier: 'gold' })
    const before = await adapter.getSubjectAttributes('user-1')
    await expect(
      adapter.setSubjectAttributes('user-1', 'attack' as unknown as IamPrimitives.Attributes),
    ).rejects.toThrow()
    const after = await adapter.getSubjectAttributes('user-1')
    expect(after).toEqual(before)
  })

  it('accepts an empty object (legit no-op write)', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>()
    await adapter.setSubjectAttributes('user-1', { tier: 'gold' })
    await adapter.setSubjectAttributes('user-1', {})
    const attrs = await adapter.getSubjectAttributes('user-1')
    expect(attrs).toEqual({ tier: 'gold' })
  })
})

// A misspelt seed key was ignored, so a deny policy seeded under `polices` or a ban under `attribute` was dropped, and
// every check those denies should stop was allowed.
describe('IamMemoryAdapter seed options', () => {
  const editor = { id: 'editor', name: 'Editor', permissions: [{ action: 'update', resource: 'post' }] }
  const suspension = {
    algorithm: 'deny-overrides',
    id: 'suspension',
    name: 'Suspension',
    rules: [
      {
        actions: ['*'],
        conditions: { all: [{ field: 'subject.attributes.suspended', operator: 'eq', value: true }] },
        effect: 'deny',
        id: 'banned',
        priority: 10,
        resources: ['*'],
      },
    ],
  } as const
  const post = { attributes: {}, id: 'p1', type: 'post' } as const

  it.each([
    ['polices', 'policies'],
    ['policy', 'policies'],
    ['attribute', 'attributes'],
    ['role', 'roles'],
  ])('refuses the unknown key %s, naming the one it is nearest', (key, nearest) => {
    const init = { [key]: [], roles: [editor] } as unknown as IamMemory.IInit
    expect(() => new IamMemoryAdapter(init)).toThrow(
      expect.objectContaining({
        code: 'IAM_ENGINE_INVALID_CONFIG',
        meta: expect.objectContaining({ field: key, got: 'unknown option', nearest }),
      }),
    )
  })

  it.each([
    ['null', null],
    ['an array', []],
    ['a string', 'policies'],
  ])('refuses a seed that is %s', (_label, init) => {
    expect(() => new IamMemoryAdapter(init as unknown as IamMemory.IInit)).toThrow(
      expect.objectContaining({ code: 'IAM_ENGINE_INVALID_CONFIG', meta: expect.objectContaining({ field: 'init' }) }),
    )
  })

  it('reads a seed built from a class or Object.create, so its deny policy and ban hold', async () => {
    class Seed {
      get policies() {
        return [suspension]
      }
      get roles() {
        return [editor]
      }
      get assignments() {
        return { u: ['editor'] }
      }
      get attributes() {
        return { u: { suspended: true } }
      }
    }
    for (const init of [new Seed(), Object.create(new Seed())]) {
      const engine = new IamEngine({ adapter: new IamMemoryAdapter(init as IamMemory.IInit), mode: 'production' })
      expect(await engine.can('u', 'update', post)).toBe(false)
    }
  })

  it('CONTROL: takes no seed at all, and an empty one', () => {
    expect(() => new IamMemoryAdapter()).not.toThrow()
    expect(() => new IamMemoryAdapter({})).not.toThrow()
  })
})
