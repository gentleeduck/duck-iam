// A stored role, or a grant in it, whose scope is no text: a row an adapter that does not validate can return.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../engine/engine'
import type { AccessControl } from '../../types'
import { roleProblem } from '../rbac.libs'

const post = { attributes: {}, type: 'post' }

const SCOPES: readonly unknown[] = [5, ['a'], ['a', 'b'], true, { x: 1 }]

/** The scopes each scope above reads as, when its text is taken: `5`, `a`, `a,b`, `true`, `[object Object]`. */
const REQUESTS = ['5', '5.x', 'a', 'a.x', 'a,b.x', 'true.x', '[object Object].x']

function roleWith(scope: unknown, where: 'role' | 'permission'): AccessControl.IRole {
  const grant = { action: 'read', resource: 'post', ...(where === 'permission' ? { scope } : {}) }
  return { id: 'r', name: 'r', permissions: [grant], ...(where === 'role' ? { scope } : {}) } as AccessControl.IRole
}

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})
afterEach(() => vi.restoreAllMocks())

// The compiled table read such a scope as its text, and in hierarchical mode allowed what is below it, while the
// interpreter denied.
describe.each(['role', 'permission'] as const)('a %s scope that is no text', (where) => {
  it.each(SCOPES)('is a role the engine cannot read: %j', (scope) => {
    expect(roleProblem(roleWith(scope, where))).toMatch(/`scope` is not a string$/)
  })

  describe.each(['flat', 'hierarchical'] as const)('scopeMode: %s', (scopeMode) => {
    it.each(SCOPES)('denies in both modes: %j', async (scope) => {
      const adapter = new IamMemoryAdapter({ assignments: { u: ['r'] }, roles: [roleWith(scope, where)] })
      const production = new IamEngine({ adapter, cacheTTL: 0, mode: 'production', scopeMode })
      const development = new IamEngine({ adapter, cacheTTL: 0, mode: 'development', scopeMode })
      for (const scope of REQUESTS) {
        expect(await production.can('u', 'read', post, undefined, scope)).toBe(false)
        expect((await development.check('u', 'read', post, undefined, scope)).allowed).toBe(false)
      }
    })
  })
})

describe('a scope that is left out, null or text', () => {
  it.each([undefined, null, 'org-1', ''])('is read: %j', (scope) => {
    expect(roleProblem(roleWith(scope, 'role'))).toBeUndefined()
    expect(roleProblem(roleWith(scope, 'permission'))).toBeUndefined()
  })
})
