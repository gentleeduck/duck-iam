import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

// A custom adapter over an ORM gives a policy's `targets` as an instance of the class that maps it, whose lists are its
// own fields. The evaluators refused it as not plain, so every check the policy took part in was denied, while
// `validatePolicy` took it.

class TargetsRow {
  actions?: string[]
  resources?: string[]
  roles?: string[]
}

/** A policy that lets an editor update a post, with `targets` made by `targets`. */
function editors(targets: object): AccessControl.IPolicy {
  return {
    algorithm: 'allow-overrides',
    id: 'editors',
    name: 'Editors',
    rules: [
      { actions: ['update'], conditions: { all: [] }, effect: 'allow', id: 'edit', priority: 0, resources: ['post'] },
    ],
    targets: targets as AccessControl.IPolicy['targets'],
  }
}

/** An engine over a store whose `listPolicies` answers `policies` as they are, as a custom adapter does. */
function engineOver(policies: AccessControl.IPolicy[], mode: 'production' | 'development') {
  const adapter = new IamMemoryAdapter<string, string, string>({
    assignments: { e1: ['editor'], v1: ['viewer'] },
    roles: [
      { id: 'editor', name: 'Editor', permissions: [] },
      { id: 'viewer', name: 'Viewer', permissions: [] },
    ],
  })
  adapter.listPolicies = async () => policies
  const errors: unknown[] = []
  const engine = new IamEngine({ adapter, cacheTTL: 0, hooks: { onError: (e) => void errors.push(e) }, mode })
  return { engine, errors }
}

describe('a policy whose targets is an instance of a class', () => {
  it.each(['production', 'development'] as const)('applies to the roles its own fields name, in %s', async (mode) => {
    const { engine, errors } = engineOver([editors(Object.assign(new TargetsRow(), { roles: ['editor'] }))], mode)
    expect(await engine.can('e1', 'update', { attributes: {}, type: 'post' })).toBe(true)
    expect(await engine.can('v1', 'update', { attributes: {}, type: 'post' })).toBe(false)
    expect(errors).toEqual([])
  })

  // SECURITY: a class whose getter hands it the list is still refused, and the check is denied.
  it.each(['production', 'development'] as const)(
    'control: one with a getter is still refused, in %s',
    async (mode) => {
      class GetterRow {
        get roles(): string[] {
          return ['editor']
        }
      }
      const { engine } = engineOver([editors(new GetterRow())], mode)
      expect(await engine.can('e1', 'update', { attributes: {}, type: 'post' })).toBe(false)
    },
  )
})
