import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

type A = 'read'
type R = 'post'
type Ro = 'viewer'
type S = 'org-1'

const viewer: AccessControl.IRole<A, R, Ro, S> = {
  id: 'viewer',
  name: 'Viewer',
  permissions: [{ action: 'read', resource: 'post' }],
}

describe('permissions() key collisions', () => {
  it('two distinct checks produce two keys even when one has an empty-string scope', async () => {
    const adapter = new IamMemoryAdapter<A, R, Ro, S>({ roles: [viewer], assignments: { u1: ['viewer'] } })
    const engine = new IamEngine<A, R, Ro, S>({ adapter, cacheTTL: 0 })
    const map = await engine.permissions('u1', [
      { action: 'read', resource: 'post' },
      { action: 'read', resource: 'post', scope: '' as S },
    ])
    expect(Object.keys(map)).toHaveLength(2)
  })
})

// SECURITY: the key leaves out a check's attributes, so checks that differ only in them share one answer. That answer
// is an allow only when every one of them is allowed, whichever comes first.
describe('permissions() checks that share a key', () => {
  const owner: AccessControl.IRole<A, R, Ro, S> = {
    id: 'viewer',
    name: 'Viewer',
    permissions: [
      {
        action: 'read',
        conditions: { all: [{ field: 'resource.attributes.ownerId', operator: 'eq', value: 'u1' }] },
        resource: 'post',
      },
    ],
  }
  it.each([
    ['the allowed one first', ['u1', 'u2']],
    ['the denied one first', ['u2', 'u1']],
  ])('answer false when one of them is denied, %s', async (_order, owners) => {
    const adapter = new IamMemoryAdapter<A, R, Ro, S>({ roles: [owner], assignments: { u1: ['viewer'] } })
    const engine = new IamEngine<A, R, Ro, S>({ adapter, cacheTTL: 0 })
    const map = await engine.permissions(
      'u1',
      owners.map((ownerId) => ({ action: 'read', attributes: { ownerId }, resource: 'post' })),
    )
    expect(map).toEqual({ 'read:post': false })
    // Each alone, as a control.
    expect(
      await engine.permissions('u1', [{ action: 'read', attributes: { ownerId: 'u1' }, resource: 'post' }]),
    ).toEqual({ 'read:post': true })
  })
})
