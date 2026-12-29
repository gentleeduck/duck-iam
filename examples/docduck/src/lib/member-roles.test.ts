import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import { type AppAction, type AppResource, access, allPolicies, allRoles } from './access-model'
import { createMemberRoles } from './member-roles'

const WS = 'ws-1'

/** A memory store that runs one write of another caller just before the next revoke reaches it. */
class Store extends IamMemoryAdapter<AppAction, AppResource, string, string> {
  beforeNextRevoke: (() => Promise<void>) | undefined

  override async revokeRole(id: string, roleId: string, scope?: string): Promise<void> {
    const other = this.beforeNextRevoke
    this.beforeNextRevoke = undefined
    await other?.()
    return super.revokeRole(id, roleId, scope)
  }
}

/**
 * The owner `owner-o`, the admin `admin-a` and the member `member-t` holding `role`, in one workspace, and the member
 * roles of an engine over them. `afterNextCheck` runs one write of another caller as soon as the next permission check
 * has answered, before the action goes on.
 */
async function setup(role: string) {
  const store = new Store({ roles: allRoles, policies: allPolicies })
  const engine = access.createEngine({ adapter: store, cacheTTL: 30 })
  for (const [userId, held] of [
    ['owner-o', 'owner'],
    ['admin-a', 'admin'],
    ['member-t', role],
  ]) {
    await store.assignRole(userId, held, WS)
  }
  const race: { afterNextCheck: (() => Promise<void>) | undefined } = { afterNextCheck: undefined }
  const can = engine.can.bind(engine)
  Object.assign(engine, {
    can: async (...args: Parameters<typeof can>) => {
      const allowed = await can(...args)
      const other = race.afterNextCheck
      race.afterNextCheck = undefined
      await other?.()
      return allowed
    },
  })
  const rolesOfMember = async (): Promise<string[]> =>
    (await store.getSubjectScopedRoles('member-t'))
      .filter((g) => g.scope === WS)
      .map((g) => g.role)
      .sort()
  return { store, race, rolesOfMember, memberRoles: createMemberRoles(engine, store) }
}

/** The owner making the member an admin, as `updateMemberRole` does it from another request. */
const promoteToAdmin = (store: Store, from: string) => async () => {
  await store.assignRole('member-t', 'admin', WS)
  await store.revokeRole('member-t', from, WS)
}

describe('member roles', () => {
  test('an admin removes an editor', async () => {
    const s = await setup('editor')
    assert.equal(await s.memberRoles.removeRoles('admin-a', WS, 'member-t'), true)
    assert.deepEqual(await s.rolesOfMember(), [])
  })

  test('an admin demotes an editor to viewer', async () => {
    const s = await setup('editor')
    assert.equal(await s.memberRoles.setRole('admin-a', WS, 'member-t', 'viewer'), true)
    assert.deepEqual(await s.rolesOfMember(), ['viewer'])
  })

  test('an admin cannot remove an admin', async () => {
    const s = await setup('admin')
    assert.equal(await s.memberRoles.removeRoles('admin-a', WS, 'member-t'), false)
    assert.deepEqual(await s.rolesOfMember(), ['admin'])
  })

  test('a remove takes away a role granted while it ran', async () => {
    const s = await setup('viewer')
    s.store.beforeNextRevoke = () => s.store.assignRole('member-t', 'editor', WS)
    const removed = await s.memberRoles.removeRoles('admin-a', WS, 'member-t').then(
      (done) => done,
      () => false,
    )
    const left = await s.rolesOfMember()
    assert.ok(!removed || left.length === 0, `the remove succeeded and left ${left.join(', ')}`)
    assert.deepEqual(left, [])
  })

  test('a remove keeps an admin role the owner granted after its check', async () => {
    const s = await setup('editor')
    s.race.afterNextCheck = promoteToAdmin(s.store, 'editor')
    const removed = await s.memberRoles.removeRoles('admin-a', WS, 'member-t').then(
      (done) => done,
      () => false,
    )
    assert.deepEqual(await s.rolesOfMember(), ['admin'])
    assert.equal(removed, false, 'the remove reported success while the member still holds admin')
  })

  test('a demotion keeps an admin role the owner granted after its check', async () => {
    const s = await setup('editor')
    s.race.afterNextCheck = promoteToAdmin(s.store, 'editor')
    const changed = await s.memberRoles.setRole('admin-a', WS, 'member-t', 'viewer').then(
      (done) => done,
      () => false,
    )
    assert.ok((await s.rolesOfMember()).includes('admin'), 'the admin took away an admin role')
    assert.equal(changed, false, 'the demotion reported success while the member still holds admin')
  })
})
