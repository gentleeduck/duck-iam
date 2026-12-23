import { beforeEach, describe, expect, it, vi } from 'vitest'
import { IamLRUCache } from '../../../shared/cache'
import type { AccessControl, IamRequest } from '../../types'
import {
  _resetInboundEventReports,
  applyInvalidateEvent,
  type IEngineCacheBag,
  invalidateAll,
  invalidatePolicies,
  invalidateRoles,
  invalidateSubject,
} from '../engine.invalidation'
import type { IamEngineTypes } from '../engine.types'

type Role = 'admin' | 'viewer'

const role = (id: string, inherits: string[] = []): AccessControl.IRole => ({
  id,
  inherits,
  name: id,
  permissions: [],
})

function makeBag(invalidator?: IamEngineTypes.IInvalidator<Role>): IEngineCacheBag<Role> {
  return {
    policyCache: new IamLRUCache<AccessControl.IPolicy[]>(100, 60_000),
    roleCache: new IamLRUCache<AccessControl.IRole[]>(100, 60_000),
    rbacPolicyCache: new IamLRUCache<AccessControl.IPolicy>(100, 60_000),
    mergedPolicyCache: new IamLRUCache<AccessControl.IPolicy[]>(100, 60_000),
    subjectCache: new IamLRUCache<IamRequest.ISubject>(100, 60_000),
    inFlight: {
      policies: { value: null },
      roles: { value: null },
      merged: { value: null },
      subjects: new Map(),
    },
    ...(invalidator !== undefined && { invalidator }),
  }
}

const subject = (id: string, roles: string[] = []): IamRequest.ISubject => ({ attributes: {}, id, roles })
const RBAC: AccessControl.IPolicy = { algorithm: 'allow-overrides', id: '__rbac__', name: 'rbac', rules: [] }

/** A bag with something in every cache and a load in flight for each, whose `invalidator` records what it is told. */
function makeFullBag() {
  const publish = vi.fn()
  const bag = makeBag({ publish, subscribe: () => () => {} })
  bag.policyCache.set('all', [])
  bag.roleCache.set('all', [role('admin'), role('viewer')])
  bag.rbacPolicyCache.set('rbac', RBAC)
  bag.mergedPolicyCache.set('merged', [])
  bag.subjectCache.set('a', subject('a', ['admin']))
  bag.subjectCache.set('b', subject('b', ['viewer']))
  bag.inFlight.policies.value = Promise.resolve([])
  bag.inFlight.roles.value = Promise.resolve([])
  bag.inFlight.merged.value = Promise.resolve([])
  bag.inFlight.subjects.set('a', Promise.resolve(subject('a')))
  bag.inFlight.subjects.set('b', Promise.resolve(subject('b')))
  return { bag, publish }
}

/** What an invalidation left behind. */
function left({ inFlight, ...bag }: IEngineCacheBag<Role>) {
  return {
    cached: {
      merged: bag.mergedPolicyCache.size,
      policies: bag.policyCache.size,
      rbac: bag.rbacPolicyCache.size,
      roles: bag.roleCache.size,
      subjects: [...bag.subjectCache.entries()].map(([id]) => id),
    },
    loading: {
      merged: inFlight.merged.value !== null,
      policies: inFlight.policies.value !== null,
      roles: inFlight.roles.value !== null,
      subjects: [...inFlight.subjects.keys()],
    },
  }
}

const NOTHING = {
  cached: { merged: 0, policies: 0, rbac: 0, roles: 0, subjects: [] },
  loading: { merged: false, policies: false, roles: false, subjects: [] },
}

const LONGEST_ID = 'x'.repeat(1024)
/** Ids no adapter can have given out. They may come from a peer, whatever the types say. */
const UNUSABLE_IDS = [
  ['empty', ''],
  ['over 1,024 characters', `${LONGEST_ID}x`],
  ['not text', 7 as unknown as string],
] as const

describe('invalidateAll', () => {
  it('clears every cache + every in-flight slot', () => {
    const { bag } = makeFullBag()
    invalidateAll(bag, {})
    expect(left(bag)).toEqual(NOTHING)
  })

  it('publishes a broadcast unless opts.broadcast === false', () => {
    const publish = vi.fn(async () => {})
    const bag = makeBag({ publish, subscribe: () => () => {} })
    invalidateAll(bag, {})
    expect(publish).toHaveBeenCalledWith({ kind: 'all' })
    publish.mockReset()
    invalidateAll(bag, { broadcast: false })
    expect(publish).not.toHaveBeenCalled()
  })
})

describe('invalidateSubject', () => {
  it('clears the targeted subject and the load in flight for it, and nothing else', () => {
    const { bag, publish } = makeFullBag()
    const before = left(bag)
    invalidateSubject(bag, 'a', {})
    expect(left(bag)).toEqual({
      cached: { ...before.cached, subjects: ['b'] },
      loading: { ...before.loading, subjects: ['b'] },
    })
    expect(publish.mock.calls).toEqual([[{ kind: 'subject', subjectId: 'a' }]])
  })

  it.each(UNUSABLE_IDS)('ignores an id that is %s, and tells no peer', (_label, id) => {
    const { bag, publish } = makeFullBag()
    const before = left(bag)
    invalidateSubject(bag, id, {})
    expect(left(bag)).toEqual(before)
    expect(publish).not.toHaveBeenCalled()
  })

  it('takes an id of 1,024 characters', () => {
    const { bag, publish } = makeFullBag()
    bag.subjectCache.set(LONGEST_ID, subject(LONGEST_ID))
    invalidateSubject(bag, LONGEST_ID, {})
    expect(left(bag).cached.subjects).toEqual(['a', 'b'])
    expect(publish).toHaveBeenCalledOnce()
  })
})

// SECURITY: a store that keeps text as UTF-8 reads and writes `x\uD800` as `x\uFFFD`, so a revoke by the first form
// takes the grant of the second, and the cached check for the second has to go with it, here and at every peer.
describe('an id with half of a surrogate pair', () => {
  it('invalidateSubject drops the U+FFFD form too, and tells the peers both', () => {
    const { bag, publish } = makeFullBag()
    bag.subjectCache.set('x\uFFFD', subject('x\uFFFD', ['admin']))
    bag.inFlight.subjects.set('x\uFFFD', Promise.resolve(subject('x\uFFFD')))
    invalidateSubject(bag, 'x\uD800', {})
    expect(left(bag).cached.subjects).toEqual(['a', 'b'])
    expect(left(bag).loading.subjects).toEqual(['a', 'b'])
    expect(publish.mock.calls).toEqual([
      [{ kind: 'subject', subjectId: 'x\uD800' }],
      [{ kind: 'subject', subjectId: 'x\uFFFD' }],
    ])
  })

  it('invalidateRoles drops the holders of the U+FFFD form too, and tells the peers both', () => {
    const { bag, publish } = makeFullBag()
    bag.roleCache.set('all', [role('admin'), role('viewer'), role('r\uFFFD'), role('staff', ['r\uFFFD'])])
    bag.subjectCache.set('c', subject('c', ['r\uFFFD']))
    bag.subjectCache.set('d', subject('d', ['staff']))
    invalidateRoles(bag, 'r\uDBFF' as Role, {})
    expect(left(bag).cached.subjects).toEqual(['a', 'b'])
    expect(publish.mock.calls).toEqual([[{ kind: 'roles', roleId: 'r\uDBFF' }], [{ kind: 'roles', roleId: 'r\uFFFD' }]])
  })

  it('an event from a peer drops both forms and is not sent on', () => {
    const { bag, publish } = makeFullBag()
    bag.subjectCache.set('x\uFFFD', subject('x\uFFFD'))
    bag.roleCache.set('all', [role('r\uFFFD')])
    bag.subjectCache.set('c', subject('c', ['r\uFFFD']))
    invalidateSubject(bag, 'x\uD800', { broadcast: false })
    invalidateRoles(bag, 'r\uD800' as Role, { broadcast: false })
    expect(left(bag).cached.subjects).toEqual(['a', 'b'])
    expect(publish).not.toHaveBeenCalled()
  })

  // Control: a whole pair is one character, which every store keeps as it is.
  it('a whole pair names one subject, so one event goes out', () => {
    const { bag, publish } = makeFullBag()
    invalidateSubject(bag, 'x\u{1F986}', {})
    expect(publish.mock.calls).toEqual([[{ kind: 'subject', subjectId: 'x\u{1F986}' }]])
  })
})

describe('invalidatePolicies', () => {
  it('clears policyCache + mergedPolicyCache + their in-flight slots but leaves roles and subjects', () => {
    const { bag, publish } = makeFullBag()
    const before = left(bag)
    invalidatePolicies(bag, {})
    expect(left(bag)).toEqual({
      cached: { ...before.cached, merged: 0, policies: 0 },
      loading: { ...before.loading, merged: false, policies: false },
    })
    expect(publish.mock.calls).toEqual([[{ kind: 'policies' }]])
  })
})

describe('invalidateRoles', () => {
  it('without roleId: clears every subject + role cache', () => {
    const bag = makeBag()
    bag.subjectCache.set('a', { id: 'a', roles: ['admin'], attributes: {} })
    bag.subjectCache.set('b', { id: 'b', roles: ['viewer'], attributes: {} })
    invalidateRoles(bag, undefined, {})
    expect(bag.subjectCache.get('a')).toBeUndefined()
    expect(bag.subjectCache.get('b')).toBeUndefined()
  })

  it('with roleId: clears only subjects holding that role', () => {
    const { bag, publish } = makeFullBag()
    invalidateRoles(bag, 'admin', {})
    // Policies do not depend on roles. A subject still loading may be about to come back with the old ones.
    expect(left(bag)).toEqual({
      cached: { ...NOTHING.cached, policies: 1, subjects: ['b'] },
      loading: { ...NOTHING.loading, policies: true },
    })
    expect(publish.mock.calls).toEqual([[{ kind: 'roles', roleId: 'admin' }]])
  })

  it('clears subjects whose scopedRoles include the role', () => {
    const bag = makeBag()
    bag.roleCache.set('all', [role('admin'), role('viewer')])
    bag.subjectCache.set('a', {
      id: 'a',
      roles: [],
      attributes: {},
      scopedRoles: [{ scope: 'org-1', role: 'admin' }],
    })
    bag.subjectCache.set('b', { id: 'b', roles: [], attributes: {} })
    invalidateRoles(bag, 'admin', {})
    expect(bag.subjectCache.get('a')).toBeUndefined()
    expect(bag.subjectCache.get('b')).toBeDefined()
  })

  it('clears subjects holding a role that inherits the saved one, however deep', () => {
    const bag = makeBag()
    bag.roleCache.set('all', [role('admin', ['viewer']), role('viewer', ['base'])])
    bag.subjectCache.set('a', { id: 'a', roles: ['admin'], attributes: {} })
    bag.subjectCache.set('b', { id: 'b', roles: [], attributes: {}, scopedRoles: [{ scope: 'org-1', role: 'viewer' }] })
    bag.subjectCache.set('c', { id: 'c', roles: ['unrelated'], attributes: {} })
    invalidateRoles(bag, 'base' as Role, {})
    expect(bag.subjectCache.get('a')).toBeUndefined()
    expect(bag.subjectCache.get('b')).toBeUndefined()
    expect(bag.subjectCache.get('c')).toBeDefined()
  })

  it('an inheritance cycle in the cached graph still terminates', () => {
    const bag = makeBag()
    bag.roleCache.set('all', [role('admin', ['viewer']), role('viewer', ['admin'])])
    bag.subjectCache.set('a', { id: 'a', roles: ['admin'], attributes: {} })
    invalidateRoles(bag, 'viewer', {})
    expect(bag.subjectCache.get('a')).toBeUndefined()
  })

  it('with no cached role graph the sweep cannot narrow, so every subject goes', () => {
    const bag = makeBag()
    bag.subjectCache.set('a', { id: 'a', roles: ['admin'], attributes: {} })
    bag.subjectCache.set('b', { id: 'b', roles: ['viewer'], attributes: {} })
    invalidateRoles(bag, 'admin', {})
    expect(bag.subjectCache.get('a')).toBeUndefined()
    expect(bag.subjectCache.get('b')).toBeUndefined()
  })

  it.each(UNUSABLE_IDS)(
    'a roleId that is %s names no role, so every subject goes, here and at the peers',
    (_label, id) => {
      const { bag, publish } = makeFullBag()
      invalidateRoles(bag, id as Role, {})
      expect(left(bag).cached.subjects).toEqual([])
      expect(publish.mock.calls).toEqual([[{ kind: 'roles', roleId: undefined }]])
    },
  )

  it('takes a roleId of 1,024 characters', () => {
    const { bag } = makeFullBag()
    bag.subjectCache.set('c', subject('c', [LONGEST_ID]))
    invalidateRoles(bag, LONGEST_ID as Role, {})
    expect(left(bag).cached.subjects).toEqual(['a', 'b'])
  })
})

describe('applyInvalidateEvent', () => {
  beforeEach(() => {
    _resetInboundEventReports()
  })

  // Telling the peers about an event that came from one of them would never end.
  it.each<[IamEngineTypes.IInvalidateEvent<Role>, (bag: IEngineCacheBag<Role>) => void]>([
    [{ kind: 'all' }, (bag) => invalidateAll(bag, {})],
    [{ kind: 'policies' }, (bag) => invalidatePolicies(bag, {})],
    [{ kind: 'roles' }, (bag) => invalidateRoles(bag, undefined, {})],
    [{ kind: 'roles', roleId: 'admin' }, (bag) => invalidateRoles(bag, 'admin', {})],
    [{ kind: 'subject', subjectId: 'a' }, (bag) => invalidateSubject(bag, 'a', {})],
  ])('%j does what the same call does here, says which kind it was, and tells no peer', (event, call) => {
    const here = makeFullBag()
    call(here.bag)
    const { bag, publish } = makeFullBag()
    expect(applyInvalidateEvent(bag, event)).toBe(event.kind)
    expect(left(bag)).toEqual(left(here.bag))
    expect(publish).not.toHaveBeenCalled()
  })

  const unreadable = {
    get kind(): string {
      throw new Error('no')
    },
  }

  // SECURITY: something changed and this engine cannot tell what, so nothing it holds may be served.
  it.each<[unknown, string]>([
    [null, 'not an event object (null)'],
    [undefined, 'not an event object (undefined)'],
    ['all', 'not an event object (string)'],
    [[{ kind: 'all' }], 'not an event object (array)'],
    [{ kind: 'roles', roleId: '' }, 'kind "roles" with an unusable id'],
    [{ kind: 'roles', roleId: ['admin'] }, 'kind "roles" with an unusable id'],
    [{ kind: 'subject' }, 'kind "subject" with an unusable id'],
    [{ kind: 'subject', subjectId: '' }, 'kind "subject" with an unusable id'],
    [{ kind: 'subject', subjectId: ['a'] }, 'kind "subject" with an unusable id'],
    [{ kind: 'attributes', subjectId: 'a' }, 'unrecognised kind "attributes"'],
    [unreadable, 'could not be read (no)'],
  ])('event %#, which cannot be applied, drops everything here, says why, and tells no peer', (event, reason) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const { bag, publish } = makeFullBag()
      expect(applyInvalidateEvent(bag, event)).toBe('all')
      expect(left(bag)).toEqual(NOTHING)
      expect(publish).not.toHaveBeenCalled()
      expect(warn.mock.calls).toEqual([
        [
          `[@gentleduck/iam:engine] invalidator delivered an event this engine cannot apply: ${reason}. ` +
            'Every local cache was dropped rather than serve an answer the sender says is stale. ' +
            'Reported once per distinct reason.',
        ],
      ])
    } finally {
      warn.mockRestore()
    }
  })
})
