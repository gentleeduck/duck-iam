import { describe, expect, it } from 'vitest'
import { IamError, metaOf } from '../../errors'
import type { AccessControl, IamRequest } from '../../types'
import { evalConditionGroup, matchesUnconditionally } from '../conditions'
import { evalCondition } from '../conditions.libs'

const req: IamRequest.IAccessRequest = {
  action: 'read',
  environment: {},
  resource: { attributes: {}, type: 'post' },
  subject: { attributes: { dept: 'eng' }, id: 'u1', roles: [] },
}

const group = (g: unknown): AccessControl.IConditionGroup => g as AccessControl.IConditionGroup

describe('an unrecognised condition node does not read as "no conditions"', () => {
  it('an empty group is still unconditionally true', () => {
    expect(evalConditionGroup(req, group({}))).toBe(true)
  })

  // SECURITY: Indeterminate, not `false`, which would retire a deny rule; a deny-bearing policy votes deny.
  it.each([
    ['typo in all', { al: [{ field: 'subject.attributes.dept', operator: 'eq', value: 'sales' }] }],
    ['typo in any', { anyy: [] }],
    ['unrelated key', { foo: 1 }],
  ])('%s is indeterminate, not false', (_label, node) => {
    expect(() => evalConditionGroup(req, group(node))).toThrow('IAM_CONDITION_GROUP_INVALID')
  })

  it('the recognised keys still work', () => {
    const match = { field: 'subject.attributes.dept', operator: 'eq' as const, value: 'eng' }
    expect(evalConditionGroup(req, group({ all: [match] }))).toBe(true)
    expect(evalConditionGroup(req, group({ any: [match] }))).toBe(true)
    expect(evalConditionGroup(req, group({ none: [match] }))).toBe(false)
  })
})

describe('an unknown operator is indeterminate, not false', () => {
  it('throws rather than quietly failing to match', () => {
    expect(() =>
      evalConditionGroup(req, group({ all: [{ field: 'subject.id', operator: 'equals', value: 'u1' }] })),
    ).toThrow('IAM_CONDITION_OPERATOR_UNKNOWN')
  })
})

describe('a malformed group key is indeterminate, not an empty list', () => {
  it.each([
    ['undefined all', { all: undefined }],
    ['string any', { any: 'nope' }],
    ['object none', { none: {} }],
  ])('%s throws', (_label, node) => {
    expect(() => evalConditionGroup(req, group(node))).toThrow('IAM_CONDITION_ITEMS_NOT_ARRAY')
  })
})

/** The `meta` of the `IAM_CONDITION_GROUP_INVALID` that `run` throws. */
function refusal(run: () => unknown): { reason: string; detail: string } {
  try {
    run()
  } catch (err) {
    expect(err).toBeInstanceOf(IamError)
    return metaOf(err as IamError<'IAM_CONDITION_GROUP_INVALID'>, 'IAM_CONDITION_GROUP_INVALID')
  }
  return expect.unreachable('expected IAM_CONDITION_GROUP_INVALID')
}

const isEng = { field: 'subject.attributes.dept', operator: 'eq', value: 'eng' } as const
const isSales = { field: 'subject.attributes.dept', operator: 'eq', value: 'sales' } as const

// SECURITY: the validators refuse these, and the engine read the first key and dropped the rest, so a restriction the
// author wrote was never applied. `{ all: [isEng], none: [isEng] }` is false as written and read true.
describe('a group with more than one of all, any and none is refused, whatever the order', () => {
  it.each([
    ['all and none', { all: [isEng], none: [isEng] }, 'all and none'],
    ['none before all', { none: [isEng], all: [isEng] }, 'all and none'],
    ['any and none', { any: [isEng], none: [isEng] }, 'any and none'],
    ['all and any', { all: [isSales], any: [isEng] }, 'all and any'],
    ['all three', { all: [], any: [], none: [] }, 'all and any and none'],
    // Counted as `validatePolicy` counts it, with `in`: a key that is there holding `undefined` is there.
    ['a second key holding undefined', { all: [isEng], any: undefined }, 'all and any'],
  ])('%s', (_label, node, named) => {
    const meta = refusal(() => evalConditionGroup(req, group(node)))
    expect(meta.reason).toBe('several-keys')
    expect(meta.detail).toContain(named)
  })

  it('reads as no unconditional match, so the compiled table cannot make it a constant cell', () => {
    expect(matchesUnconditionally(group({ all: [], none: [isEng] }))).toBe(false)
    expect(matchesUnconditionally(group({ none: [], any: [isEng] }))).toBe(false)
    // CONTROL: one empty key is still unconditional.
    expect(matchesUnconditionally(group({ all: [] }))).toBe(true)
    expect(matchesUnconditionally(group({ none: [] }))).toBe(true)
  })
})

describe('a group with another key beside its one key is refused', () => {
  it.each([
    ['a typo of a second key', { all: [isEng], nnone: [isEng] }, 'nnone'],
    ['an unrelated key', { any: [isEng], description: 'owners' }, 'description'],
    ['a key holding null', { none: [isSales], extra: null }, 'extra'],
  ])('%s', (_label, node, named) => {
    const meta = refusal(() => evalConditionGroup(req, group(node)))
    expect(meta.reason).toBe('unknown-keys')
    expect(meta.detail).toContain(named)
  })

  it('reads as no unconditional match', () => {
    expect(matchesUnconditionally(group({ all: [], nnone: [isEng] }))).toBe(false)
    expect(matchesUnconditionally(group({ none: [], extra: 1 }))).toBe(false)
  })

  it('CONTROL: a key holding undefined is no key, as `validatePolicy` reads it', () => {
    expect(evalConditionGroup(req, group({ all: [isEng], extra: undefined }))).toBe(true)
    expect(matchesUnconditionally(group({ all: [], extra: undefined }))).toBe(true)
  })

  it('CONTROL: an inherited key is not the group own, as `validatePolicy` reads it', () => {
    const node = Object.assign(Object.create({ extra: 1 }), { any: [isEng] })
    expect(evalConditionGroup(req, group(node))).toBe(true)
  })
})

describe('a leaf that also carries a group key is refused', () => {
  it.each([
    ['all', { ...isEng, all: [isSales] }],
    ['any', { ...isSales, any: [isEng] }],
    ['none', { ...isEng, none: [isEng] }],
  ])('a leaf with %s, inside a group', (key, leaf) => {
    const meta = refusal(() => evalConditionGroup(req, group({ all: [leaf] })))
    expect(meta.reason).toBe('leaf-and-group')
    expect(meta.detail).toContain(key)
  })

  it('evalCondition refuses one on its own', () => {
    const leaf = { ...isEng, none: [isEng] } as AccessControl.ICondition
    expect(refusal(() => evalCondition(req, leaf)).reason).toBe('leaf-and-group')
  })

  it('CONTROL: a group key holding undefined is no key, as `validatePolicy` reads it', () => {
    const leaf = { ...isEng, all: undefined } as AccessControl.ICondition
    expect(evalCondition(req, leaf)).toBe(true)
    expect(evalConditionGroup(req, group({ all: [leaf] }))).toBe(true)
  })

  // The exported evaluator can be handed anything. The check for a group key must not throw before the coded refusals.
  it.each(['owner', 7, true])('CONTROL: evalCondition still refuses %s with the coded error', (value) => {
    expect(() => evalCondition(req, value as never)).toThrow('IAM_CONDITION_OPERATOR_UNKNOWN')
  })
})
