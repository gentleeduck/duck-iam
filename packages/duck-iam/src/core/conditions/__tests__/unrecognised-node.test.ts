import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../engine'
import { IamError, metaOf } from '../../errors'
import type { AccessControl, IamRequest } from '../../types'
import { evalConditionGroup, matchesUnconditionally } from '../conditions'
import { evalCondition, groupKeyOf } from '../conditions.libs'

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
  ])('%s', (_label, node, named) => {
    const meta = refusal(() => evalConditionGroup(req, group(node)))
    expect(meta.reason).toBe('several-keys')
    expect(meta.detail).toContain(named)
  })

  // A second key that holds `undefined` holds no restriction to pass over, so the group is read by its one key, as
  // `validatePolicy` reads it.
  it('a second key holding undefined is no second key', () => {
    expect(evalConditionGroup(req, group({ all: [isEng], any: undefined }))).toBe(true)
    expect(evalConditionGroup(req, group({ all: [isSales], none: undefined }))).toBe(false)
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

// SECURITY: a leaf was read by its field, operator and value alone, so a key beside them, and any restriction written in
// it, was passed over. `{ ...isEng, nnone: [isOwner] }` let the owner in. The validators refuse such a leaf too.
describe('a leaf with a key nothing reads is refused', () => {
  it.each([
    ['a misspelled group key', { ...isEng, nnone: [isEng] }, 'nnone'],
    ['a misspelled operand key', { ...isEng, vaule: 'sales' }, 'vaule'],
    ['an unrelated key', { ...isEng, note: 'eng only' }, 'note'],
    ['a key holding null', { ...isEng, extra: null }, 'extra'],
  ])('%s', (_label, leaf, named) => {
    const meta = refusal(() => evalConditionGroup(req, group({ all: [leaf] })))
    expect(meta.reason).toBe('unknown-keys')
    expect(meta.detail).toContain(named)
    expect(refusal(() => evalCondition(req, leaf as AccessControl.ICondition)).reason).toBe('unknown-keys')
  })

  it('an allow with one grants nothing, in either mode, residual or not', async () => {
    const notU1 = { field: 'subject.id', operator: 'eq', value: 'u1' }
    const answers = async (leaf: object) => {
      const out: boolean[] = []
      for (const resources of [['doc'], ['*']]) {
        const policy = {
          algorithm: 'deny-overrides',
          id: 'p1',
          name: 'eng may read, but not u1',
          rules: [{ actions: ['read'], conditions: { all: [leaf] }, effect: 'allow', id: 'r', priority: 0, resources }],
        } as unknown as AccessControl.IPolicy
        for (const mode of ['development', 'production'] as const) {
          const adapter = new IamMemoryAdapter({ attributes: { u1: { dept: 'eng' } }, policies: [policy] })
          const engine = new IamEngine({ adapter, cacheTTL: 0, mode })
          out.push(await engine.can('u1', 'read', { attributes: {}, id: 'd1', type: 'doc' }))
        }
      }
      return out
    }
    expect(await answers({ ...isEng, nnone: [notU1] })).toEqual([false, false, false, false])
    // CONTROL: the same leaf without the key allows, so `false` above is the refusal.
    expect(await answers(isEng)).toEqual([true, true, true, true])
  })

  it('CONTROL: a key holding undefined, an inherited key and a symbol key are no keys, as `validatePolicy` reads them', () => {
    expect(evalCondition(req, { ...isEng, extra: undefined } as AccessControl.ICondition)).toBe(true)
    expect(evalCondition(req, Object.assign(Object.create({ extra: 1 }), isEng))).toBe(true)
    expect(evalCondition(req, { ...isEng, [Symbol('mark')]: true } as AccessControl.ICondition)).toBe(true)
  })
})

/** `items` with a hole after them: `every` and `some` pass over a hole, and reading one gives `undefined`. */
function holed(...items: unknown[]): unknown[] {
  const list = [...items]
  list.length += 1
  return list
}

// SECURITY: `isCondition` reads an item with `in`, which throws a bare TypeError on anything but an object, and
// `every` and `some` passed over a hole, so `{ none: [ , ] }` read as true. Each is refused as a non-object group is.
describe('a list item that is neither a condition nor a group is refused', () => {
  it.each([
    ['null', { all: [null] }, 'null'],
    ['undefined', { all: [undefined] }, 'undefined'],
    ['a string', { all: ['x'] }, 'string'],
    ['a number', { any: [7] }, 'number'],
    ['a boolean', { any: [true] }, 'boolean'],
    ['null in none', { none: [null] }, 'null'],
    ['null after a true item', { all: [isEng, null] }, 'null'],
    ['a hole in all', { all: holed() }, 'undefined'],
    ['a hole in none', { none: holed() }, 'undefined'],
    ['a hole after a true item', { all: holed(isEng) }, 'undefined'],
  ])('%s', (_label, node, saw) => {
    const meta = refusal(() => evalConditionGroup(req, group(node)))
    expect(meta.reason).toBe('unknown-keys')
    expect(meta.detail).toBe(`condition item is not an object (saw ${saw})`)
  })

  it('CONTROL: an item after the one that settles the group is not read, as before', () => {
    expect(evalConditionGroup(req, group({ any: [isEng, null] }))).toBe(true)
    expect(evalConditionGroup(req, group({ all: [isSales, null] }))).toBe(false)
    expect(evalConditionGroup(req, group({ none: [isEng, null] }))).toBe(false)
  })

  it('reads as no unconditional match', () => {
    expect(matchesUnconditionally(group({ all: holed() }))).toBe(false)
    expect(matchesUnconditionally(group({ none: [null] }))).toBe(false)
  })
})

// PERF: `matchesUnconditionally` returns early for a group with `any` or with items. It must answer as reading every key
// first does, or the compiled table makes a constant cell of a refused group.
describe('matchesUnconditionally answers as the full key check does', () => {
  const reference = (node: object): boolean => {
    const key = groupKeyOf(node)
    if (key === 'all' || key === 'none') {
      const list: unknown = Reflect.get(node, key)
      return Array.isArray(list) && list.length === 0
    }
    return key === '' && Object.keys(node).length === 0
  }
  const lists: unknown[] = [[], [isEng], undefined, null, 'x', {}]
  const shapes: object[] = [{}, { extra: 1 }, { extra: undefined }, Object.create({ all: [] }), []]
  for (const a of lists) {
    for (const b of lists) {
      for (const [one, two] of [
        ['all', 'none'],
        ['all', 'any'],
        ['none', 'any'],
        ['all', 'extra'],
        ['none', 'extra'],
        ['any', 'extra'],
      ]) {
        shapes.push({ [String(one)]: a }, { [String(one)]: a, [String(two)]: b })
      }
    }
  }

  it('on every shape built from these keys and values', () => {
    for (const node of shapes) {
      expect(matchesUnconditionally(group(node)), JSON.stringify(node)).toBe(reference(node))
    }
  })

  it('CONTROL: the shapes include both answers', () => {
    expect(shapes.some((node) => reference(node))).toBe(true)
    expect(shapes.some((node) => !reference(node))).toBe(true)
  })
})
