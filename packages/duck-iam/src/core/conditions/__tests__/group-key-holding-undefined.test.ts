import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../engine'
import type { AccessControl, IamRequest } from '../../types'
import { validatePolicy } from '../../validate'
import { evalConditionGroup, matchesUnconditionally } from '../conditions'

// A key that holds `undefined` holds no restriction. `{ all: [isOwner], any: opts.any }` with no `opts.any`, and a DTO
// class that declares every field of a condition node, gave such keys, and the engine counted them as a second group
// key, or as `field` on a group, and refused the rule, while `{ all: [isOwner], note: undefined }` passed.

const isOwner = { field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' } as const

/** One class for every node of a condition tree, as class-transformer builds one: each declared field is an own key. */
class ConditionNode {
  field?: string = undefined
  operator?: string = undefined
  value?: unknown = undefined
  all?: ConditionNode[] = undefined
  any?: ConditionNode[] = undefined
  none?: ConditionNode[] = undefined
}

function node(set: Partial<ConditionNode>): ConditionNode {
  return Object.assign(new ConditionNode(), set)
}

const SHAPES: [string, () => unknown][] = [
  ['`any: undefined` beside `all`', () => ({ all: [isOwner], any: undefined })],
  ['`all` and `none: undefined`', () => ({ all: [isOwner], none: undefined })],
  ['a DTO group with a DTO leaf', () => node({ all: [node(isOwner)] })],
  ['a DTO group nested in a list', () => node({ all: [node({ any: [node(isOwner)] })] })],
]

function requestBy(subjectId: string): IamRequest.IAccessRequest {
  return {
    action: 'update',
    environment: {},
    resource: { attributes: { ownerId: 'u1' }, id: 'p1', type: 'post' },
    subject: { attributes: {}, id: subjectId, roles: [] },
  }
}

/** One owner rule under `conditions`. */
function ownersPolicy(conditions: unknown): AccessControl.IPolicy {
  return {
    algorithm: 'deny-overrides',
    id: 'owners',
    name: 'owners',
    rules: [
      {
        actions: ['update'],
        conditions: conditions as AccessControl.IConditionGroup,
        effect: 'allow',
        id: 'own-posts',
        priority: 1,
        resources: ['post'],
      },
    ],
  }
}

/**
 * An engine over one owner rule; `first-applicable` runs the interpreter, and the default the compiled table. `asRows`
 * answers the policy as it is, as a custom adapter does, where the memory adapter seeds a copy.
 */
function engineWith(conditions: unknown, policyCombine: 'and' | 'first-applicable', asRows = false) {
  const adapter = new IamMemoryAdapter<string, string, string>({
    assignments: { u1: ['editor'], u2: ['editor'] },
    policies: asRows ? [] : [ownersPolicy(conditions)],
    roles: [{ id: 'editor', name: 'Editor', permissions: [{ action: 'update', resource: 'post' }] }],
  })
  if (asRows) adapter.listPolicies = async () => [ownersPolicy(conditions)]
  return new IamEngine({ adapter, cacheTTL: 0, mode: 'development', policyCombine })
}

describe('a condition key that holds undefined is no key', () => {
  it.each(SHAPES)('%s: the interpreter reads the group by its one key', (_label, make) => {
    const group = make() as AccessControl.IConditionGroup
    expect(evalConditionGroup(requestBy('u1'), group)).toBe(true)
    expect(evalConditionGroup(requestBy('u2'), group)).toBe(false)
  })

  it.each(SHAPES)('%s: the compiled table, first-applicable and explain() agree', async (_label, make) => {
    for (const combine of ['and', 'first-applicable'] as const) {
      const engine = engineWith(make(), combine)
      expect(await engine.can('u1', 'update', { attributes: { ownerId: 'u1' }, id: 'p1', type: 'post' })).toBe(true)
      expect(await engine.can('u2', 'update', { attributes: { ownerId: 'u1' }, id: 'p1', type: 'post' })).toBe(false)
      const explained = await engine.explain('u1', 'update', { attributes: { ownerId: 'u1' }, id: 'p1', type: 'post' })
      expect(explained.decision.allowed).toBe(true)
    }
  })

  it.each(SHAPES)('%s: validatePolicy accepts it', (_label, make) => {
    const result = validatePolicy({
      algorithm: 'deny-overrides',
      id: 'owners',
      name: 'owners',
      rules: [{ actions: ['update'], conditions: make(), effect: 'allow', id: 'r', priority: 1, resources: ['post'] }],
    })
    expect(result.issues.filter((issue) => issue.type === 'error')).toEqual([])
  })

  it('an empty `all` beside `any: undefined` holds on every request, in the interpreter and the table alike', () => {
    const group = { all: [], any: undefined } as unknown as AccessControl.IConditionGroup
    expect(evalConditionGroup(requestBy('u2'), group)).toBe(true)
    expect(matchesUnconditionally(group)).toBe(true)
  })
})

// SECURITY: a key with a value is still a second key, and a group with no list is still no group.
describe('control: what was refused for a real reason stays refused', () => {
  it.each([
    ['`all` and an empty `any`', { all: [isOwner], any: [] }, 'IAM_CONDITION_GROUP_INVALID'],
    [
      '`all` and an inherited `none`',
      Object.assign(Object.create({ none: [isOwner] }), { all: [isOwner] }),
      'IAM_CONDITION_GROUP_INVALID',
    ],
    ['`all` that holds undefined alone', { all: undefined }, 'IAM_CONDITION_ITEMS_NOT_ARRAY'],
    ['`any` that holds undefined alone', { any: undefined }, 'IAM_CONDITION_ITEMS_NOT_ARRAY'],
    ['a DTO group with no list', node({}), 'IAM_CONDITION_ITEMS_NOT_ARRAY'],
    ['a DTO leaf with no field', node({ operator: 'eq', value: 'x' }), 'IAM_CONDITION_GROUP_INVALID'],
  ])('%s is refused', (_label, group, code) => {
    expect(() => evalConditionGroup(requestBy('u1'), group as AccessControl.IConditionGroup)).toThrow(code)
    expect(matchesUnconditionally(group as AccessControl.IConditionGroup)).toBe(false)
  })

  it('a group key that holds undefined alone is refused by validatePolicy too', () => {
    const result = validatePolicy({
      algorithm: 'deny-overrides',
      id: 'owners',
      name: 'owners',
      rules: [
        {
          actions: ['update'],
          conditions: { all: undefined },
          effect: 'allow',
          id: 'r',
          priority: 1,
          resources: ['post'],
        },
      ],
    })
    expect(result.valid).toBe(false)
  })
})

/** A leaf whose fields sit behind getters over private fields, as an ORM model or a mapped row can be. */
class GetterLeaf {
  readonly #field: string | undefined
  readonly #operator: string
  readonly #value: unknown
  constructor(field: string | undefined, operator: string, value: unknown) {
    this.#field = field
    this.#operator = operator
    this.#value = value
  }
  get field(): string | undefined {
    return this.#field
  }
  get operator(): string {
    return this.#operator
  }
  get value(): unknown {
    return this.#value
  }
}

// SECURITY: a node that names `field` and no group key is a leaf, whatever its field holds. Read as a group because its
// field held undefined, a leaf whose keys sit behind getters held no key of its own, was the empty group, and was true.
describe('control: a leaf whose field holds undefined is still a leaf, and refused', () => {
  const LEAVES: [string, () => unknown][] = [
    ['a leaf of a class with getters', () => new GetterLeaf(undefined, 'eq', 'u1')],
    ['a plain leaf', () => ({ field: undefined, operator: 'eq', value: 'u1' })],
    ['a DTO leaf', () => node({ operator: 'eq', value: 'u1' })],
  ]

  it.each(LEAVES)('%s in a list is refused by the interpreter', (_label, make) => {
    const group = { all: [make()] } as unknown as AccessControl.IConditionGroup
    expect(() => evalConditionGroup(requestBy('u1'), group)).toThrow()
    expect(matchesUnconditionally(group)).toBe(false)
  })

  it.each(LEAVES)('%s in a list is denied by the table, first-applicable and explain()', async (_label, make) => {
    for (const combine of ['and', 'first-applicable'] as const) {
      const engine = engineWith({ all: [make()] }, combine, true)
      const post = { attributes: { ownerId: 'u1' }, id: 'p1', type: 'post' as const }
      expect(await engine.can('u1', 'update', post)).toBe(false)
      expect((await engine.explain('u1', 'update', post)).decision.allowed).toBe(false)
    }
  })
})

/** A node whose leaf keys but `field` sit behind getters, which reads as neither a leaf nor a group. */
class GetterOperator {
  get operator(): string {
    return 'eq'
  }
  get value(): string {
    return 'u1'
  }
}

// SECURITY: a rule's whole `conditions` that is a leaf is refused, as a plain one is. One whose keys sit behind getters
// held no key of its own, so it read as `{}`, no conditions, and the rule held for every request.
describe("a leaf whose keys sit behind getters, as a rule's whole conditions, is refused", () => {
  const ROOTS: [string, () => unknown][] = [
    ['with its field set', () => new GetterLeaf('resource.attributes.ownerId', 'eq', '$subject.id')],
    ['with its field undefined', () => new GetterLeaf(undefined, 'eq', 'u1')],
    ['with no field', () => new GetterOperator()],
  ]

  it.each(ROOTS)('%s, by the interpreter', (_label, make) => {
    const group = make() as AccessControl.IConditionGroup
    expect(() => evalConditionGroup(requestBy('u2'), group)).toThrow('IAM_CONDITION_GROUP_INVALID')
    expect(matchesUnconditionally(group)).toBe(false)
  })

  it.each(ROOTS)('%s, by the table, first-applicable and explain()', async (_label, make) => {
    for (const combine of ['and', 'first-applicable'] as const) {
      const engine = engineWith(make(), combine, true)
      const post = { attributes: { ownerId: 'u1' }, id: 'p1', type: 'post' as const }
      expect(await engine.can('u2', 'update', post)).toBe(false)
      expect((await engine.explain('u2', 'update', post)).decision.allowed).toBe(false)
    }
  })

  it('control: an object that holds nothing, of a class or not, is still no conditions', () => {
    for (const empty of [{}, Object.create(null), new (class Empty {})()]) {
      expect(evalConditionGroup(requestBy('u2'), empty)).toBe(true)
      expect(matchesUnconditionally(empty)).toBe(true)
    }
  })
})
