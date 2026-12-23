import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../index'

// The group counterpart of `unvalidated-policy-operand.test.ts`: `false` for an unevaluable group retires a deny.
// `savePolicy` refuses these, but seeded adapters and the exported evaluators skip validation.
type A = 'read'
type R = 'doc'

/** `{ all: [ ... ] }` nested `levels` deep around a leaf naming the banned tier. */
function nest(levels: number): unknown {
  let group: unknown = { all: [{ field: 'subject.attributes.tier', operator: 'eq', value: 'banned' }] }
  for (let i = 0; i < levels; i++) group = { all: [group] }
  return group
}

/** Allow everything, then deny the banned tier - with the group under test. */
const denyWith = (conditions: unknown) => ({
  algorithm: 'deny-overrides',
  id: 'p1',
  name: 'deny the banned tier',
  rules: [
    { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r-allow', priority: 1, resources: ['doc'] },
    { actions: ['read'], conditions, effect: 'deny', id: 'r-deny', priority: 2, resources: ['doc'] },
  ],
})

function seededEngine(conditions: unknown): IamEngine<A, R, string, string> {
  return new IamEngine<A, R, string, string>({
    adapter: new IamMemoryAdapter({
      attributes: { banned: { tier: 'banned' }, ok: { tier: 'gold' } },
      // biome-ignore lint/suspicious/noExplicitAny: a deliberately unevaluable group is the subject of the test
      policies: [denyWith(conditions) as any],
    }),
  })
}

const tierIs = (tier: string) => ({ field: 'subject.attributes.tier', operator: 'eq', value: tier })

const UNEVALUABLE: readonly [string, unknown][] = [
  ['nesting past the depth bound', nest(12)],
  ["a typo'd `all` key", { AND: [{ field: 'subject.attributes.tier', operator: 'eq', value: 'banned' }] }],
  ['an unrelated key', { foo: 1 }],
  // Each of these was read by its first key alone, which spares the banned tier.
  ['two keys, the first of which spares the banned tier', { all: [tierIs('nobody')], any: [tierIs('banned')] }],
  ['a typo beside the one key', { all: [tierIs('nobody')], anyy: [tierIs('banned')] }],
  ['a leaf that carries a group', { any: [{ ...tierIs('nobody'), any: [tierIs('banned')] }] }],
]

describe('a condition group nobody can evaluate does not retire the deny holding it', () => {
  it.each(UNEVALUABLE)('%s still denies when seeded past the validator', async (_label, conditions) => {
    const engine = seededEngine(conditions)
    expect(await engine.can('banned', 'read', { attributes: {}, type: 'doc' })).toBe(false)
  })

  it.each(UNEVALUABLE)('%s is refused on the write path', async (_label, conditions) => {
    const engine = seededEngine({ all: [] })
    // biome-ignore lint/suspicious/noExplicitAny: as above
    await expect(engine.admin.savePolicy(denyWith(conditions) as any)).rejects.toThrow()
  })

  it('control: the same deny with an evaluable group denies the banned tier and spares everyone else', async () => {
    // Without this, an engine that denies everything would satisfy the clauses above.
    const engine = seededEngine({ all: [{ field: 'subject.attributes.tier', operator: 'eq', value: 'banned' }] })
    expect(await engine.can('banned', 'read', { attributes: {}, type: 'doc' })).toBe(false)
    expect(await engine.can('ok', 'read', { attributes: {}, type: 'doc' })).toBe(true)
  })
})

const isOwner = { field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' }
const isDraft = { field: 'resource.attributes.status', operator: 'eq', value: 'draft' }

/** "Owners may edit, except drafts", in shapes the validators refuse and 6.0.0 read by their first key. */
const MISREAD: readonly [string, unknown][] = [
  ['all and none in one group', { all: [isOwner], none: [isDraft] }],
  ['none written before all', { none: [isDraft], all: [isOwner] }],
  // The compiled table took this one for no condition at all, and made the cell a constant allow.
  ['an empty all beside none', { all: [], none: [isDraft] }],
  ['a typo beside the one key', { all: [isOwner], nnone: [isDraft] }],
  ['a leaf that carries a group', { all: [{ ...isOwner, none: [isDraft] }] }],
]

type Kind = 'policy' | 'role'

function editEngine<M extends 'development' | 'production'>(kind: Kind, conditions: unknown, mode: M) {
  const errors: string[] = []
  const grant = { action: 'edit', resource: 'doc', ...(kind === 'role' ? { conditions } : {}) }
  const rule = { actions: ['edit'], conditions, effect: 'allow', id: 'edit-own', priority: 1, resources: ['doc'] }
  const engine = new IamEngine<'edit', 'doc', string, string, M>({
    adapter: new IamMemoryAdapter({
      assignments: { u1: ['editor'] },
      // biome-ignore lint/suspicious/noExplicitAny: shapes the validators refuse are the subject of the test
      policies: kind === 'policy' ? [{ algorithm: 'deny-overrides', id: 'p', name: 'p', rules: [rule] } as any] : [],
      // biome-ignore lint/suspicious/noExplicitAny: as above
      roles: [{ id: 'editor', name: 'editor', permissions: kind === 'role' ? [grant as any] : [] }],
    }),
    hooks: { onPolicyError: (err) => errors.push(err.message) },
    mode,
  })
  return { engine, errors }
}

const doc = (status: string) => ({ attributes: { ownerId: 'u1', status }, id: `d-${status}`, type: 'doc' as const })

describe('a group the validators refuse grants nothing, in either mode', () => {
  for (const mode of ['production', 'development'] as const) {
    for (const kind of ['policy', 'role'] as const) {
      it.each(MISREAD)(`${mode}, in a ${kind}: %s`, async (_label, conditions) => {
        const { engine, errors } = editEngine(kind, conditions, mode)
        const draft = await engine.can('u1', 'edit', doc('draft'))
        expect(draft).toBe(false)
        // Refused, as a group with no key it knows is, and not read in part: a published doc gets nothing from it either.
        expect(await engine.can('u1', 'edit', doc('published'))).toBe(false)
        expect(errors).toContain('IAM_CONDITION_GROUP_INVALID')
        if (mode === 'development') {
          const explained = await editEngine(kind, conditions, 'development').engine.explain('u1', 'edit', doc('draft'))
          expect(explained.decision.allowed).toBe(false)
        }
      })
    }
  }

  it.each(['policy', 'role'] as const)(
    'CONTROL: the same rule written as one group allows only the published doc, in a %s',
    async (kind) => {
      for (const mode of ['production', 'development'] as const) {
        const { engine, errors } = editEngine(kind, { all: [isOwner, { none: [isDraft] }] }, mode)
        expect(await engine.can('u1', 'edit', doc('published'))).toBe(true)
        expect(await engine.can('u1', 'edit', doc('draft'))).toBe(false)
        expect(errors).toEqual([])
      }
    },
  )
})

/** `items` with a hole after them: `every` and `some` pass over a hole, and reading one gives `undefined`. */
function holed(...items: unknown[]): unknown[] {
  const list = [...items]
  list.length += 1
  return list
}

/** "Owners may edit", with an item in its list that is neither a condition nor a group. */
const NOT_AN_ITEM: readonly [string, unknown][] = [
  ['null', { all: [isOwner, null] }],
  ['undefined', { all: [isOwner, undefined] }],
  ['a string', { all: [isOwner, 'x'] }],
  ['null in none', { all: [isOwner, { none: [null] }] }],
  // Passed over as no item at all, so these two allowed everyone.
  ['a hole in all', { all: holed() }],
  ['a hole in none', { none: holed() }],
]

describe('a list item that is neither a condition nor a group grants nothing, in either mode', () => {
  for (const mode of ['production', 'development'] as const) {
    for (const kind of ['policy', 'role'] as const) {
      it.each(NOT_AN_ITEM)(`${mode}, in a ${kind}: %s`, async (_label, conditions) => {
        const { engine, errors } = editEngine(kind, conditions, mode)
        expect(await engine.can('u1', 'edit', doc('published'))).toBe(false)
        expect(errors).toContain('IAM_CONDITION_GROUP_INVALID')
      })
    }
  }
})

/** Serves its roles as stored, past the memory adapter's copy, as an adapter that does not validate on read does. */
class StoredRoles extends IamMemoryAdapter {
  constructor(private readonly rows: AccessControl.IRole[]) {
    const empty = rows.map(({ id, name }) => ({ id, name, permissions: [] }))
    super({ assignments: { u1: ['reader'], u2: ['writer'] }, roles: empty })
  }

  override async listRoles(): Promise<AccessControl.IRole[]> {
    return this.rows
  }
}

// Development mode built its policies from every role it read, and froze each one by recursion without a bound.
describe('a role nested far past the depth bound fails only its own grant, in either mode', () => {
  let deep: unknown = { all: [] }
  for (let i = 0; i < 100_000; i++) deep = { all: [deep] }
  const rows = [
    { id: 'reader', name: 'reader', permissions: [{ action: 'read', conditions: deep, resource: 'doc' }] },
    { id: 'writer', name: 'writer', permissions: [{ action: 'write', resource: 'doc' }] },
  ] as unknown as AccessControl.IRole[]

  it.each(['production', 'development'] as const)('%s', async (mode) => {
    const errors: string[] = []
    const engine = new IamEngine({
      adapter: new StoredRoles(rows),
      hooks: {
        onError: (err) => {
          errors.push(`${err.constructor.name}: ${err.message}`)
        },
        onPolicyError: (err) => {
          errors.push(err.message)
        },
      },
      mode,
    })
    const doc = { attributes: {}, type: 'doc' }
    expect(await engine.can('u2', 'write', doc)).toBe(true)
    expect(await engine.can('u1', 'read', doc)).toBe(false)
    expect(errors.filter((message) => message.startsWith('RangeError'))).toEqual([])
    expect(errors).toContain('IAM_CONDITION_GROUP_INVALID')
  })
})
