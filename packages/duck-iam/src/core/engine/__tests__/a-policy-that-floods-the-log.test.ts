import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

// The table build reports what makes a rule or a policy dead, once for each finding. A finding quoted a whole list,
// such as the policy's targets, and each rule had a report of its own, so one stored policy could write tens of MB
// for each engine that built a table from it. Each policy now gets its first few findings of a kind in full, with
// lists cut short, and one line that counts the rest.

const POST = { attributes: {}, id: 'p1', type: 'post' }
const ROLES: AccessControl.IRole[] = [{ id: 'writer', name: 'W', permissions: [{ action: 'read', resource: 'post' }] }]
const MANY = 400

const rule = (id: string, over: Partial<AccessControl.IRule> = {}): AccessControl.IRule => ({
  actions: ['delete'],
  conditions: { all: [] },
  effect: 'deny',
  id,
  priority: 1,
  resources: ['post'],
  ...over,
})
const policy = (id: string, rules: AccessControl.IRule[], targets?: AccessControl.IPolicy['targets']) =>
  ({ algorithm: 'deny-overrides', id, name: id, rules, ...(targets && { targets }) }) as AccessControl.IPolicy

async function reportsFor(policies: AccessControl.IPolicy[]): Promise<{ engine: IamEngine; reported: string[] }> {
  const reported: string[] = []
  const engine = new IamEngine({
    adapter: new IamMemoryAdapter({ assignments: { u1: ['writer'] }, policies, roles: ROLES }),
    hooks: { onPolicyError: (e: Error) => reported.push(e.message) },
    mode: 'production',
  })
  await engine.can('u1', 'read', POST)
  return { engine, reported }
}

const bytes = (messages: readonly string[]) => messages.reduce((n, m) => n + m.length, 0)
const many = (make: (i: number) => AccessControl.IRule) => Array.from({ length: MANY }, (_, i) => make(i))

describe('a policy with many findings of one kind', () => {
  it('reports rules its targets exclude: the first few in full, with the targets cut short, and one count', async () => {
    const actions = Array.from({ length: 2000 }, (_, i) => `act-${i}`)
    const rules = [rule('live', { actions: ['act-0'] }), ...many((i) => rule(`r${i}`))]
    const { reported } = await reportsFor([policy('p', rules, { actions })])

    expect(reported).toHaveLength(6)
    expect(reported[0]).toContain('"r0"')
    expect(reported[0]).toContain('"act-0"')
    expect(reported[0]).toContain('and 1995 more')
    expect(reported[5]).toContain(`${MANY - 5} more`)
    expect(bytes(reported)).toBeLessThan(5000)
  })

  it('reports targets no rule can match with the list cut short', async () => {
    const actions = Array.from({ length: 2000 }, (_, i) => `act-${i}`)
    const { reported } = await reportsFor([policy('p', [rule('r')], { actions })])

    expect(reported).toHaveLength(1)
    expect(reported[0]).toContain('and 1995 more')
    expect(bytes(reported)).toBeLessThan(1000)
  })

  it.each([
    ['rules no request can reach', () => many((i) => rule(`r${i}`, { actions: [] }))],
    [
      'conditions that read a path that never resolves',
      () =>
        many((i) => rule(`r${i}`, { conditions: { all: [{ field: 'nowhere.at.all', operator: 'eq', value: 1 }] } })),
    ],
  ])('reports %s: the first few in full and one count', async (_what, rules) => {
    const { reported } = await reportsFor([policy('p', rules())])

    expect(reported).toHaveLength(6)
    expect(reported[5]).toContain(`${MANY - 5} more`)
    expect(bytes(reported)).toBeLessThan(5000)
  })

  it('reports role targets no stored role defines: the first few in full and one count', async () => {
    const roles = Array.from({ length: MANY }, (_, i) => `ghost-${i}`)
    const { reported } = await reportsFor([policy('p', [rule('r', { actions: ['read'] })], { roles })])

    expect(reported).toHaveLength(6)
    expect(reported[5]).toContain(`${MANY - 5} more`)
  })

  // The field of a condition that is false for every request went into the report whole.
  it('quotes a long condition field cut short', async () => {
    const field = `subject.attributes.${'x'.repeat(3_000_000)}`
    const conditions = { all: [{ field, operator: 'in' as const, value: [] }] }
    const { reported } = await reportsFor([policy('p', [rule('r', { conditions })])])

    expect(reported.length).toBeGreaterThan(0)
    expect(Math.max(...reported.map((m) => m.length))).toBeLessThan(1000)
  })

  it('quotes a long role id a subject holds, which no stored role defines, cut short', async () => {
    const reported: string[] = []
    const engine = new IamEngine({
      adapter: new IamMemoryAdapter({ policies: [], roles: ROLES }),
      hooks: { onPolicyError: (e: Error) => reported.push(e.message) },
      mode: 'production',
    })
    const roles = ['writer', 'g'.repeat(3_000_000)]
    await engine.authorize({ action: 'read', resource: POST, subject: { attributes: {}, id: 'u1', roles } })

    expect(reported).toHaveLength(1)
    expect(reported[0]?.length).toBeLessThan(1000)
  })

  it('quotes a long id cut short', async () => {
    const { reported } = await reportsFor([policy('p', [rule('x'.repeat(5000), { actions: [] })])])

    expect(reported).toHaveLength(1)
    expect(reported[0]?.length).toBeLessThan(1000)
  })

  it('says nothing again when the table is built again from the same rows', async () => {
    const { engine, reported } = await reportsFor([
      policy(
        'p',
        many((i) => rule(`r${i}`, { actions: [] })),
      ),
    ])
    const first = reported.length

    engine.cache.invalidate()
    await engine.can('u1', 'read', POST)

    expect(reported).toHaveLength(first)
  })
})
