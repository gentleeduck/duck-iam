import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { validatePolicy } from '../../validate'
import { IamEngine } from '../engine'

// `resolve` answers `null` for a path whose root is not subject/resource/environment, or whose segments include a
// prototype key - on every request, for every input. A condition reading one has a single answer: with `eq` a deny
// never fires, with `neq` an allow grants everybody. An absent *attribute* is not the same thing and stays silent:
// only the request knows that.

const POST = { attributes: { sensitive: true }, id: 'p1', type: 'post' } as const
const ROLES: AccessControl.IRole[] = [{ id: 'editor', name: 'E', permissions: [] }]

/** The deny gets a companion allow in the same policy, or the verdict is `deny` whether the deny fired or not. */
function policyFor(field: string, effect: 'allow' | 'deny' = 'deny'): AccessControl.IPolicy {
  return {
    algorithm: 'deny-overrides',
    id: 'guard',
    name: 'banned may not delete',
    rules: [
      { actions: ['delete'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['post'] },
      {
        actions: ['delete'],
        conditions: { all: [{ field, operator: 'eq', value: true }] },
        effect,
        id: 'd',
        priority: 10,
        resources: ['post'],
      },
    ],
  }
}

async function build(policy: AccessControl.IPolicy, banned = true, mode: 'production' | 'development' = 'production') {
  const reported: string[] = []
  const adapter = new IamMemoryAdapter({ assignments: { u1: ['editor'] }, policies: [policy], roles: ROLES })
  await adapter.setSubjectAttributes('u1', { banned })
  const engine = new IamEngine({
    adapter,
    hooks: { onPolicyError: (e: Error, id: string) => reported.push(`${id}|${e.message}`) },
    mode,
  })
  return { engine, reported }
}

describe('a condition reading a path that can never resolve is reported', () => {
  it('CONTROL: the deny fires on a path that resolves, and the allow stands when it does not hold', async () => {
    const hit = await build(policyFor('subject.attributes.banned'), true)
    expect(await hit.engine.can('u1', 'delete', POST)).toBe(false)
    expect(hit.reported).toEqual([])

    const miss = await build(policyFor('subject.attributes.banned'), false)
    expect(await miss.engine.can('u1', 'delete', POST)).toBe(true)
    expect(miss.reported).toEqual([])

    // A second resolvable path, on the other root, so the control is not one lucky field.
    const viaResource = await build(policyFor('resource.attributes.sensitive'))
    expect(await viaResource.engine.can('u1', 'delete', POST)).toBe(false)
    expect(viaResource.reported).toEqual([])
  })

  for (const mode of ['production', 'development'] as const) {
    it(`reports a root outside the contract in ${mode} mode`, async () => {
      const { engine, reported } = await build(policyFor('user.banned'), true, mode)

      // The deny is gone: the behaviour the report explains, not one it changes.
      expect(await engine.can('u1', 'delete', POST)).toBe(true)
      expect(reported).toHaveLength(1)
      expect(reported[0]).toContain('guard|')
      expect(reported[0]).toContain('(deny) reads "user.banned"')
      expect(reported[0]).toMatch(/resolves to null on every request/)
      expect(reported[0]).toMatch(/never true with "eq" or "in"/)
    })
  }

  it('reports a capitalised root, which is not the same root', async () => {
    const { engine, reported } = await build(policyFor('Subject.attributes.banned'))
    expect(await engine.can('u1', 'delete', POST)).toBe(true)
    expect(reported).toHaveLength(1)
  })

  it('reports a prototype key at any segment', async () => {
    for (const field of ['subject.__proto__.banned', 'subject.constructor.banned', 'resource.prototype.x']) {
      const { engine, reported } = await build(policyFor(field))
      expect(await engine.can('u1', 'delete', POST)).toBe(true)
      expect(reported).toHaveLength(1)
      expect(reported[0]).toContain(JSON.stringify(field))
    }
  })

  it('names an allow rule as one', async () => {
    const { engine, reported } = await build(policyFor('user.banned', 'allow'))
    await engine.can('u1', 'delete', POST)
    expect(reported[0]).toContain('(allow) reads "user.banned"')
  })

  it('says that neq on such a path always holds, which is how an allow grants everybody', async () => {
    const guard = policyFor('user.banned', 'allow')
    const rules = guard.rules.map((rule) => ({
      ...rule,
      conditions: { all: [{ field: 'user.banned', operator: 'neq' as const, value: true }] },
    }))
    const { engine, reported } = await build({ ...guard, rules })
    expect(await engine.can('u1', 'delete', POST)).toBe(true)
    expect(reported[0]).toMatch(/always true with "neq", "nin", "not_contains" or "not_exists"/)
  })

  // SECURITY: `eq null` and `in` on a list that holds `null` are true where the path reads `null`, so on such a path an
  // allow lets in everyone. The advisory said "never true with eq or in", the opposite of what happens.
  it('says that a null in the operand makes eq and in true for every request', async () => {
    const tier: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'tier',
      name: 'gold tier may delete',
      rules: [
        {
          actions: ['delete'],
          conditions: { all: [{ field: 'user.tier', operator: 'in', value: ['gold', null] }] },
          effect: 'allow',
          id: 'gold',
          priority: 0,
          resources: ['post'],
        },
      ],
    }
    const { engine, reported } = await build(tier)
    expect(await engine.can('u1', 'delete', POST)).toBe(true)
    expect(reported[0]).toMatch(/unless the operand is null or a list that holds null, which turns each answer round/)
    // `not_exists` reads no operand, so a null there turns nothing round.
    expect(reported[0]).toMatch(/except for "not_exists", which reads no operand/)
    const { issues } = validatePolicy(tier)
    expect(issues).toEqual([
      expect.objectContaining({
        code: 'UNRESOLVABLE_FIELD',
        message: expect.stringMatching(/its operand holds null, so "in" is true for every request/),
      }),
    ])
  })

  it('stays silent for a merely absent attribute, which only the request can know', async () => {
    for (const field of ['subject.attributes.bannd', 'subject.banned', 'environment.ip']) {
      const { engine, reported } = await build(policyFor(field))
      expect(await engine.can('u1', 'delete', POST)).toBe(true)
      expect(reported).toEqual([])
    }
  })

  it('reaches a path nested inside any/none groups', async () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'guard',
      name: 'nested',
      rules: [
        { actions: ['delete'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['post'] },
        {
          actions: ['delete'],
          conditions: { any: [{ none: [{ field: 'user.banned', operator: 'eq', value: true }] }] },
          effect: 'deny',
          id: 'd',
          priority: 10,
          resources: ['post'],
        },
      ],
    }
    const { engine, reported } = await build(policy)
    await engine.can('u1', 'delete', POST)
    expect(reported).toHaveLength(1)
    expect(reported[0]).toContain('"user.banned"')
  })

  it('leaves a `$`-prefixed value operand to the report that already covers it', async () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'guard',
      name: 'operand',
      rules: [
        { actions: ['delete'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['post'] },
        {
          actions: ['delete'],
          conditions: { all: [{ field: 'subject.id', operator: 'eq', value: '$owner.id' }] },
          effect: 'deny',
          id: 'd',
          priority: 10,
          resources: ['post'],
        },
      ],
    }
    const { engine, reported } = await build(policy)
    await engine.can('u1', 'delete', POST)
    // `evalCondition` reports it per evaluation and answers Indeterminate, which is the stronger signal of the two.
    expect(reported).toHaveLength(1)
    expect(reported[0]).toBe('guard|IAM_CONDITION_OPERAND_TYPE')
  })

  it('reports once per policy, rule and path across invalidations', async () => {
    const { engine, reported } = await build(policyFor('user.banned'))
    await engine.can('u1', 'delete', POST)
    engine.cache.invalidate()
    await engine.can('u1', 'delete', POST)
    await engine.can('u2', 'delete', POST)
    expect(reported).toHaveLength(1)
  })

  it('falls back to console.warn when no hook is wired', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const adapter = new IamMemoryAdapter({
        assignments: { u1: ['editor'] },
        policies: [policyFor('user.banned')],
        roles: ROLES,
      })
      const engine = new IamEngine({ adapter, mode: 'production' })
      await engine.can('u1', 'delete', POST)
      expect(warn).toHaveBeenCalledTimes(1)
      expect(warn.mock.calls[0]?.[0]).toMatch(/"user\.banned"/)
    } finally {
      warn.mockRestore()
    }
  })
})

// SECURITY: a field with an empty segment read a key named '', which the request supplies, so the request steered the
// condition: `deny if resource.attributes.tenant. neq 'acme'` let `{ tenant: { '': 'acme' } }` through, and the report
// said the condition gave every request the same answer. It is Indeterminate now, in the table and in the interpreter,
// as a `$` reference with an empty segment is, and the report says so.
describe('a condition field with an empty segment', () => {
  const guard: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'p',
    name: 'P',
    rules: [
      { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 1, resources: ['doc'] },
      {
        actions: ['read'],
        conditions: { all: [{ field: 'resource.attributes.tenant.', operator: 'neq', value: 'acme' }] },
        effect: 'deny',
        id: 'd',
        priority: 2,
        resources: ['doc'],
      },
    ],
  }

  it.each(['production', 'development'] as const)(
    '%s: denies, whatever the request holds under the key',
    async (mode) => {
      const reported: string[] = []
      const engine = new IamEngine({
        adapter: new IamMemoryAdapter({ policies: [guard], roles: [] }),
        hooks: { onPolicyError: (e: Error, id: string) => reported.push(`${id}|${e.message}`) },
        mode,
      })
      const verdicts: boolean[] = []
      for (const attributes of [{ tenant: 'acme' }, { tenant: { '': 'acme' } }, { tenant: { '': 'other' } }]) {
        verdicts.push(await engine.can('u1', 'read', { attributes, id: 'd1', type: 'doc' }))
      }
      expect(verdicts).toEqual([false, false, false])
      const advisory = reported.filter((m) => m.includes('reads "resource.attributes.tenant."'))
      expect(advisory).toHaveLength(1)
      expect(advisory[0]).toMatch(/has an empty segment/)
      expect(advisory[0]).toMatch(/Indeterminate on every request/)
      expect(advisory[0]).not.toMatch(/the same answer/)
    },
  )

  it('reports the other reasons as before', async () => {
    const { engine, reported } = await build(policyFor('user.banned'))
    await engine.can('u1', 'delete', POST)
    expect(reported[0]).toMatch(/resolves to null on every request/)
    expect(reported[0]).not.toMatch(/empty segment/)
  })
})
