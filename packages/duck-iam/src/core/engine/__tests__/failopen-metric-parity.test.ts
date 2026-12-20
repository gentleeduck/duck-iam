import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl } from '../../types'
import { IamEngine } from '../engine'

// Production runs the compiled table, not `evaluateFast`, so the `failOpen` metric must also flow through
// `abacFlatVote` / `rbacVote` / `evaluateDynamicCell`, or it stays flat in the mode that serves traffic.
type Action = 'read'
type ResourceType = 'doc'
type RoleId = 'reader'

/** Applicable to the request; its only rule's condition does not hold. */
const denyBanned: AccessControl.IPolicy<Action, ResourceType, RoleId> = {
  algorithm: 'deny-overrides',
  id: 'p-deny-banned',
  name: 'deny banned',
  rules: [
    {
      actions: ['read'],
      conditions: { all: [{ field: 'subject.attributes.tier', operator: 'eq', value: 'banned' }] },
      effect: 'deny',
      id: 'r-deny',
      priority: 1,
      resources: ['doc'],
    },
  ],
}

const allowRule: AccessControl.IPolicy<Action, ResourceType, RoleId> = {
  algorithm: 'first-match',
  id: 'p-allow',
  name: 'allow',
  rules: [
    { actions: ['read'], conditions: { all: [] }, effect: 'allow', id: 'r-allow', priority: 1, resources: ['doc'] },
  ],
}

/** One allow rule on `resource`, decided by its condition, so its table cell cannot hold a fixed answer. */
function allowWhen(
  id: string,
  condition: AccessControl.ICondition,
  resource: ResourceType | '*' = 'doc',
): AccessControl.IPolicy<Action, ResourceType, RoleId> {
  return {
    algorithm: 'first-match',
    id,
    name: id,
    rules: [
      {
        actions: ['read'],
        conditions: { all: [condition] },
        effect: 'allow',
        id: `r-${id}`,
        priority: 1,
        resources: [resource],
      },
    ],
  }
}

const HOLDS: AccessControl.ICondition = { field: 'subject.id', operator: 'eq', value: 'u1' }
/** A pattern taken from the request is refused, so evaluating this throws. */
const THROWS: AccessControl.ICondition = {
  field: 'subject.id',
  operator: 'matches',
  value: '$resource.attributes.pattern',
}

/** Compares with the request and does not hold: `u1` reads a resource whose `pattern` is `u1`. */
const NOT_THE_OWNER: AccessControl.ICondition = {
  field: 'subject.id',
  operator: 'neq',
  value: '$resource.attributes.pattern',
}

async function check(
  policies: Array<AccessControl.IPolicy<Action, ResourceType, RoleId>>,
  mode: AccessControl.Mode,
): Promise<{ allowed: boolean; failOpen: boolean }> {
  const onMetrics = vi.fn()
  const engine = new IamEngine<Action, ResourceType, RoleId, string, AccessControl.Mode>({
    adapter: new IamMemoryAdapter<Action, ResourceType, RoleId>({
      assignments: { u1: ['reader'] },
      policies,
      roles: [{ id: 'reader', name: 'Reader', permissions: [] }],
    }),
    allowFailOpen: true,
    cacheTTL: 0,
    defaultEffect: 'allow',
    hooks: { onMetrics },
    mode,
  })
  await engine.can('u1', 'read', { attributes: { pattern: 'u1' }, type: 'doc' })
  await engine.permissions('u1', [{ action: 'read', attributes: { pattern: 'u1' }, resource: 'doc' }])
  // Read off the metrics event, as `can()`'s return type depends on a runtime `mode`; the control checks the boolean.
  const [single, batch] = onMetrics.mock.calls.map(([e]) => ({ allowed: e.allowed, failOpen: e.failOpen }))
  expect(batch).toEqual(single)
  return { allowed: single?.allowed === true, failOpen: single?.failOpen === true }
}

describe('failOpen metric: development and production agree', () => {
  it.each([
    ['an applicable policy whose rules all evaluated false', [denyBanned], true],
    ['an explicit allow rule', [allowRule], false],
    ['the defaulting policy alongside an explicit allow', [denyBanned, allowRule], true],
    ['no policies at all', [], true],
    ['a conditional allow rule that held', [allowWhen('p-holds', HOLDS)], false],
    ['a conditional allow rule that held, over every resource', [allowWhen('p-holds', HOLDS, '*')], false],
    ['a rule that compares with the request and did not hold', [allowWhen('p-owner', NOT_THE_OWNER)], true],
    ['the same rule over every resource', [allowWhen('p-owner', NOT_THE_OWNER, '*')], true],
    ['an allow rule that could not be evaluated', [allowWhen('p-throws', THROWS)], true],
    ['an allow rule that could not be evaluated, over every resource', [allowWhen('p-throws', THROWS, '*')], true],
  ] as const)('%s', async (_name, policies, expected) => {
    const dev = await check([...policies], 'development')
    const prod = await check([...policies], 'production')
    expect(dev.allowed).toBe(true)
    expect(prod.allowed).toBe(true)
    expect(dev.failOpen).toBe(expected)
    expect(prod.failOpen).toBe(expected)
  })

  // Control: with a deny fallback there is nothing to report, so an always-set flag fails here.
  it('control: never raised when the fallback is a deny', async () => {
    const onMetrics = vi.fn()
    const engine = new IamEngine<Action, ResourceType, RoleId>({
      adapter: new IamMemoryAdapter<Action, ResourceType, RoleId>({
        assignments: { u1: ['reader'] },
        policies: [denyBanned],
        roles: [{ id: 'reader', name: 'Reader', permissions: [] }],
      }),
      cacheTTL: 0,
      defaultEffect: 'deny',
      hooks: { onMetrics },
    })
    expect(await engine.can('u1', 'read', { attributes: {}, type: 'doc' })).toBe(false)
    expect(onMetrics.mock.calls[0]?.[0].failOpen).toBe(false)
  })
})
