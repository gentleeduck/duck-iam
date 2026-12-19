/** biome-ignore-all lint/style/noNonNullAssertion: every index is in range for the lists built here. */
/**
 * What an engine check costs with more policies around it, and what asking for many answers at once saves.
 *
 *   bun run bench engine
 *
 * Production mode, warm, one person. A check is too short to time on its own, so a sample is 100 of them, or 20 where
 * a batch is compared: the name of each test says which.
 *
 * Checks are timed on the built package, because Vitest turns every import inside `src` into a getter call, which
 * costs more than the check does. `bun run bench` builds it first.
 */
import { type AccessControl, IamEngine, type IamEngineTypes } from '@gentleduck/iam'
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import { iamCreateMetricsAggregator } from '@gentleduck/iam/observability/metrics'
import { test } from 'vitest'

const CHECKS = 100
const POST = { attributes: {}, type: 'post' }

/** One allow rule without conditions. */
const rule = (action: string, resource: string): AccessControl.IRule => ({
  actions: [action],
  conditions: { all: [] },
  effect: 'allow',
  id: `${action}:${resource}`,
  priority: 0,
  resources: [resource],
})

const policy = (id: string, rules: AccessControl.IRule[]): AccessControl.IPolicy => ({
  algorithm: 'deny-overrides',
  id,
  name: id,
  rules,
})

/** A warm engine for `u`, an editor who may read and update posts. */
async function engineWith(
  policies: AccessControl.IPolicy[],
  hooks: IamEngineTypes.IHooks = {},
): Promise<IamEngine> {
  const adapter = new IamMemoryAdapter({
    assignments: { u: ['editor'] },
    attributes: {},
    policies,
    roles: [
      {
        id: 'editor',
        name: 'editor',
        permissions: [
          { action: 'read', resource: 'post' },
          { action: 'update', resource: 'post' },
        ],
      },
    ],
  })
  const engine = new IamEngine({ adapter, cacheTTL: 3600, hooks, mode: 'production' })
  if (!(await engine.can('u', 'read', POST))) throw new Error('expected allow')
  return engine
}

/** `CHECKS` times the same check, which every set of policies here allows. */
const checksOf = (engine: IamEngine) => async (): Promise<void> => {
  for (let i = 0; i < CHECKS; i++) await engine.can('u', 'read', POST)
}

/** Only the last policy is about reading a post. */
const policies = (count: number, resource: string): AccessControl.IPolicy[] =>
  Array.from({ length: count }, (_, i) =>
    policy(`p${i}`, [rule(i === count - 1 ? 'read' : `other-${i}`, resource)]),
  )

for (const [name, resource] of [
  ['literal', 'post'],
  ['wildcard', '*'],
] as const) {
  test(`100 checks, by number of ${name} policies`, async ({ bench }) => {
    const counts = [1, 10, 50]
    const engines = await Promise.all(counts.map((count) => engineWith(policies(count, resource))))
    await bench.compare(...engines.map((engine, i) => bench(`${counts[i]} policies`, checksOf(engine))))
  })
}

test('100 checks, one policy of 51 literal rules', async ({ bench }) => {
  const literal = [...Array.from({ length: 50 }, (_, i) => rule(`other-${i}`, 'post')), rule('read', 'post')]
  const wildcard: AccessControl.IRule = { ...rule('admin:*', 'secret'), effect: 'deny' }
  const engines = await Promise.all([
    engineWith([policy('p', literal)]),
    engineWith([policy('p', [...literal, wildcard])]),
  ])
  await bench.compare(
    bench('as it is', checksOf(engines[0]!)),
    bench('with one unrelated wildcard rule', checksOf(engines[1]!)),
  )
})

test('20 checks for one person', async ({ bench }) => {
  const actions = ['read', 'update', 'delete', 'publish']
  const checks = Array.from({ length: 20 }, (_, i) => ({
    action: actions[i % actions.length]!,
    resource: i % 2 ? 'comment' : 'post',
  }))
  const plain = await engineWith([])
  const measured = await engineWith([], { onMetrics: iamCreateMetricsAggregator().record })
  await bench.compare(
    bench('can() 20 times', async () => {
      for (const { action, resource } of checks) await plain.can('u', action, { attributes: {}, type: resource })
    }),
    bench('permissions()', async () => {
      await plain.permissions('u', checks)
    }),
    bench('permissions(), metrics wired', async () => {
      await measured.permissions('u', checks)
    }),
    bench('permissions(), metrics wired, telemetry: false', async () => {
      await measured.permissions('u', checks, undefined, { telemetry: false })
    }),
  )
})
