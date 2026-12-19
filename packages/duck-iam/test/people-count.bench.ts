/** biome-ignore-all lint/style/noNonNullAssertion: every index is in range for the people built here. */
/**
 * How a check scales with the number of people in the subject cache, in production mode.
 *
 *   bun run bench people-count
 *
 * The rows of one test hold the same number of people and differ in how many of them ask, because a few busy ones, such
 * as service accounts, are the hard case for a cache that keeps its entries in order of use. A check is too short to
 * time on its own, so a sample is `CHECKS` of them: a mean of 0.05ms is 0.5us a check.
 *
 * Checks are timed on the built package, because Vitest turns every import inside `src` into a getter call, which
 * costs more than the check does. `bun run bench` builds it first.
 */
import { IamEngine } from '@gentleduck/iam'
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import { test } from 'vitest'

const CHECKS = 100
const CACHE_SIZES = [1_000, 10_000] as const
const RUN = { iterations: 12, time: 1_000, warmupIterations: 3, warmupTime: 250 }
const POST = { attributes: {}, type: 'post' } as const

/** `CHECKS` checks, asked by `asking` people in turn. Throws on a refusal, so a fast wrong answer is never timed. */
async function checksBy(asking: number, people: number, cacheSize: number): Promise<() => Promise<void>> {
  const ids = Array.from({ length: people }, (_, i) => `user-${i}`)
  const adapter = new IamMemoryAdapter({
    assignments: Object.fromEntries(ids.map((id) => [id, ['reader']])),
    attributes: {},
    policies: [],
    roles: [{ id: 'reader', name: 'reader', permissions: [{ action: 'read', resource: 'post' }] }],
  })
  const engine = new IamEngine({ adapter, cacheTTL: 3600, maxCacheSize: cacheSize, mode: 'production' })
  for (const id of ids) {
    if (!(await engine.can(id, 'read', POST))) throw new Error(`${id}: expected allow`)
  }
  let turn = 0
  return async () => {
    for (let i = 0; i < CHECKS; i++) await engine.can(ids[turn++ % asking]!, 'read', POST)
  }
}

for (const size of CACHE_SIZES) {
  test(`can(), ${size} people cached`, async ({ bench }) => {
    const asking = [1, 2, 20, 200, size]
    const runs = await Promise.all(asking.map((count) => checksBy(count, size, size)))
    await bench.compare(...runs.map((run, i) => bench(`${asking[i]} of them asking`, run)), RUN)
  })
}

test('can(), twice as many people as the cache holds, every check loads one', async ({ bench }) => {
  const runs = await Promise.all(CACHE_SIZES.map((size) => checksBy(size * 2, size * 2, size)))
  await bench.compare(...runs.map((run, i) => bench(`${CACHE_SIZES[i]} cached`, run)), RUN)
})
