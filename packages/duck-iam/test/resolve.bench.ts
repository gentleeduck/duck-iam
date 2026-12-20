/**
 * The smallest steps of a check: reading a field off the request, and matching one pattern.
 *
 *   bun run bench resolve
 *
 * Each takes a few nanoseconds, so a sample is `CALLS` of them: a mean of 0.01ms is 10ns a call. Calls are timed on the
 * built package, because Vitest turns every import inside `src` into a getter call. `bun run bench` builds it first.
 */
import { type IamRequest, matchesAction, matchesResource, matchesResourceHierarchical, resolve } from '@gentleduck/iam'
import { test } from 'vitest'

const CALLS = 1_000

const request: IamRequest.IAccessRequest = {
  action: 'read',
  resource: { attributes: { ownerId: 'u1' }, id: 'post-42', type: 'post' },
  subject: { attributes: { status: 'active' }, id: 'u1', roles: ['editor'] },
}

test('resolve()', async ({ bench }) => {
  await bench.compare(
    ...['action', 'subject.id', 'subject.attributes.status'].map((path) =>
      bench(path, () => {
        for (let i = 0; i < CALLS; i++) resolve(request, path)
      }),
    ),
  )
})

/** Per matcher: a value, then the patterns it is matched against. */
const MATCHERS = [
  [matchesAction, 'posts:read', ['posts:read', 'posts:write', '*', 'posts:*']],
  [matchesResource, 'org:project', ['org:project', 'org:invoice', 'org', 'org:*']],
  [matchesResourceHierarchical, 'org.project', ['org.project', 'org.invoice', 'org', 'org.*']],
] as const

for (const [matches, value, patterns] of MATCHERS) {
  test(`${matches.name}(), '${value}' against`, async ({ bench }) => {
    await bench.compare(
      ...patterns.map((pattern) =>
        bench(pattern, () => {
          for (let i = 0; i < CALLS; i++) matches(pattern, value)
        }),
      ),
    )
  })
}
