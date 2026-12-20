/** biome-ignore-all lint/style/noNonNullAssertion: every index is in range for the catalogs built here. */
/**
 * How the engine scales with the number of roles, in production mode.
 *
 *   bun run bench role-count
 *
 * The rows of one test make the same check for someone holding three roles, and differ only in how many other roles
 * exist. A check is too short to time on its own, so a sample is `CHECKS` of them: a mean of 0.05ms is 0.5us a check.
 *
 * Checks are timed on the built package, because Vitest turns every import inside `src` into a getter call, which
 * costs more than the check does. `bun run bench` builds it first.
 */
import { setFlagsFromString } from 'node:v8'
import { runInNewContext } from 'node:vm'
import { type AccessControl, IamEngine } from '@gentleduck/iam'
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import { test } from 'vitest'
import { compileTable } from '../src/core/engine/compiled/compiled.compile'

const CHECKS = 100
const ROLE_COUNTS = [14, 32, 33, 100, 1_000, 10_000] as const
/** The fewest iterations stays low for the slow rows, such as a recompile at 10,000 roles. */
const RUN = { iterations: 12, time: 1_000, warmupIterations: 3, warmupTime: 250 }

const ACTIONS = ['read', 'create', 'update', 'delete', 'publish', 'archive', 'comment', 'approve', 'export', 'share']
const RESOURCES = Array.from({ length: 20 }, (_, i) => `res-${i}`)
const IS_OWNER: AccessControl.IConditionGroup = {
  all: [{ field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' }],
}

const KINDS = ['plain', 'scoped', 'conditional', 'wildcard'] as const
type Kind = (typeof KINDS)[number]

/** Every role's grant of this kind is on `post`, so a check there meets as many of them as there are roles. */
function grantOf(kind: Kind, i: number): AccessControl.IPermission[] {
  switch (kind) {
    case 'plain':
      return []
    case 'scoped':
      return [{ action: 'update', resource: 'post', scope: `org-${i}` }]
    case 'conditional':
      return [{ action: 'update', conditions: IS_OWNER, resource: 'post' }]
    case 'wildcard':
      return [{ action: '*', resource: 'post' }]
  }
}

/** Five plain grants a role, in inheritance chains of four, plus the kind under test. */
function catalog(kind: Kind, count: number): AccessControl.IRole[] {
  return Array.from({ length: count }, (_, i) => ({
    id: `role-${i}`,
    inherits: i % 4 === 0 ? [] : [`role-${i - 1}`],
    name: `role-${i}`,
    permissions: [
      ...Array.from({ length: 5 }, (_, k) => ({
        action: ACTIONS[(i * 7 + k * 3) % ACTIONS.length]!,
        resource: RESOURCES[(i * 5 + k * 11) % RESOURCES.length]!,
      })),
      ...grantOf(kind, i),
    ],
  }))
}

/** Every role inherits one base role with 50 conditional grants, as tenant roles usually do. */
function sharedBaseCatalog(count: number): AccessControl.IRole[] {
  const base: AccessControl.IRole = {
    id: 'base',
    name: 'base',
    permissions: Array.from({ length: 50 }, (_, k) => ({
      action: 'update',
      conditions: IS_OWNER,
      resource: `owned-${k}`,
    })),
  }
  return [base, ...catalog('plain', count - 1).map((role) => ({ ...role, inherits: ['base'] }))]
}

function engineFor(roles: AccessControl.IRole[], held: readonly string[]): IamEngine {
  const adapter = new IamMemoryAdapter({ assignments: { u: [...held] }, attributes: { u: {} }, policies: [], roles })
  return new IamEngine({ adapter, cacheTTL: 3600, mode: 'production' })
}

/** The first role, one near the middle and the last that starts a chain: none of them inherits, whatever the count. */
function threeRoles(count: number): string[] {
  const last = Math.floor((count - 1) / 4) * 4
  return [0, Math.floor(last / 8) * 4, last].map((i) => `role-${i}`)
}

/** A pair that some role grants and none of `held` does, which is what most refusals look like. */
function ungranted(roles: readonly AccessControl.IRole[], held: readonly string[]): AccessControl.IPermission {
  const own = roles.filter((role) => held.includes(role.id)).flatMap((role) => role.permissions)
  const free = roles
    .flatMap((role) => role.permissions)
    .find((perm) => !own.some((p) => p.action === perm.action && p.resource === perm.resource))
  if (!free) throw new Error('every granted pair is held')
  return free
}

interface ICheck {
  readonly action: string
  readonly type: string
  readonly ownerId: string
  readonly scope?: string
}

function checkFor(
  kind: Kind,
  roles: readonly AccessControl.IRole[],
  held: readonly string[],
  allowed: boolean,
): ICheck {
  const last = held[held.length - 1]!
  if (kind === 'scoped') {
    return { action: 'update', ownerId: 'u', scope: allowed ? last.replace('role', 'org') : 'org-none', type: 'post' }
  }
  if (kind === 'conditional') return { action: 'update', ownerId: allowed ? 'u' : 'someone-else', type: 'post' }
  if (kind === 'wildcard' && allowed) return { action: 'update', ownerId: 'u', type: 'post' }
  const perm = allowed ? roles.find((role) => role.id === last)!.permissions[0]! : ungranted(roles, held)
  return { action: perm.action, ownerId: 'u', type: perm.resource }
}

/** `CHECKS` checks on a warm engine. Throws on the wrong verdict, so a fast wrong answer is never timed. */
async function checksOf(engine: IamEngine, check: ICheck, allowed: boolean): Promise<() => Promise<void>> {
  const { action, ownerId, scope, type } = check
  const resource = { attributes: { ownerId }, type }
  if ((await engine.can('u', action, resource, undefined, scope)) !== allowed) {
    throw new Error(`${action} on ${type}: expected ${allowed ? 'allow' : 'refuse'}`)
  }
  return async () => {
    for (let i = 0; i < CHECKS; i++) await engine.can('u', action, resource, undefined, scope)
  }
}

function prepare(
  kind: Kind,
  roles: AccessControl.IRole[],
  held: readonly string[],
  allowed: boolean,
): Promise<() => Promise<void>> {
  return checksOf(engineFor(roles, held), checkFor(kind, roles, held, allowed), allowed)
}

/** A test that times what `prepareRun` hands back for each number of roles, one row each. */
function testByRoleCount(
  name: string,
  prepareRun: (count: number) => Promise<() => Promise<void>>,
  counts: readonly number[] = ROLE_COUNTS,
): void {
  test(name, async ({ bench }) => {
    const runs = await Promise.all(counts.map(prepareRun))
    await bench.compare(...runs.map((run, i) => bench(`${counts[i]} roles`, run)), RUN)
  })
}

for (const kind of KINDS) {
  for (const allowed of [true, false]) {
    testByRoleCount(`can(), ${kind} grant, ${allowed ? 'allowed' : 'refused'}, three roles held`, (count) =>
      prepare(kind, catalog(kind, count), threeRoles(count), allowed),
    )
  }
}

for (const kind of KINDS) {
  testByRoleCount(
    `can(), ${kind} grant, refused, every role but one held`,
    (count) => {
      const roles = catalog(kind, count - 1)
      const held = roles.map((role) => role.id)
      const unheld = { id: 'unheld', name: 'unheld', permissions: [{ action: 'update', resource: 'vault' }] }
      return prepare(kind, [...roles, unheld], held, false)
    },
    ROLE_COUNTS.filter((count) => count <= 1_000),
  )
}

// What most people meet in a shared catalog: a wildcard grant that every other role has and they do not. Tenants give
// each role its own pattern, so there are as many patterns as roles.
for (const [name, resourceOf] of [
  ['one resource', () => 'post'],
  ['a pattern each', (i: number) => `store-${i}.*`],
] as const) {
  testByRoleCount(`can(), wildcard grants only other people hold, ${name}, refused`, (count) => {
    const roles: AccessControl.IRole[] = Array.from({ length: count - 1 }, (_, i) => ({
      id: `role-${i}`,
      name: `role-${i}`,
      permissions: [{ action: '*', resource: resourceOf(i) }],
    }))
    roles.push({ id: 'staff', name: 'staff', permissions: [{ action: 'read', resource: 'post' }] })
    const type = name === 'one resource' ? 'post' : `store-${count - 2}.order`
    return checksOf(engineFor(roles, ['staff']), { action: 'update', ownerId: 'u', type }, false)
  })
}

testByRoleCount('First check for a person with three roles and ten scoped ones, one check a sample', async (count) => {
  const engine = engineFor(catalog('plain', count), threeRoles(count))
  for (let i = 0; i < 10; i++) await engine.admin.assignRole('u', `role-${i}`, `site-${i}`)
  return async () => {
    engine.cache.invalidateSubject('u')
    await engine.can('u', 'read', { attributes: {}, type: 'res-0' })
  }
})

const CATALOGS = [
  ['conditional grants', (count: number) => catalog('conditional', count)],
  ['one shared base role', sharedBaseCatalog],
] as const

// A role change reloads the roles and recompiles the table. A policy change, with no policies to reload, only recompiles
// it, so its first check is the compile time.
for (const changed of ['role', 'policy'] as const) {
  for (const [name, rolesFor] of CATALOGS) {
    testByRoleCount(`First check after a ${changed} changes, ${name}, one check a sample`, async (count) => {
      const engine = engineFor(rolesFor(count), threeRoles(count - 1))
      return async () => {
        if (changed === 'role') engine.cache.invalidateRoles()
        else engine.cache.invalidatePolicies()
        await engine.can('u', 'read', { attributes: {}, type: 'res-0' })
      }
    })
  }
}

test('Table memory', () => {
  setFlagsFromString('--expose_gc')
  const gc = runInNewContext('gc') as () => void
  const used = (): number => {
    gc()
    gc()
    const { arrayBuffers, heapUsed } = process.memoryUsage()
    return heapUsed + arrayBuffers
  }
  console.table(
    CATALOGS.flatMap(([name, rolesFor]) =>
      ROLE_COUNTS.map((count) => {
        const roles = rolesFor(count)
        // A small table is lost in the noise of the heap, so weigh a thousand roles' worth of them.
        const copies = Math.ceil(1_000 / count)
        const before = used()
        const tables = Array.from({ length: copies }, () => compileTable(roles, [], 'and'))
        const tableKB = Math.round((used() - before) / 1024 / tables.length)
        return { catalog: name, roles: count, tableKB }
      }),
    ),
  )
})
