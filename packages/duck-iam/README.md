<p align="center">
  <img src="./public/logo-dark.svg" alt="@gentleduck/iam" width="120"/>
</p>

<h1 align="center">@gentleduck/iam</h1>

<p align="center">
  Modern ABAC/RBAC access control engine. Framework-agnostic core with integrations for Express, NestJS, Hono, Next.js, React, and Vue.
</p>

<p align="center">
  <a href="./LICENSE">MIT</a> -
  <a href="./CHANGELOG.md">Changelog</a> -
  <a href="./SECURITY.md">Security</a> -
  <a href="https://gentleduck.org/duck-iam">Docs</a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@gentleduck/iam"><img src="https://img.shields.io/npm/v/@gentleduck/iam.svg" alt="npm"/></a>
  <a href="https://www.npmjs.com/package/@gentleduck/iam"><img src="https://img.shields.io/npm/dm/@gentleduck/iam.svg" alt="downloads"/></a>
  <a href="./LICENSE"><img src="https://img.shields.io/npm/l/@gentleduck/iam.svg" alt="MIT"/></a>
</p>

---

Type-safe authorization engine for TypeScript. RBAC + ABAC with a policy engine, condition evaluation, scoped roles, and integrations for Express, NestJS, Hono, Next.js, React, Vue, and vanilla JS.

One small runtime dependency, `@gentleduck/error`, which `IamError` is built on. Tree-shakeable - see [Module sizes](#module-sizes-gzipped) below for real per-module numbers.

## Install

```bash
npm install @gentleduck/iam
# or
bun add @gentleduck/iam
```

## Quick start

```typescript
import { createIam } from '@gentleduck/iam/core'
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'

const access = createIam({
  actions: ['create', 'read', 'update', 'delete', 'manage'] as const,
  resources: ['post', 'comment', 'user', 'access-admin'] as const,
  roles: ['viewer', 'editor', 'admin'] as const,
})

const viewer = access.defineRole('viewer').grant('read', 'post').grant('read', 'comment').build()
const editor = access.defineRole('editor').inherits('viewer').grant('update', 'post').build()
// `manage` on `access-admin` is what the admin router below asks for.
const admin = access
  .defineRole('admin')
  .inherits('editor')
  .grantCRUD('post')
  .grantCRUD('comment')
  .grant('manage', 'access-admin')
  .build()

const policy = access
  .definePolicy('blog')
  .rule('owner-edit', (r) => r.allow().on('update').of('post').when((w) => w.isOwner()))
  .build()

const adapter = new IamMemoryAdapter({
  policies: [policy],
  roles: [viewer, editor, admin],
  assignments: { 'user-1': ['editor'] },
})

const engine = access.createEngine({ adapter })
const allowed = await engine.can('user-1', 'read', { type: 'post', attributes: {} })
// true
```

## Performance

Benchmarked against 5 other JS authorization libraries using vitest bench
(`bun run bench`). Every number in this section was measured at **6.1.0** on one
machine, as the fastest of three runs; read them as ratios, not as a current
reading of your hardware. Re-run `bun run bench` before quoting any of them. Two
different things get measured - keep them separate.

**Rule-matching only** (no adapter, no engine wrapper), checks per second:

| Library | checks/sec | vs CASL |
|---------|------------|---------|
| @casl/ability | ~81M | baseline |
| easy-rbac | ~26M | 3.2x slower |
| @rbac/rbac | ~13M | 6.3x slower |
| **@gentleduck/iam** `iamEvaluatePolicyFast()` | ~4.5M | 18x slower |
| accesscontrol | ~1.8M | 45x slower |
| casbin | ~640K | 127x slower |

**`engine.can()`** - the real entry point, full stack (adapter + hooks +
subject resolution + the compiled table):

| Mode | checks/sec | vs CASL |
|------|------------|---------|
| `mode: 'production'` (compiled table) | ~2.2M | ~37x slower |
| @casl/ability (ability pre-built, `.can()`) | ~82M | baseline |

`mode: 'development'` runs the same compiled table for the verdict and *also*
runs the interpreter, to recover the `reason`/`policy`/`rule` provenance the
table erases at compile time and to assert the two agree. That costs two to
four times production on the same machine, more as the catalog grows. That is the intent: development is where a
table/interpreter disagreement should surface, and production is where the
second evaluator would be pure overhead.

CASL is a narrower tool: one flat rule set, fully sync, no persistence
layer. `engine.can()` also runs a policy engine (4 combining algorithms
across N named policies), RBAC role inheritance, an adapter/cache/
invalidation layer, and lifecycle hooks - and it's `async`. That gap is
the cost of that surface, not inefficiency to chase down.

In practice it isn't the bottleneck: ~2.2M checks/sec is ~0.45µs per check
on one core - network, DB, and serialization around it cost more than
the check itself in any real request. Throughput doesn't degrade with
the number of roles either: a check looks only at the roles the person
holds, so it costs the same with 10,000 roles defined as with 14. What
actually constrains scale is catalog *shape* - very wide
action x resource grids, which take memory, and policies with wildcards,
which are evaluated on every request - not raw request throughput.

For the smallest bundle, import only what you use via subpaths:

```typescript
// Engine-only (skip adapters, server middleware, client wrappers)
import { IamEngine, iamEvaluatePolicyFast } from '@gentleduck/iam/core'

// Each adapter, server adapter, and client wrapper is a separate entry
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import { iamAdminRouter } from '@gentleduck/iam/server/express'
import { createIamAccessControl } from '@gentleduck/iam/client/react'

// Validator (15 KB) - loaded by engine.admin.savePolicy on first call,
// or imported directly for standalone validation tooling
import { validatePolicy } from '@gentleduck/iam/core/validate'

// Fluent builder (18 KB) - config-time only, separate subpath
import { definePolicy, defineRole } from '@gentleduck/iam/core/builder'
```

The engine is about 70 KB gzipped, and each adapter or server integration adds
2 to 14 KB. See [Module sizes](#module-sizes-gzipped).

## Features

- **RBAC + ABAC** combined in one engine
- **Policy engine** with 4 intra-policy algorithms (deny-overrides, allow-overrides, first-match, highest-priority) and 3 cross-policy combine modes (and / allow-overrides / first-applicable, the last in development mode only)
- **19 condition operators** (eq, neq, gt, lt, in, contains, starts_with, matches, exists, subset_of, before, after, and more)
- **Scoped roles** for multi-tenant systems
- **Dev/prod mode**: `check()` returns an `IDecision` in development and a bare boolean in production; `can()` returns a boolean in both
- **Explain API**: full evaluation trace showing exactly why a permission was granted or denied
- **Lifecycle hooks**: `beforeEvaluate`, `afterEvaluate`, `onDeny`, `onError`, `onPolicyError`, `onMetrics`, `onMutation`
- **Type-safe config**: actions, resources, roles, and scopes are checked at compile time

### SRE primitives

- **`engine.preload()`** - warm cache at boot; `{ validator: true }` also validates every stored row
- **`engine.healthCheck()`** - `/healthz`-ready probe with adapter latency + cache hit rate
- **`engine.stats.get()` / `engine.stats.reset()`** - cache hit / miss counters per cache
- **`engine.cache.invalidate()` / `invalidatePolicies()` / `invalidateRoles(id?)` / `invalidateSubject(id)`** - targeted cache flushes
- **`engine.admin.export()` / `import(snapshot, { mode })`** - schema-versioned policy + role snapshots for env promotion
- **`engine.dispose()`** - release the cross-instance invalidator subscription on shutdown
- **`IConfig.adapterTimeoutMs`** - `AbortController`-driven timeout on every adapter call, decision path and `engine.admin` alike (default 5 s)
- **`IConfig.hookTimeoutMs`** - bound on a promise a hook returns (default 5 s; `0` waits indefinitely)
- **`IConfig.maxPolicies` / `maxRoles`** - load-time caps that fail closed
- **`IConfig.allowFailOpen`** - explicit opt-in required whenever `defaultEffect` is `'allow'`, in every mode
- **`IConfig.invalidator`** - cross-instance cache-invalidation broadcaster
- **`createIamRedisInvalidator`** at `@gentleduck/iam/invalidators/redis` - pub/sub helper with self-echo filter
- **`iamCreateMetricsAggregator`** at `@gentleduck/iam/observability/metrics` - p50 / p95 / p99 over `onMetrics` events
- **HttpAdapter retry + per-request timeout + circuit breaker** (retries, backoff, threshold, cooldown)
- **Required `authorize` callback** on every admin router (Express, Hono, Next, Nest)

## Integrations

### Server middleware

```typescript
// Express, with the quick start's engine
import express from 'express'
import { iamAdminRouter, iamGuard } from '@gentleduck/iam/server/express'

const app = express()
app.delete('/posts/:id', iamGuard(engine, 'delete', 'post'), (req, res) => {
  res.json({ deleted: req.params.id })
})
// The admin router reads and writes the whole store: platform admins only. Ask the engine, with no scope, so a ban
// on the admin applies, and refuse a session acting as someone else.
const adminRouter = iamAdminRouter(engine, {
  authorize: async (req) =>
    req.user && !req.user.actingAs && (await engine.can(req.user.id, 'manage', { type: 'access-admin', attributes: {} }))
      ? { id: req.user.id }
      : false,
})
app.use('/admin', express.json(), adminRouter(express.Router))
```

```typescript check=fragment
// Hono
import { iamGuard, iamBindAdminRouter } from '@gentleduck/iam/server/hono'
app.delete('/posts/:id', iamGuard(engine, 'delete', 'post'), handler)
iamBindAdminRouter(adminApp, engine, {
  authorize: async (c) => {
    const userId = c.get('userId')
    if (typeof userId !== 'string' || c.get('actingAs')) return false
    return (await engine.can(userId, 'manage', { type: 'access-admin', attributes: {} })) ? { id: userId } : false
  },
})

// NestJS - @IamAuthorize checks nothing until the guard is bound, with @UseGuards or as APP_GUARD
import { Controller, Delete, Param, UseGuards } from '@nestjs/common'
import { iamNestAccessGuard, IamAuthorize, createIamAdminOperations } from '@gentleduck/iam/server/nest'
@UseGuards(iamNestAccessGuard(engine))
@Controller('posts')
class PostsController {
  @Delete(':id')
  @IamAuthorize({ action: 'delete', resource: 'post' })
  remove(@Param('id') id: string) {}
}

// Next.js
import { withIamAccess, createIamAdminHandlers } from '@gentleduck/iam/server/next'
export const DELETE = withIamAccess(engine, 'delete', 'post', handler, {
  getUserId: async () => (await auth()).userId, // required - headers are spoofable
})
```

### Client libraries

```typescript check=fragment
// React
import { createIamAccessControl } from '@gentleduck/iam/client/react'
const { AccessProvider, useAccess, Can, Cannot } = createIamAccessControl(React)

// Vue
import { createIamVueAccess } from '@gentleduck/iam/client/vue'
const { useAccess, Can, Cannot } = createIamVueAccess(vue)

// Vanilla JS
import { IamAccessClient } from '@gentleduck/iam/client/vanilla'
// The endpoint answers each user's own map at one URL, so it sends Cache-Control: private, no-store.
const client = await IamAccessClient.fromServer('/api/permissions')
client.can('read', 'post') // boolean
```

### Database adapters

```typescript
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import { IamFileAdapter } from '@gentleduck/iam/adapters/file'
import { IamPrismaAdapter } from '@gentleduck/iam/adapters/prisma'
import { IamDrizzleAdapter } from '@gentleduck/iam/adapters/drizzle'
import { IamRedisAdapter } from '@gentleduck/iam/adapters/redis'
import { IamHttpAdapter } from '@gentleduck/iam/adapters/http'
```

### Transactions

Writes and reads can run on a transaction you own. `withTransaction(tx)` returns a view of
the engine bound to your transaction handle; the handle is opaque to duck-iam and is handed
straight back to your adapter.

```typescript check=fragment
try {
  const pending = await db.transaction(async (tx) => {
    const perms = engine.withTransaction(tx)
    await perms.admin.assignRole(userId, 'admin', orgId)
    await tx.insert(members).values({ userId, orgId })
    return perms.pending
  })
  await pending.flush()   // invalidate and broadcast only after the commit
} catch (err) {
  engine.cache.invalidate()   // the COMMIT may have landed: clear every cache, here and on the peers
  throw err
}
```

A `COMMIT` that fails is an unknown outcome, not a rollback: the writes may have landed, and
the callback never hands back `pending`, so the `catch` clears every cache, here and through
the invalidator on every other engine.

better-sqlite3 and `bun:sqlite` run a transaction synchronously, so they cannot hold an async
callback like this one: better-sqlite3 throws `Transaction function cannot return a promise`
and the writes go on outside the transaction, and `bun:sqlite` commits each write at once.
Prisma's D1 adapter, and a drizzle `sqlite-proxy` that keeps no connection per transaction,
take a transaction and roll nothing back. On those drivers write through `engine.admin`
without a transaction, so each write clears the caches itself.

Writes go through `.admin`, the same interface as `engine.admin`, so there is one write
surface rather than two.

Reads on the bound view run against transaction-local caches, so they see the transaction's
own uncommitted grants; the shared engine keeps answering from its warm caches, which the
transaction never pollutes. Those local caches start empty and every write through
`perms.admin` clears them, which is what makes a read after such a write correct. A role or
policy row you write with `tx` itself, after the view has already read it, is not noticed.

**Cache invalidations do not fire inside a transaction** - including the `config.invalidator`
fleet broadcast. They buffer in `pending`, de-duplicated, and fire on `flush()`. A
rolled-back grant therefore never evicts another node's cache for a write that did not
happen. `pending.discard()` drops the buffer for an explicit rollback path. Call it on
rollback when the shared engine reads on the transaction's connection, as on one SQLite
connection: it also clears that engine's caches for what the transaction wrote. It cannot
mend the rest of that setup. On one connection shared by the process, an open transaction
takes in every statement the process sends, from other requests too: its rollback undoes
their writes, a ban that already resolved included, and their reads see its middle state.
Give each transaction a connection of its own, make other statements wait while one is
open, or do not use `withTransaction` there.

A transaction nested in another, `perms.engine.withTransaction(savepoint)`, writes into the
outer one, and only the outermost `flush()`, after the real commit, clears the shared caches
and sends `onMutation` events. Flush the nested `pending` once its savepoint is released, and
discard it after a rollback to it.

`withTransaction` needs an adapter that implements `withClient`. The drizzle and prisma
adapters do; memory, file, redis and http do not - they have no transaction to join - and
`withTransaction` throws rather than silently leaving writes outside yours.

### Batch writes

`assignRoles`, `revokeRoles` and `moveRoleScopes` take a list and report per-row outcomes.
(`invalidateSubjects` also takes a list, but it is a cache drop rather than a write and
returns `void`.)

```typescript
const result = await engine.admin.assignRoles([
  { subjectId: 'u1', roleId: 'admin' },
  { subjectId: 'u2', roleId: 'editor', scope: 'org-1' },
])
result.applied   // 2
result.outcomes  // one entry per input row, in input order
```

Every row is validated before any is written, so a malformed row aborts the batch instead
of half-applying it. Every cached subject is dropped once, however many rows the batch has.
The drizzle adapter collapses the writes into multi-row `INSERT`s and `DELETE`s - the
`DELETE` needs `or` in the adapter's `ops`, and revokes row by row without it - and runs the
batch in one transaction of its own on Postgres and MySQL. Prisma has `assignRoleMany`, in
one interactive transaction. Adapters with no set-based form loop. A check between two rows
would see the batch half done, so there, outside `withTransaction`, a batch that gives one
subject more than one role is refused before any write with `IAM_ENGINE_BATCH_NOT_ATOMIC`:
run it in a transaction, or make one call per role, a ban before the grant beside it.

Each outcome carries the row it answers, so nothing has to parse an id back into a triple,
and two structurally identical rows stay separate entries:

```typescript check=fragment
const result = await engine.admin.assignRoles(rows)
result.outcomes.map((o) => o.row) // the rows you passed in, same objects, same order
```

Both role writes are idempotent, so every row is `ok`: granting a role a subject already
holds is success, not a miss, exactly as the single-row `assignRole` treats it. `changed`
carries the finer answer:

```typescript
const again = await engine.admin.assignRoles([{ subjectId: 'u1', roleId: 'admin' }])
again.applied // 1 - the grant is in place

// `ok` is always `true`: a malformed row aborts the whole batch before any write, so
// there is no failed-row arm to narrow on. Read `value` directly.
const [outcome] = again.outcomes
outcome?.value.changed // false - this call is not what put it there
```

| `changed` | Meaning |
|---|---|
| `true` | this row accounts for a write the statement made |
| `false` | the row was already in the requested state, or an earlier row of the batch already accounts for that write |
| absent | the adapter could not say, and did not guess |

It is absent on MySQL, which has no `RETURNING`, and on every adapter that loops the
single-row methods, which return `void`. Neither pays for an extra read to find out.

Every write is credited to exactly one row - the first that accounts for it. Listing the
same triple twice reports `true` then `false` rather than both rows claiming a write the
database made once, and revoking `{u1, admin}` alongside `{u1, admin, scope: 'org-1'}` credits
the wildcard row, which already covers the narrower one. Neither is rejected; both are
answered honestly.

### Operability

```typescript check=fragment
import { createIamRedisInvalidator } from '@gentleduck/iam/invalidators/redis'
import { iamCreateMetricsAggregator } from '@gentleduck/iam/observability/metrics'

const metrics = iamCreateMetricsAggregator()
const engine = new IamEngine({
  adapter,
  invalidator: createIamRedisInvalidator({ client: redis }),
  hooks: { onMetrics: metrics.record },
})

await engine.preload()
app.get('/healthz', async (_, res) => res.json(await engine.healthCheck()))
// Behind the gate in front of your admin surface: the snapshot shows your deny ratio and how many checks failed open.
app.get('/metrics', requireAdmin, (_, res) => res.json(metrics.snapshot()))
```

The invalidator's `client` needs two Redis connections, not one - a subscribed
connection cannot issue other commands - and takes a `secret` for HMAC-SHA256
envelope signing, which should be set in production.

See the [production deployment guide](https://gentleduck.org/duck-iam/guides/production) for cache TTL trade-offs, multi-node invalidation patterns, fail-closed defaults, and SLO targets.

## Module sizes (gzipped)

What an app ships for each import, bundled and minified by esbuild, without your
framework and database driver.

| Module | Size |
|--------|------|
| `IamEngine`, with the compiled table the first check loads | ~70 KB |
| Each adapter, on top of the engine | 2 - 14 KB |
| Each server integration, on top of the engine | 8 - 11 KB |
| Each client library, on its own | 2.6 - 3.5 KB |
| `core/validate`, on its own | ~15 KB |
| `core/builder`, on its own (config-time only) | ~18 KB |
| Everything the root exports | ~74 KB |

The [benchmarks page](https://gentleduck.org/duck-iam/benchmarks) has
the sizes of whole apps.

## Docs

- **Reference (start here): [`docs/reference/`](./docs/reference/README.md)** - eleven pages
  covering the package subsystem by subsystem, written against the source. The engine and its
  config, the operator table, roles and scope, validation, the builder and traces, every
  adapter, the four server integrations, the clients, the devtools, and operations.
- Site: [gentleduck.org/duck-iam](https://gentleduck.org/duck-iam)
- Compiled engine internals (wildcard buckets, role bitmasks, the compiled table, with diagrams): [`docs/compiled-engine-explained.md`](./docs/compiled-engine-explained.md)
- Engine rewrite design history + known limits: [`docs/engine-rewrite.md`](./docs/engine-rewrite.md)
- Devtools: import `@gentleduck/iam/dt` to inspect policy evaluation inside your app
- Sibling repos: [`@gentleduck/auth`](https://www.npmjs.com/package/@gentleduck/auth), [`@gentleduck/ui`](https://github.com/gentleeduck/duck-ui), [`@gentleduck/upload`](https://github.com/gentleeduck/duck-upload), [`@gentleduck/md`](https://github.com/gentleeduck/duck-md)

## Contributing

PR checklist + style notes in the repo's [`CONTRIBUTING.md`](https://github.com/gentleeduck/duck-iam/blob/main/CONTRIBUTING.md).
Security disclosures: [`SECURITY.md`](./SECURITY.md).

## License

MIT. See [`LICENSE`](./LICENSE).
