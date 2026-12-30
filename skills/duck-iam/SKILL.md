---
name: duck-iam
description: >-
  Activate when working with @gentleduck/iam for RBAC/ABAC authorization,
  defining roles and policies, creating access control middleware for
  Express/Hono/Next.js, building permission checks in React, or configuring
  the duck-iam engine with adapters. Covers role builders, policy builders,
  rule builders, condition builders, server guards, and client-side
  permission components.
allowed-tools: Read Grep Glob Bash Edit Write
---

# @gentleduck/iam

Modern ABAC/RBAC access control engine. Framework-agnostic core with integrations for Express, Hono, Next.js, NestJS, React, and Vue.

## Package Exports

```
@gentleduck/iam              # Main entry (re-exports core)
@gentleduck/iam/core         # Core engine, builders, evaluate, explain
@gentleduck/iam/core/validate     # validatePolicy, validateRole(s), parsePolicyRow, parseRoleRow
@gentleduck/iam/core/builder      # Builders alone, for config-time code
@gentleduck/iam/core/explain      # explainEvaluation, iamEscapeHtml
@gentleduck/iam/core/schema       # POLICY_JSON_SCHEMA
@gentleduck/iam/adapters/memory   # In-memory adapter (tests, one-process prototypes)
@gentleduck/iam/adapters/file     # JSON file adapter
@gentleduck/iam/adapters/prisma   # Prisma ORM adapter
@gentleduck/iam/adapters/drizzle  # Drizzle ORM adapter
@gentleduck/iam/adapters/drizzle/pg      # Drizzle tables for Postgres
@gentleduck/iam/adapters/drizzle/mysql   # Drizzle tables for MySQL
@gentleduck/iam/adapters/drizzle/sqlite  # Drizzle tables for SQLite
@gentleduck/iam/adapters/redis    # Redis adapter
@gentleduck/iam/adapters/http     # HTTP adapter (remote engine)
@gentleduck/iam/invalidators/redis     # createIamRedisInvalidator: cache clears across processes
@gentleduck/iam/observability/metrics  # iamCreateMetricsAggregator for hooks.onMetrics
@gentleduck/iam/server/express    # Express middleware + guards
@gentleduck/iam/server/hono       # Hono middleware + guards
@gentleduck/iam/server/next       # Next.js App Router integration
@gentleduck/iam/server/nest       # NestJS guard + @IamAuthorize decorator (bind the guard, or nothing is checked)
@gentleduck/iam/server/generic    # Framework-agnostic server helpers
@gentleduck/iam/client/react      # React provider, hooks, components
@gentleduck/iam/client/vue        # Vue composables
@gentleduck/iam/client/vanilla    # Vanilla JS permission checker
@gentleduck/iam/dt                # Devtools panels (development only)
@gentleduck/iam/dt/v2             # Devtools panels on duck-ui + Tailwind
```

## Quick Setup

### 1. Define Your Access Schema

Use `createIam` with `as const` arrays for full type safety. Every builder method constrains actions, resources, roles, and scopes at compile time.

```ts
import { createIam, type DotPath } from '@gentleduck/iam'

// The fields your conditions read. It types every dot-path below.
interface AppContext extends DotPath.IDefaultContext {
  subject: { id: string; roles: string[]; attributes: { department: string; status: 'active' | 'banned' } }
  resource: { type: 'post' | 'comment' | 'user'; id?: string; attributes: { ownerId: string } }
  // The engine sets neither field. Pass them in, on the business's clock: dayOfWeek is 0 (Sunday) to 6.
  environment: { hour: number; dayOfWeek: number }
  scope: string
}

const access = createIam({
  // `manage` on `access-admin` is what the admin router asks for in section 7.
  actions: ['create', 'read', 'update', 'delete', 'publish', 'manage'] as const,
  resources: ['post', 'comment', 'user', 'access-admin'] as const,
  roles: ['viewer', 'editor', 'admin'] as const,
  scopes: ['org-acme', 'org-globex'] as const,
  context: {} as unknown as AppContext, // phantom field for typed dot-paths
})
```

### 2. Define Roles (RBAC)

```ts
const viewer = access.defineRole('viewer')
  .name('Viewer')
  .desc('Read-only access')
  .grantRead('post', 'comment')
  .build()

const editor = access.defineRole('editor')
  .name('Editor')
  .inherits('viewer')
  .grant('create', 'post')
  .grant('update', 'post')
  .grantCRUD('comment')
  .grantWhen('delete', 'post', w => w.isOwner())
  .build()

const admin = access.defineRole('admin')
  .name('Administrator')
  .grantAll('*')
  .build()
```

**Role builder API:**
- `.name(n)` / `.desc(d)` -- display name and description
- `.inherits(...roleIds)` -- inherit permissions from parent roles (recursive, cycle-safe). A second call replaces the parents of the first, so pass them all in one call
- `.scope(s)` -- restrict the permissions the role grants itself to a scope. The ones it inherits keep the scope of the role that grants them, so a scoped role held globally still grants those everywhere; assign the role at a scope to confine both
- `.grant(action, resource, scope?)` -- single permission
- `.grantScoped(scope, action, resource)` -- single scoped permission
- `.grantWhen(action, resource, fn)` -- conditional permission
- `.grantAll(resource)` -- all actions on a resource (`'*'` for everything)
- `.grantRead(...resources)` -- read access on multiple resources
- `.grantCRUD(resource)` -- create/read/update/delete
- `.meta(attrs)` -- arbitrary metadata
- `.build()` -- returns plain `Role` object

### 3. Define Policies (ABAC)

```ts
// No writes on weekends. Written as an allow on weekdays: a policy that covers a write and allows nothing denies it,
// so this denies the weekend and a check that carries no dayOfWeek. A deny on [0, 6] alone would deny every write,
// every day, and a deny with an allow for the rest would let a check with no dayOfWeek through.
const weekdayWrites = access.definePolicy('weekday-writes')
  .name('Writes on weekdays only')
  .rule('allow-weekday-writes', r => r
    .allow()
    .on('create', 'update', 'delete')
    .of('post', 'comment', 'user')
    .when(w => w.in('environment.dayOfWeek', [1, 2, 3, 4, 5]))
  )
  .build()

const ownerPolicy = access.definePolicy('owner-access')
  .algorithm('allow-overrides')
  .rule('owner-update', r => r
    .allow()
    .on('update')
    .of('post')
    .when(w => w.isOwner())
  )
  .rule('owner-delete', r => r
    .allow()
    .on('delete')
    .of('post')
    .when(w => w.isOwner())
  )
  .build()
```

**Combining algorithms:**
- `deny-overrides` -- any deny wins (default, best for restrictions)
- `allow-overrides` -- any allow wins (best for RBAC / permissive rules)
- `first-match` -- first matching rule wins (firewall-style)
- `highest-priority` -- highest priority number wins

**Policy builder API:**
- `.name(n)` / `.desc(d)` / `.version(v)` -- metadata
- `.algorithm(a)` -- combining algorithm
- `.target({ actions?, resources?, roles? })` -- skip policy if request does not match targets
- `.rule(id, fn)` -- inline rule via callback
- `.addRule(rule)` -- add pre-built rule
- `.build()` -- returns plain `Policy` object

### 4. Define Rules

```ts
const rule = access.defineRule('post.update.owner')
  .allow()
  .desc('Authors may update their own posts')
  .priority(20)
  .on('update')
  .of('post')
  .when(w => w.isOwner())
  .build()
```

**Rule builder API:**
- `.allow()` / `.deny()` -- set effect (default: allow)
- `.desc(d)` -- description
- `.priority(p)` -- higher = evaluated first (default: 10)
- `.on(...actions)` -- actions this rule applies to (`'*'` for all)
- `.of(...resources)` -- resources this rule applies to (`'*'` for all)
- `.forScope(...scopes)` -- restrict to scopes
- `.when(fn)` -- ALL-of conditions (AND)
- `.whenAny(fn)` -- ANY-of conditions (OR)
- `.meta(attrs)` -- arbitrary metadata
- `.build()` -- returns plain `Rule` object

### 5. Condition Builder (`When`)

The `When` builder is used inside `.when()`, `.whenAny()`, and `.grantWhen()` callbacks.

**Typed dot-path checks:**
- `.check(field, op, value)` -- raw condition with typed field paths
- `.eq(field, value)` / `.neq(field, value)`
- `.gt(field, value)` / `.gte(field, value)` / `.lt(field, value)` / `.lte(field, value)`
- `.in(field, values)` / `.contains(field, value)` / `.exists(field)` / `.matches(field, regex)`

**Semantic shortcuts:**
- `.attr(path, op, value)` -- subject attribute (`subject.attributes.{path}`)
- `.resourceAttr(path, op, value)` -- resource attribute (`resource.attributes.{path}`)
- `.env(path, op, value)` -- environment attribute (`environment.{path}`)
- `.role(roleId)` -- subject has role
- `.roles(...ids)` -- subject has one of these roles
- `.scope(id)` / `.scopes(...ids)` -- request is in scope
- `.isOwner(ownerField?)` -- `resource.attributes.ownerId eq $subject.id`
- `.resourceType(...types)` -- resource type check

**Nesting (boolean logic):**
- `.and(fn)` -- nested ALL-of group
- `.or(fn)` -- nested ANY-of group (at least one must hold)
- `.not(fn)` -- nested NONE-of group (none may hold)

**Example -- complex condition:**
```ts
.when(w => w
  .or(o => o.isOwner().role('admin'))
  .env('hour', 'gte', 9)
  .env('hour', 'lte', 17)
  .not(n => n.attr('status', 'eq', 'banned'))
)
```

### 6. Create the Engine

```ts
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'

const adapter = new IamMemoryAdapter({
  policies: [weekdayWrites, ownerPolicy],
  roles: [viewer, editor, admin],
  assignments: { 'user-1': ['editor'], 'user-2': ['viewer'] },
  attributes: { 'user-1': { department: 'engineering' } },
})

const engine = access.createEngine({
  adapter,
  mode: 'production',        // default. 'development' makes check() return a Decision and enables explain()
  defaultEffect: 'deny',     // deny when no rule matches (default)
  cacheTTL: 60,               // seconds (default: 60)
  maxCacheSize: 1000,         // LRU cache entries (default: 1000)
  hooks: {
    beforeEvaluate: async (req) => req,
    afterEvaluate: async (req, decision) => { /* audit log */ },
    onDeny: async (req, decision) => { /* alert */ },
    onError: async (err, req) => { /* report */ },
  },
})
```

**More than one process.** `IamMemoryAdapter` keeps its store inside the process, so it fits tests and one-process prototypes only. With several processes, give them one store they all read (Drizzle, Prisma, Redis or HTTP) and wire an `invalidator`. An `engine.admin` write clears the caches of the engine that made it, and no other: without an invalidator, every other process keeps a revoke, a ban or a removed admin granted until its `cacheTTL` ends, 60 seconds by default.

```ts check=fragment
import { createIamRedisInvalidator } from '@gentleduck/iam/invalidators/redis'

const engine = access.createEngine({
  adapter, // a store every process reads
  // A pub/sub connection of its own; ioredis needs the wrapper the Redis invalidator page shows.
  invalidator: createIamRedisInvalidator({ client: pubSub, secret: process.env.IAM_INVALIDATE_SECRET }),
})
```

Without Redis, keep `cacheTTL` short instead. In a Next app, keep one engine per process on `globalThis` (section 7).

**Engine API** (all async except the cache calls):
- `engine.can(subjectId, action, resource, environment?, scope?)` -- returns `boolean` in both modes; use it for gates. `resource` is a `Resource` object: `{ type: string, id?: string, attributes: Record<string, unknown> }`.
- `engine.check(subjectId, action, resource, environment?, scope?)` -- returns `boolean` in production mode (the default), and a `Decision` (`allowed`, `effect`, `reason`, `duration`, `timestamp`) only in development mode. Do not read `.allowed` off a production result: it is `undefined`.
- `engine.authorize(request)` -- full `AccessRequest` evaluation; `boolean` in production, `Decision` in development
- `engine.explain(subjectId, action, resource, environment?, scope?)` -- returns `ExplainResult` trace. Development mode only: a production engine throws `IAM_ENGINE_EXPLAIN_UNAVAILABLE`
- `engine.permissions(subjectId, checks, environment?)` -- batch check, returns an `IamClient.PartialPermissionMap` keyed by `"action:resource"`, `"action:resource:resourceId"`, `"@scope:action:resource"` or `"@scope:action:resource:resourceId"`. The `@` marks the leading segment as a scope, which is what makes a three-segment key unambiguous; build keys with `iamBuildPermissionKey` rather than by hand
- `engine.admin` -- CRUD interface for policies, roles, subjects (lazy-created)
- `engine.cache.invalidate()` / `engine.cache.invalidateSubject(id)` / `engine.cache.invalidatePolicies()` / `engine.cache.invalidateRoles(roleId?)` -- drop cached data. `engine.admin` writes do this themselves, for their own engine; the engines of other processes hear of it only through `invalidator`. Call these after writing to the adapter or the database directly. On a column that does not compare ids exactly (`citext`, `NOCASE`, `uuid`, a MySQL `_ci` table before the 6.1.0 migration), `invalidateSubject(id)` drops only the id as typed, so after such a write call `invalidateRoles()` with no id: it drops every cached subject, here and on the peers

### 7. Server Integrations

#### Express

```ts check=fragment
import express, { type RequestHandler, type Router } from 'express'
import { type ExpressRouterLike, iamAccessMiddleware, iamAdminRouter, iamGuard } from '@gentleduck/iam/server/express'

// The package's request types are its own, so cast where you mount. It changes nothing at runtime.

// Either one middleware for a whole mount. It reads the resource from the path below the mount point:
// `/api/posts/1` is the type `posts` with the id `1`, so a role or policy written on `post` never applies here.
// A role that grants `'*'` still passes, with no policy on `post` applied to it. Name resources as the paths
// name them, or use a guard per route.
app.use('/api', iamAccessMiddleware(engine, {
  getUserId: req => req.user?.id ?? null,
  getScope: req => sessionOrg(req), // the org your session signed the person into, never one the request names
}) as unknown as RequestHandler)

// Or a guard per route, which names the type itself. On a route under both, each must allow.
app.delete('/posts/:id', iamGuard(engine, 'delete', 'post') as unknown as RequestHandler, handler)

// Admin API. It reads and writes the whole store: any subject, role and scope, every tenant's roles and
// policies, and a DELETE that revokes a role in every scope. So admit platform admins only. `authorize` asks
// the engine with no scope, so a suspension or a ban applies and a grant held in one org does not pass. No
// policy runs before it, so it refuses an impersonated session itself. Return `{ id }` to name the caller; a
// bare string is refused with 401 unless `allowStringActor: true`, and so is anything else. Without
// `authorize` the router throws when mounted.
const createAdmin = iamAdminRouter(engine, {
  authorize: async req =>
    req.user && !req.user.actingAs && (await engine.can(req.user.id, 'manage', { type: 'access-admin', attributes: {} }))
      ? { id: req.user.id }
      : false,
})
// Mount it outside the middleware's path, or the middleware checks these requests as the type `access-admin`
// first. The router reads the body express.json() parsed: without a body parser every write answers 400.
app.use('/access-admin', express.json(), createAdmin(() => express.Router() as unknown as ExpressRouterLike) as unknown as Router)
```

**Where the scope comes from.** The scope names the org whose grants apply, so take it from the session. A scope the request names, in the path, a header, the query or the body, is only a claim: the client picks it, and picks an org where it holds a role. And the row must belong to the scope it is checked in. The middleware and the guards name a row by its id and never load it, so they cannot see which org it is in. When a route acts on a row, load the row inside the scope, compare its own org with the scope exactly, as text, and answer 404 when the row is missing or its org differs.

**A grant's own attributes are read through `subject.grants`.** Drizzle stores attributes on a grant, and the HTTP adapter reads them from your server. A condition reads them by the grant's place in `subject.grants`, the grants held at the request's scope, as the field `subject.grants.0.attributes.suspended`. Never read them through `subject.scopedRoles.0...`: that list holds every grant in every tenant, in store order, so its first place may be another tenant's grant. The engine sets `subject.grants` on every check and replaces one a caller, a subject handed to `authorize()` or a hook gives. Since 6.1.0.

**An org admin page needs routes of its own.** The admin router is for platform admins. An org admin's routes check the caller in the org from the session, call `engine.admin.assignRole(subjectId, roleId, org)` and `engine.admin.revokeRole(subjectId, roleId, org)` with that org as the scope, and save no roles or policies.

#### Hono

```ts check=fragment
import { iamAccessMiddleware, iamGuard } from '@gentleduck/iam/server/hono'

// Identity comes from what your auth middleware set on the context. The
// shipped default reads `c.get('userId')` and never a client-settable header.
// Either one middleware for a mount, which reads `/api/posts/1` as the type `posts`...
// `c.get` is typed `unknown` here, so narrow it.
app.use('/api/*', iamAccessMiddleware(engine, { getUserId: c => (c.get('userId') as string | undefined) ?? null }))
// ...or a guard per route, which names the type itself.
app.delete('/posts/:id', iamGuard(engine, 'delete', 'post'), handler)
```

#### Next.js App Router

```ts
// lib/engine.ts: one engine per process. Next bundles a module once for the proxy, the Pages Router and the
// App Router, and again for server components and actions under Turbopack. A module-scope engine gives each
// bundle an engine and caches of its own (over IamMemoryAdapter, a store of its own too), so a revoke made
// through one stays granted in the others. Keep it on globalThis.
const buildEngine = () => access.createEngine({ adapter })
const shared = globalThis as typeof globalThis & { duckIamEngine?: ReturnType<typeof buildEngine> }
export const engine = (shared.duckIamEngine ??= buildEngine())
```

```ts check=fragment
import { checkIamAccess, checkIamAccessWith, getIamPermissions, withIamAccess } from '@gentleduck/iam/server/next'

// Route handler wrapper
// `getUserId` is required and has no default: deriving identity from request
// headers is spoofable, so resolve it from your session instead.
export const DELETE = withIamAccess(engine, 'delete', 'post', handler, {
  getUserId: async req => (await getServerSession(req))?.user?.id ?? null,
})

// Server component helper
const allowed = await checkIamAccess(engine, userId, 'read', 'post')

// Generate permission map for client hydration. It only decides what the page shows.
const perms = await getIamPermissions(engine, userId, [
  { action: 'create', resource: 'post' },
  { action: 'delete', resource: 'post' },
])
```

Every server action checks for itself. Next runs an action posted to any page that imports it, so neither the page's own check nor a proxy rule covers it. Check the row the action acts on, in the row's own org:

```ts check=fragment
// app/posts/actions.ts
'use server'

export async function deletePost(postId: string) {
  const userId = await sessionUserId()
  const post = await db.post.findUnique({ where: { id: postId } })
  if (!userId || !post) throw new Error('Not found')
  const allowed = await checkIamAccessWith(engine, userId, 'delete', 'post', {
    resourceId: post.id,
    scope: post.orgId,
    attributes: { ownerId: post.authorId },
  })
  if (!allowed) throw new Error('Forbidden')
  await db.post.delete({ where: { id: post.id } })
}
```

```ts check=fragment
// proxy.ts in Next 16. Before 16, name it middleware.ts, export the function as `middleware`, and add
// `runtime: 'nodejs'` to its config, so it runs on nodejs with the one engine above. A gate on the Edge
// runtime is a second engine: it sees a revoke made on nodejs only through a store both runtimes read (the
// HTTP adapter or an edge database driver, never memory or file), and no invalidator runs there, so give it a
// short cacheTTL.
import { NextResponse } from 'next/server'
import { createIamNextMiddleware } from '@gentleduck/iam/server/next'

const check = createIamNextMiddleware(engine, {
  rules: [{ pattern: '/api/posts', resource: 'post' }],
  getUserId: async req => (await getServerSession(req))?.user?.id ?? null,
})

export async function proxy(req: Request) {
  return (await check(req)) ?? NextResponse.next()
}

// Paths only: a `has` or `missing` condition on a header the client sends lets it skip every rule.
export const config = { matcher: ['/api/:path*'] }
```

### 8. React Client Integration

```tsx check=fragment
import React from 'react'
import { createIamAccessControl } from '@gentleduck/iam/client/react'

// Create once at app init
export const { AccessProvider, useAccess, usePermissions, Can, Cannot } = createIamAccessControl(React)

// In layout (pass server-generated permissions)
<AccessProvider permissions={perms}>
  <App />
</AccessProvider>

// In components
const { can, cannot } = useAccess()
if (can('delete', 'post')) { /* show delete button: the route or server action behind it checks again */ }

// Declarative
<Can action="create" resource="post" fallback={<p>No access</p>}>
  <CreatePostButton />
</Can>
<Cannot action="delete" resource="post">
  <p>You cannot delete posts</p>
</Cannot>
```

**Also exported by `createIamAccessControl`:**
- `usePermissions(fetchFn, deps?)` -- hook to async-fetch permissions from a server endpoint; returns `{ permissions, can, loading, error }`
- `AccessContext` -- raw React context (rarely needed directly)

## Testing Authorization

Use `IamMemoryAdapter` for unit tests. Seed it with roles, policies, and assignments, then assert with `engine.can()` or `engine.check()`:

```ts check=needs-service:test-runner
import { createIam } from '@gentleduck/iam'
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import { describe, expect, it } from 'vitest'

describe('authorization', () => {
  const access = createIam({
    actions: ['read', 'delete'] as const,
    resources: ['post'] as const,
    roles: ['viewer', 'admin'] as const,
  })

  const viewer = access.defineRole('viewer').grantRead('post').build()
  const admin = access.defineRole('admin').grantAll('*').build()

  const engine = access.createEngine({
    mode: 'development', // for explain() and check() decisions; production engines answer booleans only
    adapter: new IamMemoryAdapter({
      roles: [viewer, admin],
      assignments: { 'u1': ['viewer'], 'u2': ['admin'] },
    }),
  })

  it('viewer can read posts', async () => {
    expect(await engine.can('u1', 'read', { type: 'post', attributes: {} })).toBe(true)
  })

  it('viewer cannot delete posts', async () => {
    expect(await engine.can('u1', 'delete', { type: 'post', attributes: {} })).toBe(false)
  })

  it('admin can delete posts', async () => {
    expect(await engine.can('u2', 'delete', { type: 'post', attributes: {} })).toBe(true)
  })
})
```

Use `engine.explain()` to debug failing assertions -- it returns the full evaluation trace. It needs `mode: 'development'`, as above; a production engine throws `IAM_ENGINE_EXPLAIN_UNAVAILABLE`.

## Coding Conventions

- Use `createIam` for type-safe builders. Use standalone `defineRole`/`defineRule`/`definePolicy`/`when` only for untyped or dynamic scenarios.
- Always call `.build()` to finalize builders -- they return plain data objects.
- Roles produce RBAC permissions; policies produce ABAC rules. The engine combines both.
- A deny from any applicable policy is final under the default `policyCombine: 'and'`. Under `policyCombine: 'allow-overrides'` another policy's allow beats it.
- Adapters are async interfaces. Use `IamMemoryAdapter` for tests and a shipped adapter for production. To write your own `IamAdapter.IAdapter`, follow the custom adapter page and run the compliance suite it gives (copied from the package repository, as the page says) against it. A revoke with no scope removes the role at every scope the subject holds it in, and the admin router's DELETE depends on that.
- The engine caches roles, policies, subjects, and RBAC-to-policy conversions with configurable TTL.
- Use `engine.explain()` for debugging, on a development-mode engine -- it returns a full trace of why a decision was made.
- Use `engine.permissions()` for batch checks -- it loads data once and evaluates many.
- Server integrations follow a consistent pattern: `iamAccessMiddleware` for global checks, `iamGuard` for per-route. The middleware takes the resource type from the path (`posts`), the guard from its argument (`post`); with both on one route, each must allow. A role that grants `'*'` passes the middleware whatever the path names, and a policy written on `post` never applies to `posts`.

## Do Not

- Do NOT import from `dist/` or `src/` paths -- use the package export paths listed above, which are every path the package exports.
- Do NOT skip `.build()` -- builders are mutable; only the built object is safe to pass around.
- Do NOT use `allow-overrides` for restriction policies -- a deny rule will be ignored if any allow matches.
- Do NOT hardcode role checks in application code -- use the engine or permission maps instead.
- Do NOT mutate `Role`/`Policy`/`Rule` objects after building -- treat them as immutable.
- Do NOT call `engine.explain()` in production hot paths -- it is a debug tool with extra overhead.
- Do NOT write roles, policies or assignments straight to the adapter or database without calling `engine.cache.invalidate()` (or `invalidateSubject(id)`, `invalidatePolicies()`, `invalidateRoles()`) afterwards. `engine.admin` writes invalidate their own engine by themselves, and reach other processes only through `invalidator`.
- Do NOT build an engine at module scope in Next.js -- each bundle gets its own engine and caches, so a revoke through one stays granted in the others. Keep one on `globalThis`.
