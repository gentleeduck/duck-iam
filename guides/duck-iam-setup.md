# duck-iam Setup Guide

Full setup for `@gentleduck/iam` — RBAC + ABAC policy engine with typed builders.

---

## Install

```bash
bun add @gentleduck/iam
# optional peer deps
bun add drizzle-orm           # drizzle adapter
bun add ioredis               # redis adapter / invalidator
```

---

## 1. Core Concepts

duck-iam is a **two-layer** engine:

| Layer | What it does |
|---|---|
| `createIam(schema)` | Locks down your action / resource / role / scope vocabulary at compile-time |
| `IamEngine` | Evaluates `can(subject, action, resource)` at runtime against policies + roles |

You define the schema once. Every builder method, `can()`, `check()`, and `permissions()` call is then constrained to those exact strings — typos are compile errors.

---

## 2. Define the Schema

```ts
// src/iam.ts
import { createIam } from '@gentleduck/iam'

// The shape the typed dot-paths are derived from. The key names matter:
// `subject`, `environment` and `resourceAttributes` are what `.attr()`,
// `.env()` and `.resourceAttr()` read. `resourceAttributes` is keyed by
// resource type, which is what makes `.resourceAttr()` narrow per resource.
interface AppContext {
  subject: { id: string; roles: string[]; attributes: { orgId: string; tier: 'free' | 'pro' } }
  resourceAttributes: {
    post: { ownerId: string; status: 'draft' | 'ready' | 'published' }
    comment: { ownerId: string }
  }
  environment: { region: string; hour: number }
}

export const iam = createIam({
  actions:   ['create', 'read', 'update', 'delete', 'publish', 'archive'] as const,
  resources: ['post', 'comment', 'user', 'org', 'invoice'] as const,
  roles:     ['viewer', 'editor', 'admin', 'billing'] as const,
  scopes:    ['org:acme', 'org:beta'] as const,
  context:   {} as unknown as AppContext,
})

// The same unions `createIam` derives, named so you can write them into your
// own signatures. Used by §11's middleware factory.
export type Action = 'create' | 'read' | 'update' | 'delete' | 'publish' | 'archive'
export type ResourceType = 'post' | 'comment' | 'user' | 'org' | 'invoice'
export type RoleId = 'viewer' | 'editor' | 'admin' | 'billing'
export type Scope = 'org:acme' | 'org:beta'
```

`iam` now exposes typed builders:

```ts
iam.defineRole('viewer')          // TRole constrained
iam.definePolicy('my-policy')     // PolicyBuilder; the id is a free string
iam.defineRule('my-rule')         // RuleBuilder, for rules shared across policies
iam.when()                        // reusable condition group
iam.createEngine(config)
iam.checks([...])                 // typed permission checks
iam.validateRoles(roles)
iam.validatePolicy(input)
```

---

## 3. Define Roles

Roles are RBAC grants: subject `X` with role `R` gets `action` on `resource`.

```ts
// src/roles.ts
import { iam } from './iam'

export const viewerRole = iam.defineRole('viewer')
  .grant('read', 'post')
  .grant('read', 'comment')
  .build()

export const editorRole = iam.defineRole('editor')
  .inherits('viewer')             // inherits all viewer grants
  .grant('create', 'post')
  .grant('update', 'post')
  .grant('create', 'comment')
  .grant('update', 'comment')
  .build()

export const adminRole = iam.defineRole('admin')
  .inherits('editor')
  .grant('delete', 'post')
  .grant('delete', 'comment')
  .grant('delete', 'user')
  .grant('create', 'user')
  .build()

export const billingRole = iam.defineRole('billing')
  .grant('read',   'invoice')
  .grant('create', 'invoice')
  .build()

export const roles = [viewerRole, editorRole, adminRole, billingRole]
```

---

## 4. Define Policies (ABAC)

Policies hold rules. A rule states an effect (`allow` / `deny`), the actions and
resources it covers, an optional scope, and the conditions under which it fires.
Conditions are built with `when(w => ...)`; chained calls are ANDed, and `.or()`
/ `.and()` / `.not()` nest a group.

```ts
// src/policies.ts
import { iam } from './iam'

// Only the owner OR an admin can update a post
export const postOwnerPolicy = iam.definePolicy('post-owner')
  .name('Post owner or admin may update')
  .algorithm('deny-overrides')
  .rule('owner-or-admin', r => r
    .allow()
    .on('update')
    .of('post')
    .when(w => w.or(o => o.isOwner().role('admin'))),
  )
  .build()

// Only allow publish on posts that are in 'ready' state
export const publishGatePolicy = iam.definePolicy('publish-gate')
  .name('Publish only what is ready')
  .rule('ready-editors-only', r => r
    .allow()
    .on('publish')
    .of('post')
    .when(w => w.resourceAttr('status', 'eq', 'ready').role('editor')),
  )
  .build()

// Multi-tenant: editors act only inside their own org
export const orgScopePolicy = iam.definePolicy('org-scope')
  .name('Editors act only inside their own org')
  .rule('own-org-only', r => r
    .allow()
    .on('create', 'update')
    .of('post')
    .forScope('org:acme')
    .when(w => w.role('editor').attr('orgId', 'eq', 'acme')),
  )
  .build()

export const policies = [postOwnerPolicy, publishGatePolicy, orgScopePolicy]
```

These three are pinned by `guide-abac-examples.test.ts` in the package, so what
you read here is what the builders actually accept.

### Policy builder

| Method | What it does |
|---|---|
| `.name(s)` / `.desc(s)` / `.version(n)` | Metadata |
| `.algorithm(a)` | How the policy's own rules combine: `deny-overrides` (default), `allow-overrides`, `first-match`, `highest-priority` |
| `.target({ actions, resources, roles })` | Skip the policy entirely unless the request matches |
| `.rule(id, r => ...)` | Add a rule inline |
| `.addRule(rule)` | Add a rule built separately with `defineRule` |
| `.build()` | Produce the `Policy` object |

### Rule builder

| Method | What it does |
|---|---|
| `.allow()` / `.deny()` | Effect. `allow` is the default, so `.deny()` is the one you must say out loud |
| `.on(...actions)` | Actions the rule covers; `'*'` for any |
| `.of(...resources)` | Resource types the rule covers; `'*'` for any |
| `.forScope(...scopes)` | Limit to these scopes; omit for all |
| `.priority(n)` | Ordering for `first-match` / `highest-priority` |
| `.when(w => ...)` | Conditions, ANDed |
| `.whenAny(w => ...)` | Conditions, ORed |
| `.build()` | Produce the `Rule` object |

`build()` refuses a rule where none of effect, action, resource, scope or
condition was set: the defaults are `allow` on `'*' × '*'` with no conditions,
so silence would compile into the broadest possible grant. `.desc()`,
`.priority()` and `.meta()` do not count as configuring it.

### Condition reference

`When` is the `w` in `.when(w => ...)`. Chained calls AND together.

| Method | What it does |
|---|---|
| `.check(field, op, value)` | Compare any dot-path (`subject.attributes.tier`, `environment.hour`, ...) |
| `.attr(path, op, value)` | Subject attribute — shorthand for `subject.attributes.<path>` |
| `.resourceAttr(path, op, value)` | Resource attribute — shorthand for `resource.attributes.<path>` |
| `.env(path, op, value)` | Environment attribute — shorthand for `environment.<path>` |
| `.role(id)` / `.roles(...ids)` | Subject holds this role / any of these |
| `.scope(id)` / `.scopes(...ids)` | Request is in this scope / any of these |
| `.isOwner(field?)` | Resource's owner field equals the subject's id; defaults to `resource.attributes.ownerId` |
| `.resourceType(...types)` | Resource type is one of these |
| `.and(w => ...)` | Nested AND group |
| `.or(w => ...)` | Nested OR group |
| `.not(w => ...)` | Negated group |

There is no `.check(fn)` — conditions are declarative data, not closures, so the
compiled production table can represent them.

---

## 5. Storage Adapters

Pick one. Each block below is the whole of `src/adapter.ts`, which is what §6
imports `adapter` from.

### Memory (dev / tests)

```ts
// src/adapter.ts
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import { policies } from './policies'
import { roles } from './roles'

export const adapter = new IamMemoryAdapter({
  policies,
  roles,
  // Optional seed, so a dev run has grants without an admin call.
  assignments: { 'user-1': ['editor'] },
  attributes: { 'user-1': { orgId: 'acme', tier: 'pro' } },
})
```

`assignments` holds unscoped role IDs only — the seed has no way to express a
scope, so use `admin.assignRole(id, role, scope)` for those. Seeding a role the
`roles` array does not define throws, the same refusal `assignRole` applies.

### Drizzle (prod — PG / MySQL / SQLite)

```ts
// src/adapter.ts
import { IamDrizzleAdapter } from '@gentleduck/iam/adapters/drizzle'
import { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from '@gentleduck/iam/adapters/drizzle/pg'
import { and, eq, isNull, or } from 'drizzle-orm'
import { drizzle } from 'drizzle-orm/node-postgres'
import { Pool } from 'pg'

const pool = new Pool({ connectionString: process.env.DATABASE_URL })

export const adapter = new IamDrizzleAdapter({
  db: drizzle(pool),
  // The keys are the adapter's own — `attrs`, not `iamSubjectAttrs`. Shorthand
  // property names here would build an object the adapter reads nothing from.
  tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
  // drizzle's own operators, passed straight through. `eq` and `and` are
  // required; omit them and the adapter warns that it is running on a degraded
  // path. `isNull` gates `updateAssignmentScope`, `or` collapses
  // `revokeRoleMany` into one DELETE.
  ops: { and, eq, isNull, or },
})
```

The dialect subpaths export **schema only** — the adapter class is
dialect-neutral, and nothing inspects `db` to work out which dialect you are on.
Switching is two changes, not one:

- MySQL: import the tables from `@gentleduck/iam/adapters/drizzle/mysql` **and**
  pass `dialect: 'mysql'`.
- SQLite: import from `@gentleduck/iam/adapters/drizzle/sqlite` **and** pass
  `dialect: 'sqlite'` plus `json: 'string'` — every payload column is `TEXT`.

`dialect` defaults to `'pg'` and `json` to `'native'`, which is why Postgres
needs neither. Re-export the tables from your own schema module if drizzle-kit
generates migrations from it:

```ts
// schema.ts
export { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from '@gentleduck/iam/adapters/drizzle/pg'
```

### Redis

```ts
// src/adapter.ts
import { IamRedisAdapter } from '@gentleduck/iam/adapters/redis'
import { Redis } from 'ioredis'

// The option is `client`, and it is the only required one.
export const adapter = new IamRedisAdapter({
  client: new Redis(process.env.REDIS_URL!),
  keyPrefix: 'iam:',
})
```

The adapter sets no TTL on any key it writes. Nothing expires on its own.

### HTTP (remote adapter — call a policy service)

```ts
// src/adapter.ts
import { IamHttpAdapter } from '@gentleduck/iam/adapters/http'

export const adapter = new IamHttpAdapter({
  // Paths append to `baseUrl` verbatim, so a mount prefix here carries through.
  baseUrl: 'https://policy-service.internal',
  allowedHosts: ['policy-service.internal'],
  headers: { Authorization: `Bearer ${process.env.IAM_SERVICE_TOKEN}` },
})
```

`headers` also accepts an async function, for a token you have to mint per
request. Omitting `allowedHosts` warns once — a DNS name pointing at a private
address is constrained by nothing else.

---

## 6. Create the Engine

```ts
// src/engine.ts
import { iam } from './iam'
import { adapter } from './adapter'

export const engine = iam.createEngine({
  adapter,
  defaultEffect: 'deny',          // fail-closed; 'allow' needs allowFailOpen: true
  mode: 'production',             // check() returns boolean, not a Decision object
  cacheTTL: 60,                   // seconds; 0 means do not cache
  maxCacheSize: 1000,             // subject-cache capacity only
  policyCombine: 'and',           // every applicable policy must allow
})
```

Every one of those is already the default — the block spells them out because
they are the settings you will want to reconsider, not because they need
setting. `new IamEngine(config)` from `@gentleduck/iam` takes the same config
and is what `createEngine` wraps; the typed builder is the only reason to prefer
`iam.createEngine`.

The config is validated in the constructor, so a bad one is a failed start
rather than a surprise on the first request. `policyCombine` outside the three
valid values throws, as does `mode: 'production'` with
`policyCombine: 'first-applicable'`.

**Set `mode: 'development'` for the next two sections.** `check()` returns a
bare boolean and `explain()` throws on a production engine — `explain` is
additionally a type error there, because its `this` parameter is typed to a
development engine.

---

## 7. Evaluate Permissions

```ts
// Simple boolean — same return type in both modes
const canUpdate = await engine.can(
  userId,        // subjectId: 1 to 1024 characters; anything else is denied
  'update',      // action (typed)
  {
    type: 'post',
    id: post.id,
    // `ownerId` because §4's rule used `.isOwner()`, which reads
    // `resource.attributes.ownerId` unless you name another field.
    attributes: { ownerId: post.ownerId, status: post.status },
  },
  undefined,     // environment: what `.env()` conditions read; none here
  'org:acme',    // scope: §4's org-scope policy refuses an update without it
)

if (!canUpdate) return Response.json({ error: 'Forbidden' }, { status: 403 })
```

### Development mode — rich Decision object

Needs an engine built with `mode: 'development'`. In production `check()` is
`can()` with a wider return type, and the fields below do not exist.

```ts
// `attributes` is required on IResource - pass `{}` when there are none.
const decision = await engine.check(userId, 'delete', { type: 'post', id: postId, attributes: {} })
// decision.allowed:   boolean
// decision.effect:    'allow' | 'deny'
// decision.reason:    string        — singular; one line saying why
// decision.policy?:   string        — id of the deciding policy, if any
// decision.rule?:     IRule         — the deciding rule, if any
// decision.duration:  number        — ms spent evaluating
// decision.timestamp: number        — Unix ms
// decision.failure?:  'input' | 'resolution' | 'evaluation'
```

`failure` is the one to branch on: it is set only when the deny came from the
engine breaking rather than from a policy saying no, so it is how you answer
`503` for an adapter outage and `403` for a real denial. It is absent on every
ordinary decision. In production the `onDeny` hook gets it.

There is no `decision.reasons` array and no `decision.trace` — for the full
evaluation trace, call `explain()`.

### Explain (audit trail)

Development only, and read-only: `explain()` applies `beforeEvaluate` but fires
none of `afterEvaluate` / `onDeny` / `onError` / `onMetrics`.

```ts
const trace = await engine.explain(userId, 'publish', {
  type: 'post',
  id: postId,
  attributes: { status: 'ready', ownerId: userId },
})

trace.decision.allowed  // boolean — the outcome lives on `decision`
trace.request           // { action, resourceType, resourceId?, scope? }
trace.subject           // { id, roles, scopedRolesApplied, attributes }
trace.policies          // IPolicyTrace[] — every policy consulted, in order
trace.summary           // plain-text human-readable rendering
```

Each entry in `trace.policies` carries `policyId`, `policyName`, `algorithm`,
`targetMatch`, `result`, `reason`, `rules`, and — when one rule decided it —
`decidingRuleId` / `decidingRule`. A policy has a say only when its target
matches and one of its rules covers the action and the resource. To list those:

```ts
const applied = trace.policies.filter(
  (p) => p.targetMatch && p.rules.some((r) => r.actionMatch && r.resourceMatch),
)
```

> `trace.summary` interpolates policy ids, subject ids and role ids verbatim,
> and those can be operator- or request-supplied. If you render it into HTML,
> escape it yourself — the explain pipeline never escapes for a specific target.

### Batch check

`checks()` describes each check with a `resource` **string** plus an optional
`resourceId` — not a resource object. Add `attributes` when a rule reads them:
without `ownerId`, for example, an ownership rule refuses. `scope` is typed to
the `scopes` you declared in §2, so it is `'org:acme'` here and not some free
string.

```ts
const checks = iam.checks([
  { action: 'read',   resource: 'post',    resourceId: postId },
  { action: 'update', resource: 'comment', resourceId: commentId },
  { action: 'delete', resource: 'post',    resourceId: postId, scope: 'org:acme' },
])

const results: Record<string, boolean> = await engine.permissions(userId, checks)
```

`permissions()` returns a **keyed map**, not an array. The key format is
`[@scope:]action:resource[:resourceId]`, and each segment has its `:`, `\` and
leading `@` backslash-escaped — which matters the moment a scope contains a
colon, as `'org:acme'` does. Build keys with `iamBuildPermissionKey` rather than
by hand:

```ts
import { iamBuildPermissionKey } from '@gentleduck/iam'

results[iamBuildPermissionKey('read', 'post', postId)]                   // `read:post:<id>`
results[iamBuildPermissionKey('update', 'comment', commentId)]           // `update:comment:<id>`
results[iamBuildPermissionKey('delete', 'post', postId, 'org:acme')]     // `@org\:acme:delete:post:<id>`
```

The `@` marker is what keeps a three-segment key unambiguous: without it
`('read','doc','42')` and `('doc','42',undefined,'read')` both produce
`read:doc:42`, and one check answers for the other.

The values are plain booleans in both modes. A development engine types the map
by its keys, which a key built at runtime cannot index; that is what the
`Record<string, boolean>` above is for. Batches over 1024 checks throw — an
oversized batch is a caller bug, not a fail-closed deny.

---

## 8. Manage Roles & Policies at Runtime

```ts
const admin = engine.admin

// Policies
await admin.savePolicy(postOwnerPolicy)
await admin.deletePolicy('post-owner')
const policies = await admin.listPolicies()

// Roles
await admin.saveRole(editorRole)
const role = await admin.getRole('editor')

// Subject role assignment
await admin.assignRole(userId, 'editor')                 // global
await admin.assignRole(userId, 'editor', 'org:acme')     // scoped

await admin.revokeRole(userId, 'editor')

// Subject attributes. These are what `.attr()` conditions read, so `orgId` here
// is the plain `'acme'` §4's org-scope rule compares against - not the
// `'org:acme'` scope string, which is a different vocabulary. The call merges:
// a key you leave out keeps its value.
await admin.setAttributes(userId, {
  orgId: 'acme',
  tier: 'pro',
})
const attrs = await admin.getAttributes(userId)
```

---

## 9. Cache Invalidation

Cache invalidation is automatic when you use `admin.*` methods.
For distributed deployments, wire an invalidator:

```ts
import { createIamRedisInvalidator, type IamRedisInvalidator } from '@gentleduck/iam/invalidators/redis'
import { Redis } from 'ioredis'
import type { RoleId } from './iam'

// `client` is one object, but it needs TWO connections behind it: Redis refuses
// every other command on a connection that has subscribed, so publishing
// through the subscriber fails. Passing a single `new Redis()` gets you an
// invalidator that receives and never sends.
const pub = new Redis(process.env.REDIS_URL!)
const sub = new Redis(process.env.REDIS_URL!)

const client: IamRedisInvalidator.IPubSubLike = {
  publish: (channel, message) => pub.publish(channel, message),
  subscribe: async (channel, handler) => {
    sub.on('message', (received, message) => {
      if (received === channel) handler(message)
    })
    // Awaited, so a NOAUTH or a bad ACL reaches onSubscribeError instead of vanishing.
    await sub.subscribe(channel)
  },
  unsubscribe: async (channel) => {
    await sub.unsubscribe(channel)
  },
}

// `RoleId` because §6's engine is typed by its roles.
const invalidator = createIamRedisInvalidator<RoleId>({
  client,
  // Sign every envelope. Without it the invalidator falls back to unsigned
  // messages and warns once: anyone with PUBLISH rights on the channel can
  // wipe your caches. Set it in production.
  secret: process.env.IAM_INVALIDATE_SECRET!,
  // Multi-tenant on shared Redis: scopes the channel to
  // `duck-iam:invalidate:tenant:<id>` so tenant A cannot flush tenant B.
  // tenantId: 'acme',
  onPublishError: (err, channel) => logger.warn({ err, channel }),
  onSubscribeError: (err, channel) => logger.error({ err, channel }),
})

// Every engine on the channel receives the event: a policy save on node A
// clears the caches on B and C. A received event is never re-published.
engine.setInvalidator(invalidator)
```

`invalidator` is also a `createEngine` config key. Prefer `setInvalidator` when
the engine is built at module scope and the Redis connections only exist at
startup, which is the ordinary shape.

`createIamRedisInvalidator` is a **factory**, not a class. `IamRedisInvalidator`
is the type-only namespace holding its `IConfig` and `IPubSubLike` — there is no
constructor to call with `new`. The subpath is
`@gentleduck/iam/invalidators/redis`; `@gentleduck/iam/adapters/redis` is the
storage adapter, a different thing.

Wire `onSubscribeError` even if you skip `onPublishError`: a failed publish loses
one event, a failed subscribe loses every event until this node publishes one
itself, which is when it tries again. `engine.healthCheck()` reports
`invalidator: { subscribed: false }` for as long as that lasts.

---

## 10. Snapshot Export / Import (GitOps)

```ts
import fs from 'node:fs/promises'
import { engine } from './engine'

// Export the current policy and role set
const snapshot = await engine.admin.export()
await fs.writeFile('iam-snapshot.json', JSON.stringify(snapshot, null, 2))

// Import into another environment. 'merge' is the default and saves each entry;
// 'replace' first deletes every policy and role the snapshot does not name.
const data = JSON.parse(await fs.readFile('iam-snapshot.json', 'utf8'))
await engine.admin.import(data, { mode: 'replace' })
```

---

## 11. Server Adapters

Ready guards live under `@gentleduck/iam/server/*`: `iamGuard` for Express and
Hono, `withIamAccess` for Next.js, `iamNestAccessGuard` for NestJS. Each one
reads the user, the scope, the resource id and its attributes through its
options. The two blocks below are the same check written by hand.

### Inside a Hono handler

```ts
import { Hono } from 'hono'
import { engine } from './engine'

// `userId` is set by your auth middleware.
const app = new Hono<{ Variables: { userId: string } }>()

app.put('/posts/:id', async (c) => {
  const post = await db.posts.find(c.req.param('id'))

  const allowed = await engine.can(
    c.get('userId'),
    'update',
    { type: 'post', id: post.id, attributes: { ownerId: post.ownerId } },
    undefined,
    'org:acme', // the org the post belongs to
  )
  if (!allowed) return c.json({ error: 'Forbidden' }, 403)

  // proceed
  return c.body(null, 204)
})
```

### A middleware factory for Express

Type the parameters with the unions from §2. With plain `string`, nothing
catches a typo in the action or the resource type. The factory cannot load the
row, so it only fits rules that need no resource attributes: `attributes` is
required, and `{}` is the honest value for "I have none".

```ts
import type { NextFunction, Request, Response } from 'express'
import { engine } from './engine'
import type { Action, ResourceType, Scope } from './iam'

function requirePermission(action: Action, resource: ResourceType, scope?: Scope) {
  return async (req: Request<{ id: string }>, res: Response, next: NextFunction) => {
    const allowed = await engine.can(
      res.locals.userId, // set by your auth middleware
      action,
      { type: resource, id: req.params.id, attributes: {} },
      undefined,
      scope,
    )
    if (!allowed) {
      res.status(403).json({ error: 'Forbidden' })
      return
    }
    next()
  }
}

router.delete('/posts/:id', requirePermission('delete', 'post'), deletePostHandler)
```

Do not reach for the string `'unknown'` as a "matches nothing" action or
resource type. The engine reserves it: it is refused up front with
`failure: 'input'`, which also means a resource type genuinely named `unknown`
can never be granted.

---

## 12. Integrate with duck-auth

duck-auth says who the caller is, duck-iam says what they may do. Neither package
imports the other: ask one, then the other.

```ts
import { toHeaders } from '@gentleduck/auth/server/express'
import type { NextFunction, Request, Response } from 'express'
import { auth } from './auth' // your duck-auth engine

// Fills the `res.locals.userId` that §11's factory reads.
async function requireSession(req: Request, res: Response, next: NextFunction) {
  // Without `.orNull()` this throws for a caller who is not signed in.
  const resolved = await auth.resolveSession({ headers: toHeaders(req.headers) }).orNull()
  // A guest session has no identity, so ask for the id and not only for the session.
  if (!resolved?.session.identityId) {
    res.status(401).json({ error: 'Unauthorized' })
    return
  }
  res.locals.userId = resolved.session.identityId
  next()
}
```

The identity id is the subject id, so a new account holds no role until you give
it one:

```ts
auth.events.on('signup.completed', async ({ identity }) => {
  await engine.admin.assignRole(identity.id, 'viewer')
})
```

A listener that throws is logged, not raised. The account then exists without
the role, and every check denies.

### Organizations

A duck-auth org membership carries roles too, but only as labels. duck-iam never
reads them, so pick one place to keep them:

- **In duck-iam.** Assign the role with the org as its scope,
  `engine.admin.assignRole(identityId, 'editor', 'org:acme')`, and pass that
  scope on every check.
- **In duck-auth.** Read the membership on each request, build the subject from
  it and ask `engine.authorize()`. Nothing is copied, so nothing can get out of
  step. [Pairing with duck-auth](../docs/duck-iam-docs/content/docs/guides/auth-bridge.mdx)
  is that setup in full.

Copying is possible as well: duck-auth sends `org.member.added`, `org.roles.set`
and `org.member.removed`. But a listener that throws is only logged, so a revoke
can get lost that way.

A scope built at runtime like `` `org:${orgId}` `` is not assignable to the
`Scope` union §2 declared. Either declare the tenants you have, or leave `scopes`
out of `createIam`, and every scope string is accepted.

---

## 13. Validation

Both validators return `{ valid, issues }` — there is no `ok` and no `errors`.
Getting this wrong is quiet and expensive: `if (!result.ok)` is `true` for every
*valid* policy, because `ok` is always `undefined`.

```ts
// Validate an untrusted policy (from DB, API, user upload)
const result = iam.validatePolicy(untrustedInput)
if (!result.valid) {
  console.error(result.issues)
}

// Validate a role set for circular inheritance, duplicate IDs, etc.
const roleResult = iam.validateRoles(roles)
if (!roleResult.valid) {
  console.error(roleResult.issues)
}
```

Neither one throws. `validateRoles` reports a row that is not a role at all —
not an object, no string `id`, no `permissions` array — as an `INVALID_TYPE`
error issue naming its index, so a malformed row comes back as a report rather
than a `TypeError`.

`valid` is `false` only when there is at least one **error**-level issue;
warnings never flip it. Each issue carries:

| Field | Meaning |
| --- | --- |
| `type` | `'error'` blocks usage, `'warning'` is informational |
| `code` | machine-readable `ValidationCode` — branch on this, not on `message` |
| `message` | human-readable description |
| `roleId?` | set by role validation |
| `path?` | dot-path into the offending field, when the issue has one |

So to treat warnings as non-blocking but still surface them:

```ts
const errors = result.issues.filter((i) => i.type === 'error')
const warnings = result.issues.filter((i) => i.type === 'warning')
```

---

## Tips

- **`mode: 'production'`** is the default. `can()` returns `boolean` in both
  modes; what production drops is `check()`'s `IDecision` and `explain()`. Both
  modes get their verdict from the same compiled table — development
  additionally runs the interpreter and throws if the two disagree, which is why
  a divergence surfaces in dev rather than in prod.
- **`policyCombine: 'and'`** is default (every applicable policy must allow). The only other values are `'allow-overrides'` (any applicable policy allowing is enough) and `'first-applicable'` (the first policy that is not NotApplicable decides; development mode only). There is no `'or'` — the engine now throws on an unrecognised value rather than falling through to the most permissive branch.
- **`defaultEffect: 'deny'`** is fail-closed. Never set `defaultEffect: 'allow'` in production without the `allowFailOpen: true` flag — the engine constructor refuses it to prevent accidental fail-open deployments.
- **Cache TTL**: `cacheTTL: 0` disables caching. Expiry is `Date.now() >=
  expiresAt`, so a `0` TTL entry is already expired when it is read back, and
  the compiled table is rebuilt on every request — correct, and very slow. To
  drop one subject's cached data without turning caching off, call
  `engine.cache.invalidateSubject(id)`. For prod, 30–60s with a Redis
  invalidator. `cacheTTL` is seconds, and a negative or non-finite value throws
  at construction.
- **Typed dot-paths**: passing `context: {} as unknown as AppContext` to `createIam` enables IntelliSense on `.env()` and `.attr()` condition paths. No runtime cost.
- **GitOps policies**: export your policy snapshot on every prod deploy and check it into git. Use `import(snapshot, { mode: 'merge' })` — the default — on startup to keep the DB in sync without wiping runtime-assigned subject data. Both modes validate every policy and role before touching the adapter, so a bad snapshot throws with the store untouched.
- **How many roles**: as many as you like. A check looks only at the roles the person holds, so it costs the same with 10,000 roles defined as with 14. The one thing to watch is `maxRoles`, 10,000 unless you set it: past it the role load fails and every check is denied.
- **Multi-tenant scoping**: assign roles with a `scope` argument (`assignRole(userId, 'editor', 'org:acme')`). The engine evaluates scoped roles only when the request carries a matching scope.
- **RBAC-only?** Skip `definePolicy`. Define roles, assign them, and `can()` just reads from the merged RBAC rule set. You can add ABAC policies later without changing how you call `can()`.
