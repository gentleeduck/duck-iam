# Server integrations

`src/server/` turns an HTTP request into the `(subjectId, action, resource, environment, scope)` tuple that `engine.can()` answers, and exposes a small admin API that writes policies, roles and assignments over HTTP. Five entry points ship: `@gentleduck/iam/server/generic` holds the shared derivation and admin machinery, and `/express`, `/hono`, `/nest` and `/next` are thin bindings on top of it. This document covers what each one derives, how to mount it, the exact admin request/response contract including every status code, and the places where a wrong wiring fails silently instead of loudly.

Condition semantics for anything the environment feeds are in [`core-evaluate.md`](./core-evaluate.md); `engine.can` / `engine.permissions` / `engine.admin` are in [`core-engine.md`](./core-engine.md); metrics, invalidation and the observability hooks are in [`operations.md`](./operations.md).

---

## 1. Module map

| Entry point | Exports |
| --- | --- |
| `@gentleduck/iam/server/generic` | request derivation (`iamActionForMethod`, `iamDefaultResource`, `iamNormalizePathname`, `iamPathIsAmbiguous`, `iamIsSubjectId`), environment (`iamExtractEnvironment`), the access gate (`iamRunAccessCheck`), the admin gate (`iamRunAdminAuthz`, `iamResolveCsrfCheck`, `iamDefaultCsrfCheck`, `iamWithAdminAudit`, `iamFireAdminMutation`, `iamAuditIdOf`, `iamAdminActorOptions`), the edge validators (`iamRequireStringField`, `iamOptionalStringField`, `iamRequirePathParam`, `iamReadJsonBody`), and two subject helpers (`generateIamPermissionMap`, `createIamSubjectCan`) |
| `.../server/express` | `iamAccessMiddleware`, `iamGuard`, `iamAdminRouter`, namespace `IamExpress` |
| `.../server/hono` | `iamAccessMiddleware`, `iamGuard`, `iamBindAdminRouter`, namespace `IamHono` |
| `.../server/nest` | `iamNestAccessGuard`, `IamAuthorize`, `IAM_ACCESS_METADATA_KEY`, `createIamAdminOperations`, `createIamEngineProvider`, `IAM_ACCESS_ENGINE_TOKEN`, `NestRequest`, namespace `IamNest` |
| `.../server/next` | `withIamAccess`, `checkIamAccess`, `checkIamAccessWith`, `getIamPermissions`, `createIamNextMiddleware`, `createIamAdminHandlers`, namespace `IamNext` |

None of the four adapters imports its framework at runtime. Express takes the `Router` constructor as an argument, hono takes an already-constructed router, nest returns a plain `canActivate` body and a record of handlers, and next uses WHATWG `Request`/`Response` only. Every framework is a peer, never a dependency.

---

## 2. `server/generic` — the shared core

Everything the four adapters disagree about was, at some point, a bug. The generic module exists so there is exactly one answer per question. Read this section first; the adapter sections are short because of it.

### 2.1 Method → action

```ts
// src/server/generic/index.ts
export const IAM_METHOD_ACTION_MAP: Readonly<Record<string, string>> = {
  GET: 'read', HEAD: 'read', OPTIONS: 'read',
  POST: 'create', PUT: 'update', PATCH: 'update', DELETE: 'delete',
}
```

`iamActionForMethod` (`src/server/generic/index.ts`) uppercases first, then looks the method up. Two things about that line are load-bearing:

- **Case-insensitivity is a security property, not a nicety.** A hand-rolled client sending `delete` would miss the map and, before the uppercase, fall through to the default. The default is no longer `read`, but the uppercase stays because of the second point.
- **The uppercase also blocks prototype walking.** `IAM_METHOD_ACTION_MAP` is an object literal, so `__proto__`, `constructor`, `toString`, `valueOf` and `hasOwnProperty` are all reachable through it — and every inherited key is lowercase, so `.toUpperCase()` is what makes the lookup miss. `src/server/generic/__tests__/http-boundary-refusal.test.ts` pins this so a "simplification" cannot turn the lookup into a function where an action string belongs.

An unmapped method yields `IAM_UNKNOWN_ACTION`, which is **not** a string that happens to match nothing:

```ts
// src/server/generic/index.ts and src/shared/reserved.ts
export const IAM_UNKNOWN_ACTION: typeof IAM_RESERVED_REFUSAL = IAM_RESERVED_REFUSAL // === 'unknown'
```

`'*'` matches every string, sentinels included, so a wildcard admin rule (`.on('*').of('*')` — the ordinary shape of an admin role) used to turn both sentinels back into allows on exactly the code path built to refuse. The denial therefore moved into the engine: `'unknown'` is a **reserved token** that `authorize` and `permissions` refuse before consulting any policy, in both engine modes, and `onDeny` fires with a reason containing `reserved refusal token`. The cost is that a resource type or action genuinely named `'unknown'` can no longer be granted.

### 2.2 Path → resource

```ts
// src/server/generic/index.ts
export function iamDefaultResource(pathname: string | undefined): {
  type: string; id: string | undefined; attributes: Record<string, never>
}
```

Three steps, in order:

1. `iamPathIsAmbiguous(raw)` — if the raw path contains a segment that *is* a dot-segment, contains a literal backslash, decodes into a dot-segment, or decodes into another separator/escape/NUL, return `IAM_UNKNOWN_RESOURCE` immediately. A malformed percent-escape also counts as ambiguous.
2. `iamNormalizePathname(raw)` — decode once, collapse slash runs, resolve dot segments, preserve a trailing slash.
3. If any surviving segment still contains `%` (double-encoding residue), return `IAM_UNKNOWN_RESOURCE`. Otherwise `{ type: parts[0] ?? 'root', id: parts[1] }`.

The three steps, and the two helpers they call, live in `src/shared/request-path.ts`; the exports above wrap them. `resourceOfPath(pathname, skip)` takes the type and id `skip` segments in, so the Hono middleware reads the path below its mount point without copying it (§4). `iamDefaultResource` skips none.

The reason step 1 refuses rather than resolves is the whole design. A traversal has *no* safe resolution at this layer, because the routers disagree with each other. Against real servers (`src/server/__tests__/e2e-http-servers.e2e.test.ts`), express served `/admin` for `/admin/../public` while a resolving helper had authorized `public`, and nest read `admin` from a raw path that hono and next served as `/public`. Authorized as one resource, served as another. Refusing is the only answer that does not depend on guessing which framework's normalizer runs downstream.

The literal backslash case is subtle enough to be worth restating: the WHATWG URL parser rewrites `\` to `/` in a special-scheme URL *before* resolving dot segments, so `new URL('http://x/posts\\..\\admin').pathname` is `/admin`. `%5C` was already refused; the plain character — the easier one to send — was not, until it was added to the same check.

| Input | `type` | `id` |
| --- | --- | --- |
| `/posts/42` | `posts` | `42` |
| `/posts` | `posts` | `undefined` |
| `/` or `undefined` | `root` | `undefined` |
| `/posts/../admin/secret` | `unknown` | `undefined` |
| `/posts/%2e%2e/admin` | `unknown` | `undefined` |
| `/posts/%252e%252e/admin` | `unknown` | `undefined` |
| `/posts\..\admin` | `unknown` | `undefined` |
| `//admin` | `admin` | `undefined` |
| `/%61dmin` | `admin` | `undefined` |
| `/posts/hello%20world` | `posts` | `hello world` |

`id` is the **second** path segment, not the last. A route like `/orgs/o1/members/m2` derives `{ type: 'orgs', id: 'o1' }`.

### 2.3 Subject id

```ts
// src/server/generic/index.ts
export function iamIsSubjectId(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0
}
```

Every integration calls this on whatever `getUserId` returned, before touching the engine. `getUserId` is *typed* `string | null`, but it is consumer code reading a request body or a JWT claim, so the type is a promise rather than a guarantee. `engine.can` guards `length === 0`, not `trim()`, so `'   '` is a perfectly good cache key to it and any assignment stored under that key grants its permissions. This is the only layer that refuses a blank or non-string id, and `src/server/__tests__/cross-adapter.test.ts` drives all seven entry points through the same table (`'   '`, `''`, `'\t\n'`, `42`, `true`, `{}`, `[]`, `null`, `undefined`) so one weakened guard cannot hide behind the others.

### 2.4 `iamExtractEnvironment` — and the fields that are `undefined`

```ts
// src/server/generic/index.ts
export function iamExtractEnvironment(
  req: { ip?: string; headers?: Record<string, string | string[] | undefined> | Headers; method?: string; url?: string },
  opts?: { trustProxy?: boolean },
): IamRequest.IEnvironment
```

It returns exactly three keys.

| Field | Default | Notes |
| --- | --- | --- |
| `timestamp` | `Date.now()` | Always populated. |
| `userAgent` | the `user-agent` header | Dropped (left `undefined`) when empty or longer than 2048 chars — `MAX_USER_AGENT_LENGTH`, `src/server/generic/index.ts`. |
| `ip` | **`undefined`** | Only populated when `opts.trustProxy === true`. |
| `now` | not set here | Injected by the engine as `Date.now()` when absent (`ensureEnvNow`, `src/core/engine/engine.libs.ts`). |
| anything else | never set | `IEnvironment` has a string index signature; a custom key only exists if the host's `getEnvironment` puts it there. |

**`environment.ip` is `undefined` unless you ask for it.** There is no guess that is right on every deployment and the wrong one is exploitable: `X-Forwarded-For` and `X-Real-IP` are request headers like any other, so with nothing in front of the app a client sets them itself. Measured against real servers, hono, next and the generic helper each echoed a plain `X-Forwarded-For: 10.0.0.1` into `environment.ip` — and a header alone satisfied an IP-conditioned admin grant — while express and nest reported the socket peer for the same request. One policy, three answers, three of five spoofable. `req.ip` is ignored by default for the same reason: an integration may fill it from a platform header rather than a socket.

Opt in one of two ways:

```ts
// Behind exactly one trusted proxy that appends the peer address:
getEnvironment: (req) => ({ ...iamExtractEnvironment(req), ip: trustedClientIp(req) })

// Or, if the framework already knows about your proxies:
getEnvironment: (req) => iamExtractEnvironment(req, { trustProxy: true })
```

Under `trustProxy`, the chain is `req.ip` → leftmost `x-forwarded-for` hop → `x-real-ip`, each normalized by `normalizeForwardedFor` (`src/server/generic/index.ts`): reject the whole header above 4096 chars, take the text before the first comma, trim, reject if blank or above 256 chars. `[2001:db8::1]` and `2001:db8::1` both survive verbatim. `req.ip` goes through the same normalization, so a comma-joined `req.ip` yields its leftmost hop and a 100 KB one is dropped.

**The correctness trap.** A condition on a field the host never populated reads as a **non-match**, not an error. Write a deny rule keyed on `environment.ip` on a default wiring and it never fires — the request is allowed, silently, forever. The same applies to any custom key (`environment.hour`, `environment.region`, a feature flag): the extractor sets three fields and nothing else, so `getEnvironment` is the only place those values can enter. See [`core-evaluate.md`](./core-evaluate.md) for how a missing operand is resolved.

The user-agent cap has the same shape but the opposite polarity: `userAgent` is attacker-controlled and flows into `matches` conditions, which throw above the regex input cap. Dropping an oversized value keeps a caller from perturbing evaluation with one header, at the cost of a `matches` on `environment.userAgent` reading as a non-match for that request.

### 2.5 Subject helpers

```ts
// src/server/generic/index.ts
generateIamPermissionMap(engine, subjectId, checks, environment?)  // → engine.permissions(...)
// src/server/generic/index.ts
createIamSubjectCan(engine, subjectId, environment?)
// → (action, resourceType, resourceId?, scope?, attributes?) => Promise<boolean>
```

Both are one-line delegations to the engine, kept for terseness inside handlers. `generateIamPermissionMap` infers `TMode` from the engine, so a development-mode engine returns a typed `IamClient.PermissionMap` and a production one returns `Record<string, boolean>` — whatever `engine.permissions` itself returns in that mode. Forward the map to the React provider described in [`client.md`](./client.md).

### 2.6 A guard and the row it has not loaded

A guard runs before the handler has loaded anything, so unless the call site supplies them the resource is built from the route alone: `{ type, id, attributes: {} }`. A rule conditioned on `resource.attributes.*` is then evaluated against an instance that has none. A condition that needs a value is false, so a deny reading `resource.attributes.archived` does not stop `DELETE /posts/42`, while the same `can()` inside the handler, with the row in hand, refuses it. A negated one (`neq`, `nin`, `not_contains`, `not_exists`) is true on a missing field and does fire, so an allow on `ownerId neq $subject.id` lets the owner through. Pair it with `exists`.

Every surface can be told. *How* differs, and the difference is the part worth reading:

| Surface | How the attributes get in |
| --- | --- |
| `iamAccessMiddleware` (express, hono) | `getResource` returns the whole `{ type, id, attributes }` — **synchronous**, so attributes an earlier middleware already attached work, loading the row here does not |
| `iamGuard` (express, hono) | `opts.getResourceAttributes(req, { action, resource, resourceId, scope })`, may be async |
| `iamNestAccessGuard` | `opts.getResourceAttributes(request, { action, resource, resourceId, scope })`, may be async |
| `withIamAccess` | `opts.getResourceAttributes(req, { action, resource, resourceId, scope })`, may be async |
| `createIamNextMiddleware` | `opts.getResourceAttributes(req, { action, resource, resourceId, scope })`, may be async |
| `checkIamAccess` | 8th positional argument |
| `createIamSubjectCan` | 5th argument of the returned checker |
| `engine.permissions()` | `attributes` on each check (see [`core-engine.md`](./core-engine.md) §3.4) |

Values must be `AttributeValue`. `null` and `undefined` both read as absent, as a missing key does.

It stays opt-in because supplying attributes costs the load the guard exists to skip. Without the callback the guard remains the coarse gate on type, id and scope, and the attribute-dependent rule belongs in `engine.can(...)` after the fetch. `src/server/__tests__/guard-resource-attributes.test.ts` puts all eight surfaces through one archived-post policy and pins both halves: the default lets the read through, the supplied attributes refuse it, and a control shows the deny is the engine's rather than any integration's.

`ctx.resourceId` is the id the guard resolved, so the loader can fetch exactly the row the check is about — see §2.7 for where that id comes from.

### 2.7 Which row the guard thinks it is

The id is the other half of the same request, and it is easier to get wrong because it looks like it already works. Four guards read a path param, and the param they read is `id`:

| Surface | Where the id comes from | Override |
| --- | --- | --- |
| `iamGuard` (express) | `req.params.id` | `opts.getResourceId(req)` |
| `iamGuard` (hono) | `c.req.param('id')` | `opts.getResourceId(c)` |
| `iamNestAccessGuard` | `request.params.id`, else the path a wildcard route matched (`wildcardOf`) | `opts.getResourceId(request)` |
| `withIamAccess` | `ctx.params.id` | `opts.getResourceId(req, params)` |
| `createIamNextMiddleware` | nothing — middleware runs before routing and has no params | `opts.getResourceId(req, { action, resource, scope })`, **no default** |
| `iamAccessMiddleware` (express, hono) | `getResource` returns it | — |
| `checkIamAccess` / `createIamSubjectCan` | positional argument | — |

Three things follow from that table.

On a nested route the default names the wrong row. `/orgs/:id/posts/:postId` guarded with `iamGuard(engine, 'read', 'post')` sends the **org's** id as `resource.id`, so a rule like "deny reading post `42`" is answered about an org that happens to be numbered differently, and an ownership rule comparing `resource.id` to something the subject owns compares the wrong two things. Name the param: `{ getResourceId: (req) => iamResourceIdOf(req.params?.postId) }`. `req.params` is optional on the guard's request type, hence the `?.`.

In Next.js middleware there is no id at all unless you extract one. `createIamNextMiddleware` matches a path prefix and knows the rule's `resource`, not which instance the path names, so a rule reading `resource.id` silently sees none, the same fail-open shape as an attribute rule with no `getResourceAttributes`. It has no default because only the rule's own path shape says which segment is the id.

A catch-all route, `/files/*id` in Express 5 or `[...id]` in Next, hands over the list of path segments it matched, whatever the types say. The default of `getResourceId` joins it with `/` (`resourceIdOf`, `src/shared/resource-id.ts`), so `resource.id` is the path the route matched, such as `2026/plan.txt`. Passed on as a list it would equal no text, and a deny on `resource.id` would never fire; the engine refuses a request like that ([`core-engine.md`](./core-engine.md) §5.1).

Nest's `@Get('files/*')` hands over the path without an `id`. On Fastify it is the text `params['*']`. On Express 5, Nest's `LegacyRouteConverter` renames the route `/files/{*path}`, the name its own warning recommends, and a trailing `+` `/files/*path`, so the path is the list `params.path`. Before 6.1.0 the Nest guard checked such a route with no id at all on either platform, and a deny on `secret.txt` never fired. Its default now reads the wildcard when the route names no `:id` (`wildcardOf`), through the same `resourceIdOf`: `params['*']`, else the one wildcard of the matched template (`request.route.path`), read by `wildcardIdOf` in `src/shared/resource-id.ts`, wherever it sits and whatever it is called (`{*path}`, `*path9` for a `*` Nest renamed mid-path, `*rest`), or Express 4's unnamed `*` as `params[0]`. The Express guard uses the same `wildcardIdOf` on `req.route.path`, and the Hono guard reads the path past the segments before a trailing `/*` of the running route (`wildcardIdOf` in `server/hono`). `wildcardIdOf` also reads a parameter whose own pattern can match a `/` (`:path(.+)`, judged by `iamPatternMayMatchSlash`, which errs towards yes), a list of routes whose entries all name the wildcard the same, and, with no route, a lone list among the params; with no route any other own param is refused, since a mount's template is not on the request. The Hono guard splits a route path as Hono's `splitRoutingPath` does, so a pattern such as `{[a-z]{2}.+}` is read whole, and refuses a parameter name with a `*` or a `?` in it (`:path*`), which the default router and `hono/tiny` match differently. A `?` that ends the route makes its last parameter optional, as Hono reads it. The Hono guard reads a `:name{pattern}` whose pattern can match a `/` the same way, and the Next `withIamAccess` default reads the one catch-all list of any name (`catchAllIdOf`). A template with two parts that span segments, a wildcard with text attached (`/files/report-*`), an Express 4 `*` beside an unnamed group, an Express 4 named one other than `:id(*)`, an unnamed group that can match a `/`, a list of routes that read differently, a RegExp route, a numbered or list parameter the template does not account for, a Hono `*` that does not end the route, or a Hono request whose running route cannot be found throws `IAM_VALIDATION_FAILED`, so the request is refused through `onError` rather than checked with no id. A parameter that is merely called `path`, such as `/files/:path`, is no wildcard and is not read. The bare `/files/` gives `''` on Fastify and no `path` on Express, which names no file: it is no id.

The default reads the id only from a route it can show is the one running the guard, and refuses the request through `onError` otherwise, never checking it with no id. On Express that route holds the guard in its stack, as itself or as a layer under its name, which each guard has to itself (`iamGuard <tag>.<n>`) and which `express-async-errors` and `express-promise-router` keep on the wrapper they put in its place, every parameter of its template is in `req.params`, and a wildcard it reads matched something or is one the route requires. A guard mounted with `app.use`, as in front of `express.static`, runs on no route of its own, and the handler below the mount may open any part of the path, so such a guard needs `getResourceId`. A route that an earlier one left on `req.route`, an optional wildcard that matched nothing, as `/files{/*rest}` for `/files`, and a list of routes with a wildcard are refused the same way. On Hono, a guard whose pattern spans segments is refused when any route other than its twin, the same method, pattern and base path, follows it in the match, so `app.use('/posts/*', guard)` in front of `/posts/:id/comments` needs `getResourceId` too. Nest refuses `:id` beside a wildcard that matched something, as `files/:id/*`, and `withIamAccess` refuses `[id]` beside a catch-all that matched something. Up to 6.0.0 these were checked with the stale route's id, a made-up one or none.

The default refuses a path that names a file in more than one way through its slashes and dots: an empty, `.` or `..` segment, or a `\`. `path.join` opens `x/../secret` as `secret`, and `path.resolve` opens `/secret` from the root, while a deny on `secret` sees neither. That holds for a plain `:id` as well, because Express, Nest and Hono decode a `%2F` in it into a `/`. `resourceIdOf` throws `IAM_VALIDATION_FAILED` before the attribute loader runs, so the check goes to `onError`. `@gentleduck/iam/server/generic` exports it as `iamResourceIdOf`, for a `getResourceId` of the app's own, which the guards pass on as it is: without it, a parameter of another name skips the refusal.

A trailing slash on a wildcard route is one such path. Under Nest, Express 5 hands `/files/secret.txt/` to `/files/{*path}` as `['secret.txt', '']`, and Fastify as `secret.txt/`, and that is what the handler gets. The guard cannot tell whether the handler opens `secret.txt`, `secret.txt/` (another key in an object store) or the last segment `''`, so the Nest guard answers 403 where the path-reading middlewares (`iamAccessMiddleware` on Express and Hono, `createIamNextMiddleware`) check `secret.txt` and serve it. `e2e-http-servers.e2e.test.ts` allows that one divergence. The Express and Hono route guards (`iamGuard`) refuse it the same way, through `onError`, which answers 500 by default: Express 5 hands `/public/*splat` the list `['thing', '']` for `/public/thing/`, and a Hono `/public/*` or `/public/:path{.+}` reads `thing/`, an empty segment either way. A `:id` route gets no empty segment: `/posts/42/` gives `id: '42'` and is checked.

Only the route's own `id` is joined. What a `getResourceId` of yours returns is passed on as it is, because a list there can also be a query parameter or a body field that was sent twice. Joined, `?id=42&id=1` would be the post `42/1`, which nothing denies, while the handler may read the first of the two. So join another catch-all parameter yourself. It is the path as the caller wrote it, too, and only the default refuses the paths above: in your own `getResourceId`, `secret/`, `/secret` and `x/../secret` are other ids than `secret`, so where the handler opens the same file for all of them, make one id out of them first.

Neither the default nor `iamResourceIdOf` knows the file system. Where it ignores case, as macOS and Windows do, and Linux mounts such as a CIFS share, a vfat or exFAT disk, an ext4 casefold folder or a folder Docker mounts from a Mac, `SECRET.txt` and `secret.txt` are one file and two ids. So the default checks an id with an upper-case letter twice, as sent and in lower case, each with the attributes `getResourceAttributes` loads for that id, and both must allow: a rule on such a file must name it in lower case. A loader that throws refuses the request. macOS ignores Unicode normalization as well, so `café.txt` written with a combining accent is the file written with `é`, and lower-casing misses what the file system folds: APFS opens `secret.txt` for `ſecret.txt`, written with a long s. So the default refuses an id that holds a character some file systems drop (a default-ignorable or format character, such as a zero-width joiner, a byte order mark or a soft hyphen), or that folding (NFKC, then lower, upper and lower case, then NFC, again) does not settle on its plain lower case within four rounds. What your own `getResourceId` returns, through `iamResourceIdOf` or not, is checked once, as given, and none of this applies to it. Key such rules on the file's record id, or on its real path relative to the root the files are served from, with each name spelled as the disk stores it. `fs.realpathSync.native` gives that spelling on macOS and Windows, where it asks the file system for each name. On Linux it keeps each name as the request spelled it, so also refuse a name that `fs.readdirSync` does not list for its directory, as the sample in the server overview does. A hard link is a second real path for the same file, so where the tree can hold hard links, only the record id is one id per file.

`src/server/__tests__/guard-resource-id.test.ts` drives all five surfaces against one policy denying post `42`: the default refuses it on `/posts/:id`, lets it through when the route calls the param `:postId`, and refuses it again once `getResourceId` names that param. It refuses it as well when the id comes as the list `['42']`.

### 2.8 Which scope the guard runs under

The scope is the fourth dimension of the request, alongside action, resource type and row. Unlike the other three it has **no default anywhere** — a guard given nothing runs the check with `scope: undefined`.

| Surface | Fixed scope | Per-request scope |
| --- | --- | --- |
| `iamGuard` (express) | `opts.scope` | `opts.getScope(req)` |
| `iamGuard` (hono) | `opts.scope` | `opts.getScope(c)` |
| `iamNestAccessGuard` | `@IamAuthorize({ scope })` | `opts.getScope(request)` |
| `withIamAccess` | `opts.scope` | `opts.getScope(req, params)` |
| `createIamNextMiddleware` | the matched rule's `scope` | `opts.getScope(req, { action, resource })` |
| `iamAccessMiddleware` (express, hono) | — | `opts.getScope(req | c)` |
| `checkIamAccess` / `createIamSubjectCan` | positional argument | — |

The fixed scope wins wherever both are given, so an existing `{ scope: 'admin' }` keeps its meaning and `getScope` is the fallback for routes that do not name one.

Running unscoped is not neutral. A scoped assignment — `assignRole('u1', 'editor', { scope: 'org-1' })` — only enriches the subject when the request carries a matching scope, so the grant does not apply and the check fails closed. A rule conditioned on `scope` is the other direction. A condition that needs a value is false with no scope, so a **deny** in that shape silently never fires. A negated one (`neq`, `nin`, `not_contains`, `not_exists`) is true with no scope, so an allow written that way, such as `scope neq 'org-1'`, lets an unscoped request through: pair it with `exists('scope')`. On the canonical multi-tenant route, `/orgs/:orgId/posts/:id`, the tenant is right there in the path and the guard has to be told to read it:

```ts
app.delete('/orgs/:orgId/posts/:postId', iamGuard(engine, 'delete', 'post', {
  getResourceId: (req) => iamResourceIdOf(req.params?.postId),
  getScope: (req) => req.params?.orgId,
  // The post is looked up inside the org the path names, and its own org must be that text exactly.
  getResourceAttributes: async (_req, { resourceId, scope }) => {
    const found = resourceId && scope ? await posts.find({ orgId: scope, id: resourceId }) : null
    const post = found?.orgId === scope ? found : null
    return { ownerId: post?.ownerId ?? null }
  },
}), async (req, res) => {
  const post = await posts.find({ orgId: req.params.orgId, id: req.params.postId })
  if (!post || post.orgId !== req.params.orgId) return res.status(404).json({ error: 'Not found' })
  await posts.remove(post.id)
  res.json({ deleted: post.id })
})
```

`ctx.scope` on `getResourceAttributes` is the resolved scope, so an attribute loader can fetch the row from the right tenant.

A scope the request names, `:orgId` in the path, a header such as `x-org-id`, a query or a body field, is only a claim. The client picks it, and it picks one where it holds a role. So the record must belong to the scope it is checked in. The guards name the record by its id and never load it, so they cannot see which tenant it is in, and a role in one tenant passes the check for a row of another. Look the row up inside `ctx.scope`, in `getResourceAttributes` and in the handler, compare its own org with the scope exactly, as text, and answer 404 when it is not there or differs: a column that ignores case or trims finds the row for another spelling of the org, such as `ACME`, where a ban held in `acme` does not apply. Or return the row's own tenant from `getResourceAttributes` and deny in a policy when it differs from `$scope`: a row with no tenant is denied too. Taking the scope from the session keeps the client from naming it, and the record must still be in it.

`src/server/__tests__/guard-scope.test.ts` drives all five surfaces against one policy denying scope `org-1`: unscoped the deny misses, `getScope` reading `:orgId` fires it, a fixed `scope` still works, and a fixed scope beats `getScope`.

---

## 3. Express

```ts
import { Router } from 'express'
import express from 'express'
import { IamEngine } from '@gentleduck/iam/core'
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'
import { iamAccessMiddleware, iamGuard, iamAdminRouter } from '@gentleduck/iam/server/express'
import { iamExtractEnvironment } from '@gentleduck/iam/server/generic'

const engine = new IamEngine({ adapter: new IamMemoryAdapter({ roles, policies, assignments }) })

const app = express()
app.use(express.json())
app.use(session())                       // whatever populates req.user

// A) Blanket check on every request under /api: action from the method, resource from the path below the mount.
// It reads `/api/posts/1` as the type `posts`, so a role or policy written on `post` never applies here: name
// resources as the paths name them, or pass `getResource`.
app.use('/api', iamAccessMiddleware(engine, {
  getUserId: (req) => req.user?.id ?? null,
  // env.ip is undefined unless you say which hop is the client:
  getEnvironment: (req) => ({ ...iamExtractEnvironment(req), ip: trustedClientIp(req) }),
}))

// B) Or per route, with the resource named explicitly.
app.delete('/posts/:id', iamGuard(engine, 'delete', 'post'), deletePost)
app.post('/admin/users', iamGuard(engine, 'manage', 'user', { scope: 'admin' }), createUser)

// C) The admin API, outside /api, so the blanket check does not run on it first. `authorize` is mandatory;
// construction throws without it. It reads and writes the whole store, so it is for platform admins only.
app.use('/access-admin', iamAdminRouter(engine, {
  // Ask the engine, with no scope, so a suspension or a ban on the admin applies and an org admin is refused. An
  // impersonated session belongs to the target, so refuse it: no policy runs before `authorize`.
  authorize: async (req) =>
    req.user && !req.user.actingAs && (await engine.can(req.user.id, 'manage', { type: 'access-admin', attributes: {} }))
      ? { id: req.user.id }
      : false,
  onAdminMutation: (e) => auditLog.write(e),
})(Router))
```

`iamAccessMiddleware` (`src/server/express/index.ts`) defaults: `getUserId` reads `req.user?.id`, `getResource` is `iamDefaultResource(req.path)`, refusing a type with an upper-case letter (Express serves `/ADMIN/1` from `/admin/:id`, and a router made with `express.Router()` ignores case even when the app sets `case sensitive routing`) and checking an id with an upper-case letter once more in lower case, where both must allow (`canInEitherCase`, which `canFolding` runs on the synchronous path and on the one that awaits an async extractor's answer: Express serves the literal route `/users/export` for `/users/EXPORT`, and the middleware runs before the route is matched, so it can neither tell a literal segment from a `:id` nor see how the route spells its literal; a rule on a literal id must be written in lower case, a literal route is better guarded with `iamGuard`, and an allow tied to one mixed-case id needs a `getResource` of the app's own, which turns the second check off), `getAction` is `iamActionForMethod(req.method)`, `getEnvironment` is `iamExtractEnvironment`, `onDenied` is 403 `{error:'Forbidden'}`, `onError` is 500 `{error:'Internal server error'}`. No user → 401 `{error:'Unauthorized'}` before the engine is consulted. Allowed → `next()`.

`iamGuard` is the same shape with `action` and `resourceType` fixed and the resource id read from `req.params?.id`, or the route's wildcard, of the route running the guard; mounted with `app.use` it has no such route and needs `getResourceId` (§2.7). Its options are four of the middleware's, `getUserId`, `getEnvironment`, `onDenied` and `onError`, plus `scope`, `getScope`, `getResourceId` and `getResourceAttributes` (§2.6 to §2.8).

The gates mount on Express 4 or 5 with no cast. The package does not depend on Express, so its types are its own: a gate takes `ExpressRequestLike`, which Express's `Request` meets, and the admin router's factory returns the router it is handed. An extractor or hook reads the request as `Req & TReq`. `TReq` is `Req` unless one names another type as its parameter's, such as Express's `Request`, so the others still read `Req`'s fields. `ExpressRequestLike` names no `params`, `body` or `query`, since Express infers a route's parameter and body types from every handler on it, and the handler after a guard would lose its own.

Three express-specific decisions:

- **`getUserId` is called inside the check.** It is the extractor most likely to do I/O — JWT verification, a session lookup, an IdP call — and an Express 4 middleware that returns a rejected promise writes nothing to the socket. The client hung until it timed out. All five integrations now call it inside their check; only express could actually stop responding. Nest's guard called it without awaiting up to 6.0.0, so an async one was read as no subject and its rejection went unhandled; it awaits it now.
- **The other Express extractors are awaited when they answer a promise.** `getAction`, `getResource`, `getEnvironment` and `getScope` (`iamAccessMiddleware`), and `getScope`, `getResourceId` and `getEnvironment` (`iamGuard`) are typed as synchronous, but one can be `async` in plain JavaScript or through a cast. Up to 6.0.0 the engine took its promise for the value, so the check was denied or ran without it, and a rejection went unhandled, which stops the process. Each answer is now checked with `isThenable` and awaited only when it is a promise, inside the check's `try`, so a synchronous answer does not wait a turn. What the checks cost per allowed check is in §9. In `iamAccessMiddleware`, which reads all four before awaiting any, an extractor that throws, or an answer whose `then` cannot be read, first marks every promise among the four as handled (`ignoreRejection`), and the error reported to `onError` is the one thrown.
- **`next()` sits outside the check**, as `await next()` does in hono (§4) and
  `handler(req, ctx)` does in next (§6). Express 4 invokes the next middleware
  synchronously, so a route that threw synchronously came back out of `next()`,
  was caught here, and was answered by this middleware's `onError` — a fixed 500
  that pre-empts the app's own error middleware and reports a route failure as
  an authorization failure. Both `iamAccessMiddleware` and `iamGuard` now let a
  route error past; an evaluation error still reaches `onError`.
  `proceed-runs-outside-the-guard.test.ts` runs the same assertion against all
  three adapters.
- **`onError` is not handed `next`.** It used to be, and the obvious handler to write with it — `(err, req, res, next) => next()` — resumes the request with no decision made, i.e. fails open on the exact path where the decision could not be computed. `iamGuard`'s default was also `next(err)`, which with no app error handler and `NODE_ENV !== 'production'` makes finalhandler write `err.stack` into the response body. Both now answer a fixed 500. `src/server/__tests__/cross-adapter.test.ts` asserts `onError.mock.calls[0].length === 3`.
- **Every hook is awaited and caught.** `onDenied`, `onError` and the admin router's `onUnauthorized` and `onError` go through `hookFailure` (`src/server/express/index.ts`). Up to 6.0.0 they were called without either: Express 4 ignores the promise a middleware returns, so a hook that threw stopped the process under Node's default rule for an unhandled rejection, and on Express 5 an `async` hook that rejected did the same, since nothing awaited it. A failing `onDenied` or `onUnauthorized` now hands its error to `onError`, as the gate's own errors go there, and a failing `onError` gets the default 500, its error logged. When `onError` is the default (`defaultOnError`), the hook's error is logged first, as `iamRefusalHookOr` (`src/shared/hook-answer.ts`) logs a throwing `onDenied` or `onUnauthorized` on Hono and Next; otherwise a broken hook is a 500 nobody can explain. An `onError` the app passes gets the error instead, and nothing is logged. The gate's own errors are not logged on the default either. A hook that fails after it answered keeps its answer. One that fails halfway through it, with the headers sent and the response not ended, has the response destroyed (`answeredBeforeFailing`): ending it would pass the half-written body off as a complete answer, and leaving it would keep the client waiting. The error never goes to `next(err)`, for the stack trace finalhandler would print. What a hook or an extractor throws becomes an `Error` through `toError` (`src/core/errors/normalize.ts`), which never throws: a value `String()` cannot turn into text, such as an object with no prototype, or one `instanceof` cannot read, such as a Proxy whose `getPrototypeOf` throws, becomes an `Error` that reads `a value that cannot be turned into text`. Up to 6.0.0 the conversion threw again inside the gate's catch, and on Express 4 that stopped the process. The Hono, Next and Nest gates and `iamRunAccessCheck` convert with it too, so their `onError` gets that `Error` rather than being skipped. `hookFailure` hands the error on boxed, as `{ error }`, because an async function's answer is resolved as a promise is: an `Error` that is also a thenable, returned as it is, was adopted, so one whose `then` threw rejected the gate, one whose `then` never called back left the request open, and one whose `then` resolved to `undefined` read as a hook that had answered nothing. Each now gets the default 500 at once.
- **A hook that answers nothing gets the default answer, a second later.** A hook may answer after it returns: Express 5's `res.render` always calls back on a later tick, and code that answers from a callback does so later still. Until it answers, it cannot be told from one that only logs. So `answerIfSilent` waits up to `LATE_ANSWER_MS` (1000) for the response's `'finish'` or `'close'`, then sends 403, 401 or 500 for the hook's outcome if nothing has gone out and the client is still there, as `iamHookOr` does on Hono and Next. Up to 6.0.0 such a hook left the request open. Answering at once instead would make a late answer throw `ERR_HTTP_HEADERS_SENT` outside any promise chain, which stops the process. A response that does not report `headersSent` is never answered for. A file is found, and a view rendered, only after the call returns, so one a hook started near the end of the second could come after the default went out, and Express would then refuse the file, or hand a view it cannot find to its error handler, and close the connection. `answerThrough` and `answerError` therefore note a call to `sendFile`, `download`, `sendfile` or `render` from the moment they run the hook (`noteDeferredAnswers`), so one the hook makes before it returns counts too, and `answerIfSilent` gives it one more `LATE_ANSWER_MS` before it sends the default. Only refused requests go through them, so an allowed check pays nothing for it. A file or a view that takes longer than that still loses its answer to the default: Express aborts the file, whose callback gets `Request aborted`, and hands a view it cannot find to its error handler, which closes the connection.
- **A late answer cannot stop the process.** Whenever the gate or `onError` answers for a hook, `dropLateAnswers` wraps that response's `setHeader`, `appendHeader`, `setHeaders`, `removeHeader` and `writeHead` (which Node makes throw once the headers are sent), `write` and `end` (which emit an `'error'` nothing listens for once the response has ended), and Express's `sendFile`, `download`, Express 4's deprecated `sendfile`, and `render` (`DEFERRED_METHODS`). The three file methods read `headersSent` themselves, and `render` hands on a view it cannot find. Either error goes to the callback, or without one to Express's error handler, which destroys the socket once the headers are out, so the next request on a kept-alive connection fails. A call Node or Express would refuse is dropped and logged once with `console.warn`; every other call goes through unchanged, so a hook that answers in time is untouched. The callback of a dropped file method or `render` is called on a microtask with no error, and for `render` no HTML, since one that passed an error on to `next` would reach that handler after all. One that throws, or answers a promise that rejects, is logged with `console.error`: nothing else awaits it, and either would stop the process. An error a hook's own timer throws is out of reach. One such is `stream.pipeline(source, res, callback)` called after the gate answered: the response is finished, so it throws `ERR_STREAM_UNABLE_TO_PIPE` at once, and the `stream/promises` form rejects with it. Up to 6.0.0 no default was sent, so a late stream still went out. Starting the stream in time is not enough either: `awaitingAnswer` reads `headersSent`, which a stream sets with its first chunk, so one whose first chunk comes after `LATE_ANSWER_MS` gets the default, and its pipeline ends with `ERR_STREAM_PREMATURE_CLOSE`. The `stream/promises` form rejects with it, and nothing catches that rejection unless the hook awaits or catches the promise. A hook that streams must send its headers within `LATE_ANSWER_MS`, as `res.flushHeaders()` before the pipe does, or await the pipeline in an `async` hook, which the gate waits for, and must check `res.writableEnded` before a stream it starts later, as the Express integration page says.
- **Nothing follows an answer the app sent itself.** An extractor, a CSRF check, `authorize`, `getMutationActor` or a middleware in front, such as a request timeout, may answer the request through `res` or `req.res`. `answeredAlready` reads `headersSent` after each of them: then the gates send no 401, run no `onDenied` and call no `next()`, and the admin router runs no operation and sends no second answer, whatever `authorize` returned. `onError` still runs, since it reports as well. The first time at each place a `console.warn` says so. It reads `headersSent`, not `awaitingAnswer`, so a client that left before an allowed check still gets its write. Up to 6.0.0 the gates wrote their 401 anyway, which on Express 4 threw outside anything that catches and stopped the process, and an `authorize` that answered 403 and named the caller let the write run. Nest's admin operations and guard read `req.res` the same way on Express.

---

## 4. Hono

```ts
import { Hono } from 'hono'
import { iamAccessMiddleware, iamGuard, iamBindAdminRouter } from '@gentleduck/iam/server/hono'

const app = new Hono<{ Variables: { userId: string; actingAs?: string } }>()

// Upstream auth middleware must call c.set('userId', ...). Nothing else is read by the gates.
app.use('*', async (c, next) => {
  const session = await readSession(c)
  if (session) {
    c.set('userId', session.userId)
    if (session.actingAs) c.set('actingAs', session.actingAs)
  }
  await next()
})

// Either one middleware for a mount. It reads `/api/posts/1` as the type `posts`, so a role or policy written on
// `post` never applies here: name resources as the paths name them, or pass `getResource`.
app.use('/api/*', iamAccessMiddleware(engine))

// Or a guard per route, which names the type itself. On a route under both, each must allow.
app.delete('/posts/:id', iamGuard(engine, 'delete', 'post'), deletePost)

// The admin router reads and writes the whole store, so it is for platform admins only, outside /api.
const admin = new Hono()
iamBindAdminRouter(admin, engine, {
  // Ask the engine, with no scope, so a suspension or a ban on the admin applies and an org admin is refused, and
  // refuse a session acting as someone else.
  authorize: async (c) => {
    const userId = c.get('userId')
    if (typeof userId !== 'string' || c.get('actingAs')) return false
    return (await engine.can(userId, 'manage', { type: 'access-admin', attributes: {} })) ? { id: userId } : false
  },
  onAdminMutation: (e) => auditLog.write(e),
})
app.route('/admin', admin)
```

`getUserId` defaults to `c.get('userId')` and **nothing else** (`src/server/hono/index.ts`). There is deliberately no `x-user-id` header fallback: a header is caller-controlled, and a test pins that a request carrying `x-user-id: spoofed-admin` with no upstream `c.set` gets a 401.

**`getResource` reads the path below the mount point.** `c.req.path` is the whole path, so read whole, `app.use('/api/*', mw)` checked every request as the type `api`, with the real type as its id, and a deny on `admin` never fired. Express's `req.path` is already below `app.use('/api', mw)`. `routedResource` now finds the route that is running and lays its mount point over the path:

- `app.use('/api/*')`, `app.route('/api', sub)` with `sub.use('*')`, and `basePath('/api')` all register `/api/*` for every method (`ALL`), which mounts at `/api`. `/api/admin/1` is `{ type: 'admin', id: '1' }`.
- `app.use('*')` and `app.use(mw)` register `/*`, which mounts at the root, so the whole path is read, as before.
- A route of its own, such as `app.get('/api/admin/:id', mw, h)`, reads below the base path of its app: the root here, so `api/admin`, as an Express route on the app sees; `admin/1` when `sub.get('/admin/:id', mw, h)` sits under `app.route('/api', sub)`, as one on a router at `/api` does. Every route of one method is a route of its own, when its pattern ends in `/*` as well. A route of one method is route-level use, and Express's `app.get('/files/*splat', mw, h)` checks `files/<name>`; read as a mount point, `app.get('/files/*', mw, h)` took the next segment the caller sent as the type, and a deny on `files` never fired. Middleware registered for one method, as Hono's docs show with `app.post('/posts/*', mw)`, has the same shape, so it reads the whole path, as in 6.0.0.
- A `/*` route for every method may be either. `app.all('/files/*', mw, h)` registers what `app.use('/files/*', mw)` and `app.all('/files/*', h)` register, one `ALL /files/*` route per handler, so the route alone cannot tell a mount point from a route of its own. `startOf` reads the routes that matched after the running one, in place, and decides by them. One that lies strictly below the mount point makes it a mount point: it has more segments, its first ones are the mount point's, and a `:param` segment matches any `:param` segment. A `*` that ends a pattern is not counted, since it can match no segment. So `app.use('/api/*', mw, logger)`, or `mw` and `logger` on two `app.use('/api/*')` lines, with `app.get('/api/admin/:id', h)`, reads `admin/1`. With none below, one for every method on the very same path and base path, a twin, makes it a route of its own, read below the base path of its app. That is `app.all('/files/*', mw, h)`, where the handler's route is the twin, and `/files/report.pdf` is `files/report.pdf`, as in 6.0.0; read as a mount point, the file name the caller sent was the type, and a deny on `files` that 6.0.0 enforced never fired. With neither, as for `app.use('/api/*', mw)` alone, it is a mount point. A later route that cannot be read makes the request refused.
- That choice is made for each request, by the routes that matched it, not by every route the app has. A route for another method did not match and decides nothing.
- A mount point that is the base path of its app, as `sub.use('*', mw)` under `app.route('/api', sub)` or `basePath('/api').use('*', mw)`, reads the same either way, so no route after it is read, and it reads below `/api` whatever follows. On a Hono 4 that records no base path on its routes, it reads as `app.use('/api/*', mw)` does.
- That leaves three shapes, which the Hono page lists under "Shapes Hono registers alike". First, `app.use('/api/*', mw)` followed only by `app.all('/api/*', proxy)`, Hono 4's `app.mount('/api', other)` or Hono 5's `app.all('/api/*', mount(other))` has the twin shape, so it reads as a route of its own, as 6.0.0 read it: `/api/admin/1` is `api/admin`. Nothing Hono records tells it from `app.all('/api/*', mw, proxy)`. With `app.get('/api/admin/:id', h)` and `app.all('/api/*', fallback)` after the guard, `GET /api/admin/1` reads `admin/1`, and `DELETE /api/admin/1`, which only the fallback matches, `api/admin`. A second middleware in the guard's own call, as `app.use('/api/*', mw, logger)`, is such a route too, so a later `app.get('/api/*', spa)`, which does not lie below the mount point, leaves it to decide: `/api/admin/1` is `api/admin`, and `admin/1` without the logger. The way out is the guard on a sub-app or under a base path, as above; where Hono records no base path, a `getResource` that reads below `/api`, which the Hono page shows. Second, the reverse: `app.all('/files/*', mw, h)` registers what `app.use('/files/*', mw, logger)` registers, so any later route below the pattern makes it a mount point on the requests that route matches, even one that never runs because `h` answers first. With `app.get('/files/:name', h2)` after it, `/files/report.pdf` reads `report.pdf`; with `app.get('/files/:name/meta', h2)`, only `/files/report.pdf/meta` reads `report.pdf/meta`. 6.0.0 read `files` there, and a deny on `files` applied. `app.use('/files/*', mw)` in front of `serveStatic()` reads `files` only while no such route follows. A route of one method, as `app.get('/files/*', mw, h)`, is always a route of its own, and `getResource` is the way out as well. Third, a literal segment of a later route does not lie below a `:param` of the mount point, nor a `:param` below a literal, so such a route decides nothing: `app.get('/orgs/acme/posts', h)` after `app.use('/orgs/:orgId/*', mw, logger)` leaves the twin to decide, and that request reads `orgs/acme`, where without the logger it reads `posts`. A sub-app at `/orgs/:orgId` reads `posts` either way.
- A `:param` in the mount point covers one segment. A regular expression, an optional parameter or a wildcard can cover more, so such a mount point is refused as `IAM_UNKNOWN_RESOURCE`, and so is a routed request whose running route cannot be read. A segment a `:param` covered goes through `iamPathIsAmbiguous` like the rest of the path, so `/orgs/%252e%252e/posts/1` is still refused.
- hono is not a peer dependency, so any release can be in use, and a Hono 4 that predates the base path on each route hands over `method` and `path` alone. A route of its own there reads the whole path, as 6.0.0 did: refused, every such route answered 403 after the upgrade. A `/*` route for every method takes its mount point from its own pattern, which needs no base path. A base path that is there but is not text is refused.

The route comes from what Hono matched: entry `c.req.routeIndex` of the list behind the request's one symbol-keyed getter (`GET_MATCH_RESULT`, which `hono/route` reads), each `[[handler, { path, basePath }], params]`. Hono 5 dropped `c.req.routePath` and `c.req.matchedRoutes`, and the module imports nothing from hono, so it takes that getter from the request's prototypes; Hono 4's `matchedRoutes` is the fallback. The getter list is cached per prototype, and what depends only on a route, its segments, its base path and its mount point, per route (`readingOf`, a `WeakMap`). The routes after the running one are read where they lie, and only for a `/*` route for every method whose mount point is not its base path, so `app.use('*')`, and `sub.use('*')` under `route()`, read none of them. The type and id are then read from the whole path, past the segments of the mount point (`resourceOfPath` in `src/shared/request-path.ts`, which `iamDefaultResource` is with no segment to skip), so a check copies nothing out of the path. On a Hono 4 old enough to lack that getter, reading `matchedRoutes` copies the list of routes once per check. A context with no `routeIndex` did not come from Hono's router, as in a unit test, and its whole path is read. A `Context` made with Hono's own class outside `app.request()` has `routeIndex` 0 and no match result, so it is refused.

The same change takes a deny off the routes below a mount point when the deny was written for the mount point's type: a deny on `admin` refused `/admin/users/5` under `app.use('/admin/*', mw)`, and that request is now `users`. The changeset and the Hono page say so, and how to log what each request is checked as.

Hono is the only adapter with a built-in IP opt-in, `trustCloudflareHeaders`. Off, `environment.ip` is `undefined`. On, `defaultEnv` (`src/server/hono/index.ts`) passes `cf-connecting-ip` as `req.ip` and sets `trustProxy: true`, so the chain becomes `cf-connecting-ip` → `x-forwarded-for` → `x-real-ip`. `cf-connecting-ip` is trustworthy only when Cloudflare is the sole ingress; a hono app exposed directly lets any client set it. An app behind its own proxy should use `getEnvironment` instead.

**`await next()` sits outside the try, deliberately.** Hono awaited the downstream handler inside its own try, so a business-logic error thrown by the route came back out of `await next()`, was caught here, and was reported through the middleware's `onError` — documented as "handles thrown errors during evaluation". That pre-empted the app's own `app.onError` and turned every route failure into an authorization-shaped 500. Both `iamAccessMiddleware` and `iamGuard` now let a route error past. An evaluation error still reaches `onError`.

This was first written up as hono being "the only one of the five", which was wrong, and wrong in a way worth recording: the sweep behind that claim looked for an *awaited* downstream call inside the try. `withIamAccess` spelled its call `return handler(req, ctx)`, with no `await`, so it did not match — and an unawaited `return` inside a try still routes a *synchronous* throw to the catch, while letting a rejection past. Same route error, two different outcomes, decided by whether the route handler was declared `async`. See §6.1.

**The other extractors are awaited when they answer a promise, as on Express.** `getAction`, `getResource`, `getEnvironment` and `getScope` (`iamAccessMiddleware`), and `getScope`, `getResourceId` and `getEnvironment` (`iamGuard`) are typed as synchronous, but one can be `async` in plain JavaScript or through a cast. Up to 6.0.0 the engine took its promise for the value and a rejection went unhandled. The code is the Express gates' own: `isThenable` before each `await`, and `ignoreRejection` on all four when an extractor throws or a `then` cannot be read.

---

## 5. Nest

The richest surface, and the one with the most ways to be wired wrong.

### 5.1 Mounting

```ts
import { Injectable, CanActivate, Controller, Get, Put, Post, Delete, Param, Body, Req, UseGuards, Module } from '@nestjs/common'
import {
  IamAuthorize, iamNestAccessGuard, createIamAdminOperations,
  createIamEngineProvider, IAM_ACCESS_ENGINE_TOKEN,
} from '@gentleduck/iam/server/nest'

@Module({ providers: [createIamEngineProvider(() => buildEngine())], exports: [IAM_ACCESS_ENGINE_TOKEN] })
class IamModule {}

@Injectable()
class IamGuard implements CanActivate {
  // The engine is captured once; `canActivate` is the returned closure.
  canActivate = iamNestAccessGuard(engine, {
    getUserId: (req) => req.user?.id ?? req.session?.identityId ?? null,
    // The tenant the session is in, not one the request names (§2.8). A numeric id is sent as text, and a session
    // with no tenant fails the request: `undefined` would run the check unscoped, past a ban held in the tenant.
    getScope: (req) => {
      const tenantId = req.session?.tenantId
      if (typeof tenantId === 'number') return String(tenantId)
      if (typeof tenantId !== 'string' || tenantId === '') throw new Error('the session names no tenant')
      return tenantId
    },
  })
}

@UseGuards(IamGuard)
@Controller('posts')
class PostsController {
  // Above `:id`, which Nest would otherwise match first for `/posts/health`.
  @Get('health')
  health() { return { ok: true } }  // NO decorator — see §5.3

  @Get(':id')
  @IamAuthorize({ action: 'read', resource: 'post' })
  find(@Param('id') id: string) { /* ... */ }

  @Delete(':id')
  @IamAuthorize({ infer: true })   // action from DELETE, resource from the route
  remove(@Param('id') id: string) { /* ... */ }
}
```

**The guard body is a guard itself.** `iamNestAccessGuard` returns `Object.assign(guard, { canActivate: guard })`, typed `IamNest.AccessGuard`, so it can also be registered as it is: `APP_GUARD` with `useFactory` or `useValue`, `app.useGlobalGuards`, `@UseGuards`. Nest's `GuardsContextCreator.createConcreteContext` keeps a guard only when it has a `name` or a `canActivate` and drops any other without a word; up to 6.0.0 the body was an anonymous arrow with neither, so registered as it is it was dropped and every `@IamAuthorize` route ran unchecked. The factory also throws `IAM_SERVER_OPTION_INVALID` (`option: 'engine'`, `reason: 'not-an-engine'`) when its first argument has no `can` method, which turns `canActivate = iamNestAccessGuard`, written without the call, from an allow on every request (Nest called the factory with the context, got a function, and took it as a yes) into a 500. A `canActivate()` method that returns the body is still a yes; `implements CanActivate` refuses that one at compile time. `nest-guard-registration.test.ts` boots a real Nest app for each form.

The admin API is a record of handlers rather than a router, because Nest owns routing:

```ts
@Controller('admin')
class IamAdminController {
  private h = createIamAdminOperations(engine, {
    // Ask the engine, with no scope, so a suspension or a ban on the admin applies and an org admin is refused.
    // An impersonated session belongs to the target, so refuse it.
    authorize: async (req) =>
      req.user && !req.user.actingAs && (await engine.can(req.user.id, 'manage', { type: 'access-admin', attributes: {} }))
        ? { id: req.user.id }
        : false,
    onAdminMutation: (e) => auditLog.write(e),
  })

  @Get('policies') listPolicies(@Req() req) { return this.h.listPolicies(req) }
  @Get('roles')    listRoles(@Req() req)    { return this.h.listRoles(req) }
  @Put('policies') savePolicy(@Req() req, @Body() body) { return this.h.savePolicy(req, body) }
  @Put('roles')    saveRole(@Req() req, @Body() body)   { return this.h.saveRole(req, body) }

  @Post('subjects/:id/roles')
  assignRole(@Req() req, @Param('id') id: string, @Body() body) { return this.h.assignRole(req, id, body) }

  @Delete('subjects/:id/roles/:roleId')
  revokeRole(@Req() req, @Param('id') id: string, @Param('roleId') roleId: string) {
    return this.h.revokeRole(req, id, roleId)
  }

  @Delete('subjects/:id/roles/:roleId/scopes/:scope')
  revokeScopedRole(@Req() req, @Param('id') id: string, @Param('roleId') roleId: string, @Param('scope') scope: string) {
    return this.h.revokeScopedRole(req, id, roleId, scope)
  }
}
```

`createIamAdminOperations` throws at construction when `authorize` is not a function, so the controller cannot be instantiated unguarded.

### 5.2 `IamAuthorize` and the metadata

```ts
// src/server/nest/index.ts
export const IAM_ACCESS_METADATA_KEY = 'duck-iam:authorize'

// src/server/nest/index.ts
export function IamAuthorize(meta: IamNest.IAuthorizeMeta = { infer: true }): MethodDecorator
```

The decorator writes the metadata **twice**: through `Reflect.defineMetadata(IAM_ACCESS_METADATA_KEY, meta, descriptor.value)` when `reflect-metadata` is loaded, and as an own `__accessMeta` property on the handler function so the guard works without that package.

`IamNest.IAuthorizeMeta` has four optional fields:

| Field | Type | Effect |
| --- | --- | --- |
| `action` | `string?` | The action asked about, when `infer` is not set. Falls back to the one for the HTTP method, as `infer` does. |
| `resource` | `string?` | The resource type asked about, when `infer` is not set. Falls back to `'unknown'`. |
| `scope` | `string?` | Wins over the guard's `getScope`. |
| `infer` | `boolean?` | When `true`, action comes from the HTTP method and resource from the route. |

Reading order in `getHandlerMeta` (`src/server/nest/index.ts`): if `'__accessMeta' in handler`, which walks the prototype chain of the handler function, take that; otherwise consult `Reflect.getMetadata`. A function whose own prototype carries `__accessMeta` is decided by it, and the reflect entry is not read. The walk does not reach a base class: a subclass method that overrides a decorated one is a new function whose prototype is `Function.prototype`, so it carries no metadata and is allowed unless it has its own `@IamAuthorize`. Nest registers a route for such an override only when it repeats the route decorator, so repeat `@IamAuthorize` there too. A handler that carries neither, because a decorator above `@IamAuthorize` wrapped the method in a new function and copied none of its metadata, gets what `@IamAuthorize` gave the method at its place on the controller (`lostMetaOf`); up to 6.0.0 it was read as undecorated and ran unchecked. A wrapper that put a requirement of its own on the new function makes two requirements, which the guard denies (§5.3).

### 5.3 What happens with no metadata — and with unreadable metadata

These are two different answers, and conflating them was a live bypass.

```ts
const { meta, present } = getHandlerMeta(handler, controller)
if (!present) return true            // No @IamAuthorize decorator: allow.
// `refuses` tells onError, then denies, whatever onError answers.
if (meta === undefined) return refuses(new Error('...not readable...; denying.'), request)
```

- **No decorator → the guard returns `true`.** An undecorated controller method is not this package's business. `@Get('health') health()` above is unguarded, and that is by design: the guard is opt-in per handler even when applied globally with `@UseGuards`. This is the case people get wrong. Applying `iamNestAccessGuard` app-wide does **not** protect anything; it protects exactly the handlers carrying `@IamAuthorize`. A handler that loses its decorator in a refactor becomes public with no error, no log, and no failing test unless one is written for that route specifically.
- **`undefined` counts as absent.** That is what an unset reflect key answers, and it is indistinguishable from no decorator.
- **Present but unreadable → deny, whatever `onError` answers.** `null`, `false`, `0`, `''`, a string, a number, an array, `{action: 1}`, `{resource: {}}`, `{scope: 7}`, `{infer: 'true'}` and `{infer: 1}` are all refused, and the engine is never consulted. Previously the guard's `if (!meta) return true` could not tell "no decorator" from "decorator carrying `null`", so a broken decorator opened the route instead of closing it; and a `scope` arriving as a number went straight into `engine.can` as the tenant to answer for. The refusal is reported to `onError` so an operator sees which handler is broken rather than hunting a silent 403 — the message contains `@gentleduck/iam:nest` — but its answer is not taken. Up to 6.0.0 it was, so an `onError` that answers `true`, to let requests through while a store is down, let every request to such a route through, signed-out ones included. `src/server/nest/__tests__/nest-authorize-meta-validation.test.ts` is the whole table.

  The guard refuses the same way, whatever `onError` answers: `duck-iam:authorize` metadata set on the controller class, as `@SetMetadata` sets it, which the guard does not read; a handler with two requirements, its `@IamAuthorize` and metadata a decorator above it set; a decorated handler on a context other than HTTP, such as a microservice, a gateway or GraphQL, where the request is not a request; and a request it refuses on reading, `IAM_VALIDATION_FAILED` for the request, such as a route id it cannot check, from the default reader, `iamResourceIdOf` or the engine.

  Up to 6.0.0 `isAuthorizeMeta` took an array for an object: `[]` read as `{}` and was denied without `onError`, and `Object.assign(['x'], { action, resource })` was checked as that object. It now refuses `Array.isArray` first.
- **One `@IamAuthorize` per handler.** TypeScript applies stacked decorators to the one descriptor, bottom first, and each wrote over the last, so only the top one was checked. The decorator now throws `IAM_SERVER_OPTION_INVALID` (`option: 'meta'`, `reason: 'decorated-twice'`) when the handler already carries metadata as the guard reads it (`rawHandlerMeta`: its `__accessMeta`, else the Reflect entry), at class definition. The Reflect entry counts so that a logging or caching decorator between the two, which wraps the method and copies its Reflect metadata onto the new function, does not hide the first. An override in a subclass is another function and takes its own.

`isAuthorizeMeta` is deliberately permissive about *extra* keys — a caller adding their own annotation is not refused — and strict about the four the guard reads. A near miss of one of the four (`metaNearMiss`: one letter away or two letters side by side swapped, in any case, such as `actions`, `Action` or `actoin`, or `type` and `resourceType` for `resource`) is refused when the guard reads the key it is a near miss of as `undefined`, so the default would apply in its place. Beside a key that is set it changes nothing the guard reads and is kept as the app's own: `{ action: 'read', actsOn: 'owner' }` passes, `{ action: undefined, actsOn: 'approve' }` does not. NOTE: so a slip that overrides a key a spread already set, `{ ...readInvoice, actoin: 'approve' }`, passes and checks `read`; only TypeScript's excess-property check on a literal written in the call catches it. Under `infer: true` the guard reads neither `action` nor `resource`, so a near miss of one of them passes there too (`defaultApplies`). When it is refused, `IamAuthorize` throws `IAM_SERVER_OPTION_INVALID` (`reason: 'unknown-option'`, `option` the key) when the class is defined, and `isAuthorizeMeta` answers no, so the guard goes to `onError`. The check is allocation-free, since the guard runs it per request.

**Unknown option keys.** Every setup, `iamAccessMiddleware`, `iamGuard`, the admin routers, `iamNestAccessGuard`, `createIamAdminOperations`, `withIamAccess`, `createIamNextMiddleware` and each of its rules, calls `iamAssertKnownOptions` (`src/server/generic/known-options.ts`) once, when it is built. A key outside the setup's record (`IamKnownOptions<T>`, checked against the options type by the compiler) throws `IAM_SERVER_OPTION_INVALID` with `reason: 'unknown-option'`, `option` the key, and the nearest known key in `meta.detail`; options that are not an object throw it with `reason: 'not-an-object'`.

**`@IamAuthorize({})` always denies.** Every field is optional, so `{}` is readable; with `infer` unset, `resource` falls back to the literal `'unknown'`, which is the engine's reserved refusal token. Same for `@IamAuthorize({ action: 'read' })` with no `resource`. If you mean "check with the defaults", write `@IamAuthorize()` — the default argument is `{ infer: true }`.

### 5.4 Decision flow

```mermaid
flowchart TD
    A["canActivate(context)"] --> M{"requirement on the controller class,<br/>or two on the handler?"}
    M -->|yes| REF["onError(Error) hears it; deny whatever it answers"]
    M -->|no| B{"handler carries<br/>__accessMeta or reflect entry?"}
    B -->|no / undefined| ALLOW["return true"]
    B -->|yes| T{"context.getType() is 'http'?"}
    T -->|no| REF
    T -->|yes| C{"isAuthorizeMeta(raw)?"}
    C -->|no| REF
    C -->|yes| D["getUserId(request)"]
    D --> E{"iamIsSubjectId?"}
    E -->|no| DENY["throw onUnauthorized(request) — default 401"]
    E -->|yes| F{"meta.infer?"}
    F -->|true| G["action = iamActionForMethod(request.method)<br/>resource = inferResource(request)"]
    F -->|false| H["action = meta.action ?? iamActionForMethod(request.method)<br/>resource = meta.resource ?? 'unknown'"]
    G --> I["scope = meta.scope ?? getScope?.(request)"]
    H --> I
    I --> J["attributes = await getResourceAttributes?.(request, {action, resource, resourceId, scope}) ?? {}"]
    J --> K["engine.can(userId, action, {type, id: getResourceId(request), attributes}, env, scope)"]
    K -.->|throws| ERR["onError(Error), default false<br/>IAM_VALIDATION_FAILED for the request: deny whatever it answers"]
```

`getScope`, `getResourceId` and `getEnvironment` are typed as synchronous too, but each answer is checked with `isThenable` and awaited at once when it is a promise, inside the check's `try`, as on the other adapters. Up to 6.0.0 the engine took the promise for the value, and a rejection went unhandled.

The error builders are awaited before they are thrown: `throw await onUnauthorized(request)` in the guard, and `onForbidden`, `onUnauthorized`, `onError` and `asThrowable` in `createIamAdminOperations`. Up to 6.0.0 one that was `async` in plain JavaScript or through a cast threw its promise, which Nest's filter answers with a 500 whatever it resolves to, and a promise that rejected went unhandled. A builder that fails now throws its own error.

Guard defaults (`src/server/nest/index.ts`): `getUserId` is `req.user?.id ?? req.user?.sub ?? null`; `getEnvironment` is `iamExtractEnvironment(req)` (so `ip` is `undefined` even though express-backed Nest has `req.ip`); `getResourceId` is `resourceIdOf(req.params?.id ?? wildcardOf(req))`, the path a wildcard route matched when the route names no `:id` (§2.7); `onUnauthorized` builds an `Error` with `status`/`statusCode` 401; `onError` returns `false`. For a failure, such as a store that is down, the guard allows on an `onError` answer of `true` alone, awaited (`allowsOnError`); a refusal (§5.3) is denied whatever it answers: Nest lets a request through on any truthy answer, and a hook that only logs often returns one, as winston's `logger.error()` returns the logger.

A missing subject id throws what `onUnauthorized` returns, so a client sees 401 for "not logged in" and Nest's 403 for a denied check, as on the other adapters. `getResourceAttributes` receives the resolved `{ action, resource, resourceId, scope }` because the right attributes depend on which resource and scope the check runs against; values must be `AttributeValue`, and `null` and `undefined` both read as absent.

### 5.5 `inferResource`

`inferResource` (`src/server/nest/index.ts`) has to agree with `iamDefaultResource`, or a policy written against express silently does not apply under Nest. The type is the **first** non-`:param` segment of the route's own path, from Nest's `PATH_METADATA` (the key `'path'`) on the controller class, `context.getClass()`, and on the handler, `context.getHandler()`. The order matters:

1. The path is `request.path` on express, and on `@nestjs/platform-fastify`, whose request has no `path`, `request.url` cut at its `?` or `#` (`requestPath`). If it is ambiguous (`iamPathIsAmbiguous`), return `IAM_UNKNOWN_RESOURCE` — **before** looking at the route. A matched template does not make an ambiguous target safe; it only records which route express picked for it. Express matched `/public/*` for `/public/../admin`, so an earlier version returned a confident `public` while hono and next served `/admin`.
2. Read the controller's and the handler's paths (`ownRouteOf`). Each is a string or a list of them, and Nest registers the handler at every pair, joined as its `RoutePathFactory` joins them: segments of the controller path, then of the handler path. Each pair's type is its first non-`:param` segment: none → `'root'`, a segment with router syntax in it → `IAM_UNKNOWN_RESOURCE` (`ROUTER_SYNTAX`: `*`, `{}`, `()`, `[]`, `?`, `+`, `!`, a `:` past the segment's start, `\` or `%`). Such a segment matches other text than itself: read as text, `@Controller('posts{/:slug}')` was the type `posts{`, which a deny on `posts` does not cover, while Express's middleware checks `/posts/1` as `posts`. When every pair names one type, that is the answer. When they differ, the template decides (`typeByTemplate`): the pairs whose segments end the template's, and their one type. No template, no such pair, or two of different types → `IAM_UNKNOWN_RESOURCE`. A path that is not a string or a non-empty list of strings → `IAM_UNKNOWN_RESOURCE`.
3. A context with no such metadata, which Nest's router never builds (no `getClass`, no `reflect-metadata`, or no `'path'` entry), falls back to the template: `request.route.path` on express and `request.routeOptions.url` on Fastify (`routeTemplate`), and its first non-`:param` segment by the same rule. If neither is a string, as when no route matched, delegate to `iamDefaultResource` of the path outright. Read as express's, a Fastify request had neither, so before 6.0.0 every route there was `root` and no path was ambiguous. The admin routers' audit event takes its `path` from the same two functions.

| Controller path, handler path | Resource |
| --- | --- |
| `posts`, `:id` | `posts` |
| `posts`, `/` | `posts` |
| `orgs`, `:orgId/members/:id` | `orgs` |
| `secrets`, `*` | `secrets` |
| `files`, `*path` | `files` |
| `/`, `*` or `*path` | `unknown` |
| `%61dmin`, `:id` | `unknown` |
| `posts{/:slug}`, `:id` | `unknown` |
| `:id` or `/`, `/` | `root` |

**The global prefix, the URI version and the `RouterModule` path are left out.** The template starts with all three (`globalPrefix + /vN + modulePath + controller + handler`), so read from it, every route under `app.setGlobalPrefix('api')` was the type `api`, with the real type nowhere in the request, and a deny on `admin` never fired; under URI versioning it was `v1`, under `RouterModule` the module's path. Express, mounted with `app.use('/api', ...)`, checked the route's own type. The other side of it: a deny written for the prefix or the module path, such as `admin` under `RouterModule` path `admin`, no longer covers the routes below it, and a catch-all `@Get('*')` that took its type from them is now refused. The changeset and the Nest page say so. The answer is cached per handler and controller class, a `WeakMap` in a `WeakMap`, since a handler a base class declares serves every controller that extends it, so past the first request this step reads two maps and allocates nothing. The pairs that need the template keep its answer per template, up to 32.

Taking the *last* segment (the historical behaviour) authorized `/posts/42` against `42` on any platform with no `request.route`. Returning `'*'` verbatim was worse: `'*'` is the engine's wildcard *pattern* sentinel, so a `@Get('*')` route matched every `resources: ['*']` allow and no targeted deny.

---

## 6. Next.js

Four separate surfaces, because the App Router has four places a check belongs.

### 6.1 Route Handlers — `withIamAccess`

```ts
// app/api/posts/[id]/route.ts
import { withIamAccess } from '@gentleduck/iam/server/next'
import { auth } from '@/auth'

export const DELETE = withIamAccess(
  engine,
  'delete',
  'post',
  async (req, ctx) => {
    const { id } = await ctx.params
    return Response.json({ deleted: id })
  },
  { getUserId: async () => (await auth()).userId },
)
```

`opts.getUserId` is **required** and the constructor throws without it: identity is never derived from request headers, because a header is caller-controlled. The resource id comes from `ctx.params.id` (awaited when it is a thenable, not only when it is this realm's `Promise`: up to 6.0.0 params from another realm or a polyfill was read as the params themselves, and the check ran with no id; the admin handlers read their params the same way). 401 for no user, 403 for a denial, `onError` (default 500) for a throw.

`getScope`, `getResourceId` and `getEnvironment` are typed as synchronous, here and in `createIamNextMiddleware`, but one can be `async` in plain JavaScript or through a cast. Each answer is checked with `isThenable` and awaited at once when it is a promise, as on Express and Hono. Up to 6.0.0 the engine took the promise for the scope, the id or the environment, and a rejection went unhandled, which stops the process.

**`handler(req, ctx)` sits outside the try**, as `await next()` does in hono (§4): `withIamAccess` invokes the route itself, with no framework layer in between, so anything the route throws would otherwise be reported as an evaluation failure. Both spellings are covered — `cross-adapter.test.ts` runs the same assertion against an `async` route and a plain one, because the bug this fixed was visible only in the plain one.

### 6.2 Server Components — `checkIamAccess` and `getIamPermissions`

```ts
const canEdit = await checkIamAccess(engine, session.userId, 'update', 'post', post.id)
const perms   = await getIamPermissions(engine, session.userId, [{ action: 'update', resource: 'post' }])
```

Both take the environment: `checkIamAccessWith(engine, subjectId, action, resource, { resourceId?, scope?, environment?, attributes? }?)` and `getIamPermissions(engine, subjectId, checks, environment?)`. `checkIamAccess(engine, subjectId, action, resource, resourceId?)` keeps its positional tail, `scope?, environment?, attributes?`, as a deprecated overload: attributes moved one place left land in the environment, and a scope in the id, without an error. The named tail is its own function, never an object in the id's place, so `checkIamAccess(…, body.id)` cannot be handed the caller's scope or attributes; the engine refuses an id that is not text. `checkIamAccessWith` checks the tail with `iamAssertKnownOptions` (`CHECK_OPTIONS`). `IamRequest.IEnvironment` types `scope` as `never`, and `refuseScopeInEnvironment` (`src/shared/environment-scope.ts`) throws `IAM_VALIDATION_FAILED` for an environment that holds one, on the settled environment of every server path: the Express and Hono gates on their synchronous and promise paths (`canFolding`, `canOnceSettled`), the Nest guard, `withIamAccess`, `createIamNextMiddleware`, `checkIamAccess`, `checkIamAccessWith`, `getIamPermissions`, `generateIamPermissionMap` and `createIamSubjectCan`. The engine does not refuse one: a condition may read `environment.scope` from an environment that reaches it past the type. A Server Component has no `Request` to derive one from, so build it from `headers()` yourself. Omit it and only `environment.now`, injected by the engine, is available, so a rule keyed on `environment.userAgent`, `environment.ip` or a custom key reads as a non-match — a deny on the environment is inert here while the same policy fires in middleware. `attributes` is the same story for the row; see §2.6.

### 6.3 The proxy — `createIamNextMiddleware`

```ts
// proxy.ts, on the nodejs runtime. Before Next 16, name it middleware.ts, export the function as `middleware`
// and add `runtime: 'nodejs'` to `config`.
import { NextResponse } from 'next/server'
import { iamNormalizePathname } from '@gentleduck/iam/server/generic'
import { createIamNextMiddleware } from '@gentleduck/iam/server/next'

const mw = createIamNextMiddleware(engine, {
  rules: [
    { pattern: '/admin', resource: 'admin' },              // action inferred from the method
    { pattern: /^\/orgs\/[^/]+\/billing/, resource: 'billing' }, // the same, so a POST is checked as create
  ],
  // The org the path names, such as `acme` in `/orgs/acme/billing`, read from the decoded path the rule matched,
  // so `/orgs/%61cme/billing` is checked in `acme`, the org Next serves. It is only a claim: the record the page
  // shows must belong to it, and its own org must be that text exactly (section 2.8).
  getScope: (req) => /^\/orgs\/([^/]+)\/billing(?:\/|$)/.exec(iamNormalizePathname(new URL(req.url).pathname))?.[1],
  getUserId: async (req) => (await getServerSession(req))?.user?.id ?? null,
})

export async function proxy(req: Request) {
  return (await mw(req)) ?? NextResponse.next()
}

export const config = { matcher: ['/admin/:path*', '/orgs/:path*'] }
```

A rule's fixed `action` is used for every method under its pattern. Leave `action` out unless the paths only read. A fixed `scope` is one scope for every org: write the one the grants use, or take it from the path with `getScope` as above. Read the org from the path as the rule saw it: the raw `new URL(req.url).pathname` keeps `%61cme` as it was sent, and a ban held in `acme` does not apply to a check in `%61cme`. `iamNormalizePathname` decodes it once, as the middleware does before it matches a rule, and a path that still holds a `%` after that is refused before `getScope` runs.

A proxy rule never gates a server action. Next runs an action posted to any page whose module imports it in a Server Component, whatever path the post names, so a rule on the billing page does not cover the billing actions. Check inside every action, with `checkIamAccessWith` on the org or the row the action takes (§6.2).

It returns `Response | null` — `null` means "no opinion, carry on". Order inside (`src/server/next/index.ts`):

0. The paths a rule may see, in order: `req.nextUrl.pathname`, the path the client asked for without the `basePath` and the locale; then the URL's own path, so a rule written with the `basePath` or a locale still applies. Where the two match different rules, both run and both must allow: 5.x ran the URL path's rule alone, and a rule that never matched there, such as `/settings` under `basePath: '/app'`, must not loosen it. In 5.x the rules saw only the URL's path, so under `i18n` a `/admin` rule missed `/fr/admin`, and under a `basePath` it missed `/app/admin`, while Next served the `/admin` page for both. With a `basePath` and `i18n` together, Next 16 hands middleware `/fr/app/fr/admin` for `/app/fr/admin` in every locale but the default one, and `nextUrl` reads it as `/app/fr/admin` with no `basePath`. `opts.basePath` takes the `basePath` and the locale off such a path, which nothing else can tell from a page at `/app/fr/admin`. Steps 1 to 3 run on each path. Both are the path before the rewrites in `next.config`, which Next runs after middleware, and before a `NextResponse.rewrite()` of the app's own after the check, so a `/admin` rule does not cover the admin page that a rewrite serves at `/dashboard`, nor the server actions on it, nor a route handler that a rewrite reaches. Give each rewrite source a rule of its own, inside the `matcher`, or check where the code runs: in the page and its actions with `checkIamAccess`, in a route handler with `withIamAccess`. The warning "A rule sees the path before the rewrites" under [Which path a rule sees](https://gentleduck.org/duck-iam/server/next#which-path-a-rule-sees) gives the examples.
1. `iamPathIsAmbiguous(url.pathname)` → `onDenied`. Refused *before* canonicalisation: `/admin/..%2fpublic` keeps its `%2f` through `new URL()`, so a canonicalising middleware resolved the `..`, matched the `/public` rule and allowed, while Next's own router decoded the escape into a path segment and served `/admin`.
2. `path = iamNormalizePathname(url.pathname)` — `//admin` and `/%61dmin` both survive `new URL()` and skip a `/admin` prefix rule while still routing to `/admin`.
3. `path.includes('%')` → `onDenied`. `iamNormalizePathname` decodes exactly once; the residue check that makes that safe lives in `iamDefaultResource`, and this call site has to reproduce it. Without it, `/posts/%252e%252e/admin` was checked as `posts` while routing to `/admin` — or matched no rule at all, and no rule means `return null`, passing the request through with **no authorization call**.
4. `rules.find(...)`. A string `pattern` is a **prefix** (`path.startsWith`), not a substring, and `find` takes the first match. Under substring matching, `/admin/public-report` would match a `/public` rule listed first and be authorized as `public`. A string pattern that ends in `/` also matches the path without it, since Next redirects `/admin/` to `/admin`, beside the first rule that matches that path by prefix or RegExp (`addRulesFor`), and both must allow, as for the routed and URL paths: taking either alone let a lax rule decide for a strict one, a `'/x/'` listed before `'/x'` or a `'/'` listed after `'/admin/'`. Pinned by `src/server/next/__tests__/next-middleware-rule-matching.test.ts`.

   Before any request, `assertRulePatterns` refuses a string pattern that could match no request with `IAM_SERVER_OPTION_INVALID` (`option: 'rules'`): Next matcher syntax or a dynamic segment (`(`, `)`, `{`, `}`, `[`, `]`, or a `:` followed by a letter or `_`, such as `/:id` or `/user-:id`), a `*` glob, no leading `/`, a `?`, `#`, `%` or `\` (the matched path is decoded and has none), or a form `iamNormalizePathname` would change (`//`, `.`, `..`). Up to 6.0.0 such a rule matched nothing, and a request that matches no rule passes unchecked.
5. No rule → `return null`, unauthorized. A rule list is opt-in; a path that merely contains a pattern mid-string (`/notes/admin-draft`) matches nothing and passes through.
6. Otherwise `engine.can(userId, rule.action ?? iamActionForMethod(req.method), { type: rule.resource, id, attributes }, getEnvironment(req), scope)`, where `id` is what `opts.getResourceId` returned, `attributes` what `opts.getResourceAttributes` returned, or `{}`, and `scope` the rule's own, else what `opts.getScope` returned.

Without `getResourceId` the resource carries **no id** here — only `type` (§2.7). `getEnvironment` defaults to `iamExtractEnvironment({ headers, method, url })`; this was the one integration that passed no environment at all, so a rule keyed on `environment.userAgent` was inert exactly where a Next app puts its edge checks.

All three literal responses are hookable: `onUnauthorized` (401), `onDenied` (403, used for both denials *and* the two path refusals), `onError` (500). Each hook goes through `iamHookOr` (`src/shared/hook-answer.ts`), which awaits its answer and gives the default response when that is not an object. The middleware answers `null` to let the request go on, and a hook that answered nothing, as one that only logs does in plain JavaScript or through a cast, did the same. Hono's `respondToAccessResult` and both admin routers use it as well, and a Hono middleware goes on to `next()` only when the check allowed, not when the hook gave nothing.

One platform limit worth knowing: `new Request(url)` resolves dot segments while constructing the URL, so a traversal written on the wire never reaches Next middleware or hono as a traversal — they are handed `/public` and authorize `public`, which is self-consistent and safe, while express, Nest and the generic helper still see the raw target and refuse it. Recorded as a deliberate divergence in `src/server/__tests__/e2e-http-servers.e2e.test.ts`.

### 6.4 Admin Route Handlers — `createIamAdminHandlers`

```ts
// app/api/admin/policies/route.ts
// Return who it is, not `true`: `{ id }` names the caller in the audit event and on the write itself.
const h = createIamAdminHandlers(engine, { authorize: async (req) => ((await isAdminToken(req)) ? { id: 'admin-token' } : false) })
export const GET = h.listPolicies
export const PUT = h.savePolicy

// app/api/admin/subjects/[id]/roles/route.ts
export const POST = h.assignRole

// app/api/admin/subjects/[id]/roles/[roleId]/route.ts
export const DELETE = h.revokeRole

// app/api/admin/subjects/[id]/roles/[roleId]/scopes/[scope]/route.ts
export const DELETE = h.revokeScopedRole
```

Each handler is `(req: Request, ctx: { params: Promise<P> | P }) => Promise<Response>`, so it drops straight into a route file.

---

## 7. The admin request contract

All four adapters expose the same seven operations over the same shapes, and `src/server/__tests__/admin-cross-adapter.test.ts` and `admin-request-validation-parity.test.ts` drive identical requests through all four and require one answer.

### 7.1 Endpoints

| Operation | Express / Hono route | Next handler | Nest operation | Body | Success response |
| --- | --- | --- | --- | --- | --- |
| list policies | `GET /policies` | `h.listPolicies` | `ops.listPolicies(req)` | — | `IPolicy[]` |
| list roles | `GET /roles` | `h.listRoles` | `ops.listRoles(req)` | — | `IRole[]` |
| replace a policy | `PUT /policies` | `h.savePolicy` | `ops.savePolicy(req, body)` | `IPolicy` document | `{ ok: true }` |
| replace a role | `PUT /roles` | `h.saveRole` | `ops.saveRole(req, body)` | `IRole` document | `{ ok: true }` |
| grant a role | `POST /subjects/:id/roles` | `h.assignRole` | `ops.assignRole(req, subjectId, body)` | `{ roleId: string, scope?: string }` | `{ ok: true }` |
| revoke a role in every scope | `DELETE /subjects/:id/roles/:roleId` | `h.revokeRole` | `ops.revokeRole(req, subjectId, roleId)` | — | `{ ok: true }` |
| revoke a role in one scope | `DELETE /subjects/:id/roles/:roleId/scopes/:scope` | `h.revokeScopedRole` | `ops.revokeScopedRole(req, subjectId, roleId, scope)` | — | `{ ok: true }` |

Nest returns the value rather than a `Response`; its controller serializes it.

`engine.admin` has more than this — `getPolicy`, `deletePolicy`, `getRole`, `deleteRole`, `updateAssignmentScope`, `setAttributes`, and the batch methods (`assignRoles`, `revokeRoles`, `moveRoleScopes`) — and **none of them is exposed over HTTP**. A deployment that needs them wires its own handler against the engine.

**`DELETE /subjects/:id/roles/:roleId` revokes the role in every scope.** All four adapters call `engine.admin.revokeRole(subjectId, roleId)` with no third argument, and the adapter contract for an omitted scope is "remove EVERY assignment for this role across all scopes" (`src/adapters/memory/index.ts`, matching redis/drizzle/prisma). To drop one scoped grant, send `DELETE /subjects/:id/roles/:roleId/scopes/:scope`, which calls `engine.admin.revokeRole(subjectId, roleId, scope)` and runs the CSRF check, `authorize` and the audit event as the other writes do. Up to 6.0.0 the router had no such route, and a route of your own that called the engine for it ran none of the three; remove such a route.

### 7.2 Field validation

Every string that arrives from a body or a path parameter goes through one of three shared validators, and the rules are identical across the four adapters.

| Check | Rule | Code in `issues` |
| --- | --- | --- |
| body is a JSON object | not an array, not `null`, not a primitive | `NOT_AN_OBJECT` |
| required field | a string, non-empty | `INVALID_FIELD` |
| required field | not whitespace-only | `BLANK_FIELD` |
| any field | ≤ `IAM_MAX_ADMIN_FIELD_LENGTH` (1024) | `FIELD_TOO_LONG` |
| optional field (`scope`) | absent is fine; explicit `null` is refused | `INVALID_FIELD` |
| `POST /subjects/:id/roles` body | `roleId` and `scope` only; any other field, such as `expiresAt` or `attributes`, is refused, since it would not be stored | `INVALID_FIELD` |
| path parameter | present, non-empty, not blank, ≤ 1024 | `MISSING_PARAM` / `BLANK_PARAM` / `PARAM_TOO_LONG` |
| request body bytes | parse as JSON | `MALFORMED_JSON` |

Three of those encode a real incident:

- **Blank is refused, not trimmed.** All four adapters took `length === 0` as the emptiness test, so `{"roleId": "   "}` wrote a real grant to a role nobody can name — not `""`, so nothing downstream refused it, and it renders as nothing at all in an admin UI. Trimming instead would be worse: the caller would get back a grant on an id they did not send.
- **1024 is the engine's own cap** (`assertNonEmptyStringParam`). Hono used to cap `roleId` and `scope` at 128 inline while express, next and nest applied no cap and let the engine's 1024 decide, so the same 200-char request was a 400 on one adapter and a 500 on two. Nothing the engine would accept is now refused at the edge.
- **`scope: null` is a 400; an absent `scope` is "unscoped".** Reading `null` as absent made express the one adapter that turned a client's `null` into a global role assignment — hono answered 400, next and nest passed it to the engine, which refuses it by name. A client written against hono that spells "unset" as `null` would widen every grant it makes the day the deployment moves. The refusal message carries the fix verbatim: *omit the field entirely to mean "unset"*, and that hint reaches the client in `issues` because the message alone goes to `onError`, which a client never sees.

`iamReadJsonBody` (`src/server/generic/index.ts`) is called by hono and next only — they are the two adapters that parse the body themselves, *inside* the audited handler, so a truncated upload or a form post carrying `Content-Type: application/json` raised a `SyntaxError` out of the handler, landed in the generic catch, and answered 500. Express and nest never saw it because their hosts parse the body first. The parser's own message is deliberately not repeated — it quotes the offending bytes, which is caller-controlled content on its way into an operator's log.

### 7.3 The gate, in order

```mermaid
flowchart TD
    REQ["admin request"] --> CSRF{"csrfCheck(req)"}
    CSRF -->|anything but true, or threw| F403["403 Forbidden (CSRF check failed)<br/>authorize never runs<br/>no audit event"]
    CSRF -->|true, or csrfCheck:false| AUTHZ["await authorize(req)"]
    AUTHZ -->|threw| PERR["phase:error → onError → 500<br/>no audit event"]
    AUTHZ -->|answered| NAME{"iamIsNameableActor?"}
    NAME -->|yes| OKA["actor = the value"]
    NAME -->|no, but true| OKU["actor = undefined<br/>one-time console.warn"]
    NAME -->|no, anything else| U401["phase:unauthorized → onUnauthorized → 401<br/>no audit event"]
    OKA --> KIND{"read or mutation?"}
    OKU --> KIND
    KIND -->|GET| READ["handler; no audit event"]
    KIND -->|PUT/POST/DELETE| MUT["iamWithAdminAudit(ctx, handler)<br/>event always fires in finally"]
    MUT -->|resolved, status < 400| S200["2xx; success: true"]
    MUT -->|returned status >= 400| SREF["that status; success:false, error 'HTTP n'"]
    MUT -->|threw IamError IAM_VALIDATION_FAILED| S400["400 Invalid <kind> + issues<br/>success: false"]
    MUT -->|threw anything else| S500["onError → 500 Internal server error<br/>success: false"]
```

**CSRF is on by default and applies to reads.** `iamDefaultCsrfCheck` (`src/server/generic/index.ts`) refuses a browser request from another origin. `Sec-Fetch-Site` must be `same-origin` or `none`, so a sibling subdomain's `same-site` is refused. A browser that sends no `Sec-Fetch-Site` must send an `Origin` whose host is `Host`, the first `X-Forwarded-Host`, or the request URL's host; `Origin: null` is refused. A `POST`, `PUT` or `PATCH`, and a request whose method cannot be read, must carry `application/json`: an HTML form or `navigator.sendBeacon` reaches another site with no CORS preflight, but never as JSON. A `+json` type is refused, since Express's and Nest's body parser reads `application/json` alone. A `DELETE`, or any other method but `GET`, `HEAD` and `OPTIONS`, that carries neither `Sec-Fetch-Site` nor `Origin` must say `Content-Type: application/json` too: a method override, such as Hono's `methodOverride` in query mode, replays a no-cors `HEAD` from a page as a `DELETE`, and a `HEAD` carries no `Origin`. No page can send `application/json` without a preflight, and the package's own HTTP adapter sends it. Both headers are set by the user agent and cannot be forged by page script, which is what makes them worth reading; a request with neither is a non-browser caller (curl, server-to-server), and bearer tokens or mTLS decide that case. 5.x let `same-site` through, and a write with no `Sec-Fetch-Site` whatever its `Origin`, so a page on a sibling subdomain, or an old browser, could post a form as the signed-in admin. The lookup is case-insensitive across three shapes — a fetch `Headers` (via `.get`), an express/nest `Record` (own keys only, compared lowercased, first string of an array value), and a hono context (`c.req.header`). Matching only the lowercase spelling let a cross-site request through whenever the runtime preserved the wire casing.

**Only `false` turns it off.** `iamResolveCsrfCheck(csrfCheck, { framework, fn })` takes a function as the check, `false` as off, and `undefined` or `true` as the default; anything else throws `IAM_SERVER_OPTION_INVALID` (`option: 'csrfCheck'`, `reason: 'not-a-function'`) when the router is built. Up to 6.0.0 it passed `''`, `0` or `NaN` through, and `iamRunAdminAuthz` ran the check only when it was truthy, so those turned it off with no notice; `true` was called as a function, threw, and refused every request. `iamRunAdminAuthz` now skips the check only for `null` (or `undefined`), and refuses as CSRF for any other value that is no function.

**Next's `authorize` sees the target.** Next calls a handler with `(req, ctx)`, and decodes `ctx.params` (`%72oot` is `root`) while `req.url` stays encoded. `createIamAdminHandlers` settles the params first (`settledParams`), then calls `authorize(req, { operation, params })` with a frozen copy, so a gate keyed on the target reads what the write acts on, and changing the copy changes nothing. A write that reads a body (`savePolicy`, `saveRole`, `assignRole`) reads it from `req.clone()`, taken before `authorize`, so a gate that reads `req.json()` leaves the body for it. Express, Hono and Nest need neither: their gates run inside the matched route, with decoded params and a parsed or cached body.

`csrfCheck: false` disables the phase; a function replaces it and may be async. For an admin UI on another origin, allow that origin as well as the default: `(req) => iamDefaultCsrfCheck(req) || ADMIN_ORIGINS.has(origin)`. A predicate that **throws** or rejects is `forbidden`, not a 500: a predicate that cannot answer has not said yes, and `authorize` is never called. So is any answer but `true`. Up to 6.0.0 any truthy one passed, so `'yes'`, `{ valid: false }`, a `Response` or `iamDefaultCsrfCheck` returned uncalled let another site's request through to `authorize`; the first such answer now logs a one-time `console.warn`. Reads run the same phase as mutations — nest was the only adapter CSRF-checking reads, and the four now agree rather than three changing to match the looser one.

On first admin-router construction with no `csrfCheck` supplied, one `console.info` fires per process saying what the default refuses. Passing any `csrfCheck` — including `false` — suppresses it.

**The actor.** `authorize` may return an `IamAdminActor` (an object that says who acts, such as `{ id }`, or with `allowStringActor: true` a subject id as a string), `true`, or `false`. An actor and `true` authorize, but only the actor is recorded as `event.actor`: `true` records `actor: undefined`, plus a one-time `console.warn` telling the operator to return the actor itself. An audit trail that names `true` as the person who changed a policy cannot attribute the mutation to anybody, and attribution is the whole reason the event exists.

**Only `true` or an answer that says who acts says yes.** Everything else refuses with 401: `false`, `0`, `''`, `null`, `undefined` and `NaN`, and, after 6.0.0, every truthy value that does not say who acts. The rule is an allowlist (`refusedActor` in `src/server/generic/index.ts`). With `getMutationActor` set, an object is admitted only when it names someone in it, plain objects included, so it runs at the gate on reads too and once more before a write. Without it, only a plain object, one whose prototype is a realm's `Object.prototype` or `null`, with an own `id`, `sub` or `userId` that names someone (`actorIdOf`; the first present and not `null` decides, and own fields only, so a polluted `Object.prototype.id` admits nothing). A string is admitted only with `allowStringActor: true`, since `'denied'`, a role id and a claim sent as text cannot be told from a subject id. A name must be a non-blank string or a finite number judged as its text, and text that reads as a claim (`CLAIM_TOKENS`: `'true'`, `'false'`, `'yes'`, `'no'`, `'on'`, `'off'`, `'null'`, `'undefined'`, `'NaN'` and `'0'`, trimmed, in any case) is refused everywhere; `'1'` is kept, as the first row's id. Whatever its fields, `answerShape` refuses an array; an `Error`, by `instanceof` or by its `Object.prototype.toString` tag, so one from another realm too, which covers a returned Nest `UnauthorizedException`; a boxed primitive (`new Boolean(false)` and the like, by tag); and an object with an `allowed`, `ok`, `success` or `decision` field that is not `undefined`, read through the prototype, which covers a decision, a fetch `Response` whatever its status, a `{ ok: false }` result and an `explain()` result. No store row takes part: an earlier draft refused a string that matched a role id, which let anyone who can save a role lock an admin out. The cost is that an answer that named the caller another way is refused: a bare subject id needs `allowStringActor: true` or `{ id }`, a user entity of a class or an object whose id sits in another field needs `getMutationActor`. Up to 6.0.0 any truthy answer authorized, and a development-mode engine's `check()` answers an `IDecision`, so `authorize: (req) => engine.check(...)` let every caller in, a deny included (see [core-engine.md](./core-engine.md)). The first truthy refusal logs a one-time `console.warn` naming the shape and the fix: return `{ id }`, `engine.can(...)`, which is a boolean in both modes, or the decision's `.allowed`. `src/server/__tests__/admin-cross-adapter.test.ts` puts each refused answer to all four routers.

### 7.4 Status codes

This is the table the whole section exists for. Express, hono and next write these responses. **Nest throws instead**, and the error has `status`, `statusCode` and a boolean `expose`, the shape of an `http-errors` error. Nest's base filter reads `statusCode` alone up to Nest 11 and all three from Nest 12; it answers an error without them with a 500. `adapter-failure-mode-parity.test.ts` puts each thrown error to Nest's own filter.

| Situation | Status | Body (express / hono / next) | Nest | Audit event |
| --- | --- | --- | --- | --- |
| CSRF predicate returns anything but `true` | **403** | `{error:'Forbidden (CSRF check failed)'}` | throws, `statusCode: 403` (`onForbidden`) | none |
| CSRF predicate throws | **403** | same | same | none |
| `authorize` returns anything but `true` or an actor | **401** | `{error:'Unauthorized'}` (`onUnauthorized`) | throws, `statusCode: 401` (`onUnauthorized`) | none |
| `authorize` throws | **500** | `{error:'Internal server error'}` (`onError`) | throws, `statusCode: 500`, original as `cause` | none |
| body is not valid JSON | **400** | `{error:'Invalid request', issues:['MALFORMED_JSON']}` — hono and next only | n/a (host parses) | fires, `success:false` |
| body/param fails an edge validator | **400** | `{error:'Invalid request', issues:[...]}` | throws, `statusCode: 400`, `issues` attached | fires, `success:false` |
| policy/role document fails the engine validator | **400** | `{error:'Invalid policy'}` / `{error:'Invalid role'}` + `issues` | throws, `statusCode: 400`, `issues` attached | fires, `success:false` |
| a write the store refuses with an `IamError` whose code the registry files under a 4xx (`IAM_ROLE_NOT_FOUND`, `IAM_SCOPE_INVALID`, `IAM_ASSIGN_GRANT_HELD`, ...) | that **4xx** | `{error:'Not found', code:'IAM_ROLE_NOT_FOUND'}`, `'Bad request'` for a 400, `'Conflict'` for a 409 | throws, `statusCode` the 4xx, message `Not found: IAM_ROLE_NOT_FOUND`, `code` attached | fires, `success:false` |
| engine or adapter fault | **500** | `{error:'Internal server error'}` (`onError`) | throws, `statusCode: 500`, original as `cause` | fires, `success:false` |
| success | **200** | the list, or `{ok:true}` | returns the value | fires on mutations only, `success:true` |

`` `Invalid ${err.meta.kind}` `` — `kind` is `'policy'`, `'role'`, `'rule'` or `'request'`, from `IamError`'s `IAM_VALIDATION_FAILED` meta (`core/errors/errors.codes.ts`). `issues` is the validator's own formatted strings; they describe the caller's own document and are safe to return, unlike an internal error message.

**The one 404 in `src/server/` is a grant of a role the store does not hold** (`IAM_ROLE_NOT_FOUND`, answered by `iamAdminClientErrorOf` in `server/generic/admin-client-error.ts`). Any other 404 on an admin path comes from the host's routing table. `GET /policies` on an empty store is `200 []`; a `revokeRole` for an assignment that does not exist is `200 {ok:true}` (the adapters treat revoke as idempotent).

Two things the table encodes that took a while to get right:

- **A malformed document is the caller's mistake.** `savePolicy`/`saveRole` validate before they write and used to signal rejection with a bare `Error`, which every generic catch routes to `onError` → 500. The write was refused correctly either way, so this was never a way past validation — but 500 tells a client to retry a request that can never succeed, and hides a client bug behind an apparent outage. `hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')` matches by property rather than `instanceof IamError`, because a package duplicated in a dependency tree produces two distinct classes and `instanceof` answers `false` for the copy that did not throw.
- **A 4xx code the store raises on a write is the caller's mistake too.** Up to 6.0.0 only `IAM_VALIDATION_FAILED` was, so a grant of a role the store does not hold, or with the scope `*`, answered 500. `iamAdminClientErrorOf` takes the status from the registry by the error's code, never from the error's own `status`, so an error that only claims a 404 stays a 500, and answers the code and a status text, never the message or `meta`. It runs on the write routes only: a read takes nothing from the caller, so a 4xx code there is the store's fault and stays a 500 through `onError`. Such an error no longer reaches `onError`, as a validation failure never did; the audit event still records it.
- **Nest no longer re-throws the original.** It used to, for mutations and then still for the two reads, so a failure arrived at the host with no status at all, and an engine error's message rode out intact — `includeErrorMessage: false` governs only the *audit* string, so a driver error reading `DB password=hunter2` reached the host's filter with the flag off. `onError` now defaults to a fixed `'Internal server error'` with the original attached as `cause`, which is what express, hono and next have always answered. Returning the original from a custom `onError` is then a deliberate choice.

### 7.5 The audit hook

```ts
// src/server/generic/index.ts
namespace IamAdminAudit {
  type Action = 'create' | 'update' | 'delete' | 'replace'
  type Target = 'policy' | 'role' | 'role-assignment'
  interface IEvent {
    actor?: unknown; action: Action; target: Target; targetId?: string
    ts: number; method: string; path: string; success: boolean; error?: string
  }
  type Hook = (event: IEvent) => void | Promise<void>
}
```

| Endpoint | `action` | `target` | `targetId` |
| --- | --- | --- | --- |
| `PUT /policies` | `replace` | `policy` | the document's `id`, via `iamAuditIdOf` |
| `PUT /roles` | `replace` | `role` | the document's `id`, via `iamAuditIdOf` |
| `POST /subjects/:id/roles` | `create` | `role-assignment` | the `:id` path param |
| `DELETE /subjects/:id/roles/:roleId` | `delete` | `role-assignment` | the `:id` path param |
| `DELETE /subjects/:id/roles/:roleId/scopes/:scope` | `delete` | `role-assignment` | the `:id` path param |
| any `GET` | — | — | no event at all |

`targetId` is declared `string | undefined`, and on the two `PUT` routes it is
read from a body the caller controls. All four adapters therefore route that
read through `iamAuditIdOf` (`src/server/generic/index.ts`), which returns
the `id` only when the body is a non-null object and `id` is a non-empty string,
and `undefined` otherwise. This matters because the event fires from a `finally`
and lands whether or not the document validated: a body that never became a
policy still chooses what reaches the operator's sink, so `42`, `null` and an
object all record `targetId: undefined` rather than themselves. Pinned by
`src/server/generic/__tests__/admin-audit-target-id.test.ts`.

The hook is called **inline** and the promise it returns is **not awaited**. Work behind real I/O — a timer, a socket write — does not delay the response; synchronous work does, and so does anything after an `await` on an already-settled value, because that resumes in the same microtask before the response is returned. Measured: a 150 ms busy loop delays the response by 150 ms whether it runs before or after `await Promise.resolve()`, while the same loop behind `setTimeout(0)` delays it by 0 ms. A throw is caught, one-line-logged via `console.error`, and never alters the response. It fires from `iamWithAdminAudit`'s `finally`, so it lands whether the handler resolved or threw. Pinned by `src/server/generic/__tests__/admin-shared.test.ts`.

Hardening options, shared by all four adapters via `IamAdminAudit.IOptions`:

| Option | Default | Effect |
| --- | --- | --- |
| `redactPath` | none | Rewrites `event.path` **before** the hook sees it. A throwing redactor is treated as a hook error and the hook is not called. One that answers a promise, as an `async` one does in plain JavaScript or through a cast, is awaited before the hook runs, and a rejection counts as a throw; up to 6.0.0 the hook got the promise for the path, and a rejection went unhandled. |
| `onAuditHookError` | `console.error` | Receives `(err, event)` for a sync throw or an async rejection from the hook. If the sink itself throws or rejects, one last-resort `console.error`, then stop. Up to 6.0.0 an async sink's rejection went unhandled, which stops the process under Node's default rule. |
| `includeErrorMessage` | `false` | Write `err.message` into `event.error` instead of the class name. |
| `csrfCheck` | `iamDefaultCsrfCheck` | See §7.3. |

`event.error` defaults to the **class name** (`'TypeError'`, `'IamError'`) because downstream DB-driver errors carry credentials, query fragments and SQL inside their message; `iamErrorToAuditString` handles non-`Error` throws too: by default a thrown string, number or object is recorded as its bare `typeof` (`'string'`, `'number'`, `'object'`), and under `includeErrorMessage: true` it is tagged `<non-Error string> …` and capped at 256 chars so a thrown secret is not exfiltrated whole. `includeErrorMessage` governs the audit string only — it never changes what the caller receives.

Two path facts:

- `event.path` carries the request URL with route parameters already expanded (`/admin/policies/policy-123/tenant-acme`), so tenant ids, subject ids and role ids flow into audit sinks unredacted unless `redactPath` is supplied. Express uses `req.path ?? req.url`, hono `c.req.path`, next `new URL(req.url).pathname`.
- **Nest is different**: it uses `req.route?.path ?? req.path ?? ''`, so under express-backed Nest the event carries the *route template* (`/admin/subjects/:id/roles`) rather than the expanded path. Redaction is effectively free there and `redactPath` will be operating on a template.

A refused handler is never recorded as a success. `refusalStatus` duck-types a numeric `status >= 400` on the handler's return value — hono's context, next's `Response` and a test double are three classes across three realms, so `instanceof Response` would not do — and records `success: false` with `error: 'HTTP <n>'`. Before that, hono's inline `c.json({error}, 400)` refusals were written into the trail as successful mutations, which is worse than omitting them: it invents grants that were never made.

### 7.6 Who the write is recorded as

There are two records of one admin write and they are not the same record. The router's own hook (§7.5) receives `actor` as whatever `authorize` returned. The engine's `onMutation` and the adapter's `created_by` / `updated_by` receive `IActorOptions.actor`, which is a **string**.

The routers bridge the two:

| `authorize` returns | Router audit event | `engine.admin` / `created_by` |
| --- | --- | --- |
| `{ id: 'alice' }` | the object | `'alice'` |
| `{ sub: 'alice' }` | the object | `'alice'` |
| `{ email: 'a@b.c', uid: 'alice' }` + `getMutationActor: (a) => a.uid` | the object | `'alice'` |
| `'alice'` with `allowStringActor: true` | `'alice'` | `'alice'` |
| `'alice'` without it | refused, 401 | nothing |
| `true` | `undefined` | nothing |

`getMutationActor` exists because the engine's actor is a string. Without it a plain object is named by the `id`, `sub` or `userId` that let it through the gate, which is no guess, since the gate read that field; any other field needs `getMutationActor`. A value it returns that names no one — a blank string, a non-string — is discarded rather than written (`iamAdminActorOptions`, `src/server/generic/index.ts`), and at the gate refuses an object answer. The routers go through `iamSettledAdminActorOptions` (`src/server/generic/admin-actor.ts`, not exported), which awaits an answer that is a promise first: up to 6.0.0 an `async` `getMutationActor`, from plain JavaScript or a cast, named no one, so every write was recorded as nobody's, and a rejection went unhandled. It runs inside the audited handler, so one that throws or rejects refuses the write, audited with `success: false`. All four routers are pinned together by `src/server/__tests__/admin-actor-parity.test.ts`, and every engine-side write, `admin.import` included, by `src/core/engine/__tests__/admin-actor-provenance.test.ts`.

Rate limiting is out of scope. Compose it at the mount point: `express-rate-limit` before the router, a hono middleware before the sub-app, `@nestjs/throttler` on the controller, or a `middleware.ts` check on `/api/admin/`.

---

## 8. Logging and reporting

The server integrations write to the console at the sites below: in `src/server/`, and in the two shared modules they use, `src/shared/hook-answer.ts` and `src/shared/guard-check.ts`. None of them prints a request path, a tenant id, or a caller-supplied string of its own. The hook-failure sites print the error the app's own hook threw, and `iamNoticeResourceKeys` prints the name of a key the app's own `getResource` answered:

| Site | Level | Frequency |
| --- | --- | --- |
| `iamNoticeCsrfDefaultIfNeeded` (generic) | `console.info` | Once per process, only when no `csrfCheck` was passed. Says what the default CSRF check refuses. |
| `noticeUnnameableActor` (generic) | `console.warn` | Once per process, when `authorize` first returns `true`, which names nobody. Prints the *shape* (`a boolean`), never the value. |
| `noticeRefusedAnswer` (generic) | `console.warn` | Once per process, when `authorize` first returns a truthy value that is neither `true` nor an actor, and is refused. Prints the shape (`a number`, `a blank string`, `an Error`, `an object with an \`ok\` field, such as a fetch Response`, and so on) and the fix, never the value. |
| `noticeCsrfAnswer` (generic) | `console.warn` | Once per process, when `csrfCheck` first answers a truthy value that is not `true`, and the request is refused with 403. Prints the shape (`a function, such as \`iamDefaultCsrfCheck\` returned uncalled`, `an object`, `a string`) and the fix, never the value. |
| `reportAuditHookError` (generic) | `console.error` | Per hook failure, and only when no `onAuditHookError` is configured. Prints the tag plus `err.message`. |
| `logHookFailure` (express) | `console.error` | Per failure of an `onError`, of a hook that had already answered, or of an `onDenied` or `onUnauthorized` whose error goes to the default `onError`, and per throw or rejection of a dropped file method's or `render`'s callback: the errors no hook of the app's is left to handle. Prints the tag, the hook's option name and the error the app's hook threw. |
| `dropLateAnswers` (express) | `console.warn` | Once per response, when a hook answers after the gate answered for it. Prints the tag, the method dropped and the hook's option name. |
| `endedOrCutOff` (express) | `console.warn` | Per response, when `onError` left a response that had started unfinished and it was cut off. Prints the tag and the hook's option name. |
| `answeredAlready` (express) | `console.warn` | Once per process for each place, when code of the app's own answered the request before a gate ended its check, or before or while the admin router ran a write. |
| `answeredAlready` (nest) | `console.warn` | Once per process for the guard and once for the admin operations, when the request was answered through `req.res` before the check or the operation ended. |
| `logHookFailure` (`hook-answer.ts`, hono and next) | `console.error` | Per failure of an `onError`, answered with the default 500 (`iamErrorHookOr`), and of an `onDenied` or `onUnauthorized` whose error goes to the default `onError` (`iamRefusalHookOr`). Prints the tag, what failed and the error the app's hook threw. `iamHookOr` itself logs nothing. |
| `iamNoticeNestedAttributes` (`guard-check.ts`) | `console.warn` | Once per process for each guard or middleware, when `getResourceAttributes` answers the attributes nested under `attributes`, where no rule reads them. |
| `iamNoticeResourceKeys` (`guard-check.ts`, express and hono middleware) | `console.warn` | Once per process for each middleware, when a `getResource` of the app's own answers a key beside `type`, `id` and `attributes`, which the engine does not read. |

The four admin notices are per-process latches (`_CSRF_DEFAULT_NOTICED`, `_ACTOR_NOTICED`, `_ANSWER_REFUSED_NOTICED`, `_CSRF_ANSWER_NOTICED`) shared by all four adapters, since they all import the same module — mounting an express router and a hono router in one process still yields one notice each.

Keeping tenant ids out of the invalidator's log lines is done in `src/invalidators/redis`, not here; see [`operations.md`](./operations.md). The equivalent exposure in this area is `event.path`, and it is handled by handing the value to the operator's own hook rather than by logging it — with `redactPath` as the knob. If your audit sink lives outside your trust boundary, supply one.

---

## 9. Cross-adapter invariants

`src/server/__tests__/cross-adapter.test.ts` drives one hostile-request table through every integration against a recording engine and compares the derived tuples; `e2e-http-servers.e2e.test.ts` does it again over real listeners driven from a raw socket, because `fetch()` canonicalises a request-target before it leaves the process. What they hold:

| Invariant | Where it is enforced |
| --- | --- |
| Express, hono and Nest derive the identical `(action, resourceType)` for the same method and path, read below where the gate is mounted: Express's `app.use('/api')`, hono's `/api/*` mount point, and Nest's global prefix, version and module path. A gate on a route of its own reads below the base path of its app, as Express's `app.get('/files/*splat', mw, h)` does: hono's `app.get('/files/*', mw, h)` and `app.all('/files/*', mw, h)` alike. The hono shapes §4 lists break this, on the requests they reach: a guard in front of `app.all('/api/*', proxy)` reads as a route of its own, `app.all('/files/*', mw, h)` reads as a mount point on a request a later route below it matches, and a later literal segment where the mount point has a `:param` decides nothing. | `iamActionForMethod` + `iamDefaultResource` / `routedResource` and `startOf` (hono) / `inferResource` |
| Next middleware refuses exactly what the others call `unknown`. | the ambiguity + residue checks in `createIamNextMiddleware` |
| All five pass a defined `environment` object to `engine.can`. | every adapter's `getEnvironment` default |
| None of the five populates `environment.ip` without an opt-in. | `iamExtractEnvironment` |
| A throwing or rejecting `getUserId` reaches the adapter's own `onError`, never the framework boundary. | `iamRunAccessCheck`, and the guard's own `try` in nest |
| A throwing *route* reaches the framework, never the adapter's `onError`. | `next()` in express and hono and `handler()` in next, all outside the check |
| No blank or non-string subject id reaches the engine. | `iamIsSubjectId` at all seven entry points |
| The handler that runs is the one the check was made about. | the path refusals; asserted per-integration over real HTTP |
| An engine throw denies rather than falling through, and does not leak the message. | fixed 500 bodies + `onError` defaults |

**What checking the extractors' answers costs.** Every adapter checks each extractor's answer with `isThenable` before it uses one (§3 to §6). An allowed check whose extractors answer synchronously settles in as many microtasks as in 6.0.0, on every gate. With a real engine it allocates a few bytes more. Bytes per allowed check over 6.0.0, on Node 25.8, with each gate alone in its own process, the median of three runs, each the last of five rounds of 20,000 checks:

| Gate | With a stub `engine.can` | With a real engine |
| --- | --- | --- |
| Express `iamAccessMiddleware` | +73 | +9 |
| Express `iamGuard` | +72 | +9 |
| Hono `iamAccessMiddleware`, Hono 4 and Hono 5 | none | none |
| Hono `iamGuard`, Hono 4 and Hono 5 | none | none |
| Next `withIamAccess` | +115 | +9 |
| Next `createIamNextMiddleware` | +14 | +21 |
| Nest guard, resource named | +72 | +8 |
| Nest guard, resource inferred | +8 | +8 |

With a real engine every gate is within 21 bytes of 6.0.0. The stub's `can` is small enough for V8 to inline, and 6.0.0's shorter code then lets V8 remove objects that the checked code keeps, which Next's `withIamAccess` shows most. The checks themselves allocate little: with V8's inlining turned off, every gate is within 16 bytes of 6.0.0 with either engine, the slots the extra locals take in an async gate's frame. `isThenable` (`src/shared/hook-answer.ts`) reads `then` as a property. Read through `Reflect.get`, it cost Express's `iamGuard` 226 more bytes an allowed check, and Hono's `iamGuard` 216, with a real engine and the gate alone in its process; a run of every gate in one process did not show it. In the Express and Hono middleware the step that runs once a promise answer settles is a module-level function, `canOnceSettled` in `src/shared/hook-answer.ts`, and every guard keeps one local per answer: written inside the check callback, that step made V8 allocate a context on every check, the synchronous ones too. Only leaving an answer unchecked wins the rest back, and an unchecked promise is the unhandled rejection this release fixes.

---

## 10. What not to do

- **Do not mount `iamNestAccessGuard` and assume it guards.** It allows every handler that carries no `@IamAuthorize`. Protection is per-handler and opt-in; a decorator lost in a refactor is a public route with no signal.
- **Do not write `@IamAuthorize({ action: 'x' })` without a `resource`.** The resource falls back to `'unknown'`, the reserved refusal token, and the route is dead-denied. Use `@IamAuthorize()` for the inferring default.
- **Do not write a condition on `environment.ip` (or any custom environment key) without wiring `getEnvironment`.** It reads as a non-match, not an error. That is an allow on a rule you wrote to deny.
- **Do not enable `trustProxy` / `trustCloudflareHeaders` unless something in front of the app overwrites those headers on every request.** Otherwise a client sets its own `environment.ip` and satisfies an IP-conditioned grant with one header.
- **Do not return `true` from an admin `authorize` if you want an audit trail.** It authorizes and records nobody. Return the actor.
- **Do not return `engine.check(...)` from an admin `authorize`.** In development mode it answers a decision object, which refuses every caller after 6.0.0 and let every caller in up to it. Return `{ id }` when `engine.can(...)` allows, and `false` otherwise. A bare subject id is refused with 401 unless `allowStringActor` is `true`.
- **Do not treat `DELETE /subjects/:id/roles/:roleId` as scoped.** It revokes the role in every scope. Send `DELETE /subjects/:id/roles/:roleId/scopes/:scope` to drop one scope's grant.
- **Do not read identity from a header.** `withIamAccess` throws at construction without `getUserId`; hono's default reads only `c.set('userId')`; express reads `req.user.id`. All three are deliberate.
- **Do not call `next()` from an express `onError`.** It is no longer offered, and the reason is that resuming a request whose decision could not be computed is a fail-open.
- **Do not read every 404 on an admin path as the router's.** The router answers 404 only for a grant of a role the store does not hold (`IAM_ROLE_NOT_FOUND`). A store's other 4xx codes keep their registry status, such as 400 `IAM_SCOPE_INVALID` or 409 for a conflict. Any other 404 comes from the host's routing.
