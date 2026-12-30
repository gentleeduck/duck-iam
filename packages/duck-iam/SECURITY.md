# Security Policy

## Supported Versions

Security fixes land on the latest minor release of `@gentleduck/iam`. Older
minors get no backport, so a fix is a reason to upgrade.

| Version        | Supported |
| -------------- | --------- |
| latest minor   | Yes       |
| anything older | No        |

Published advisories, with the range each one affects, are on the
[Security tab](https://github.com/gentleeduck/duck-iam/security/advisories).

## Reporting a Vulnerability

`@gentleduck/iam` is an authorization engine. Vulnerabilities in an
authorization library can result in privilege escalation, data exposure,
or bypassed access controls in any application using it.

> [!WARNING]
> Do not disclose security issues publicly.
> Do not open a GitHub issue, PR, or discussion describing a vulnerability.

If you discover a vulnerability in `@gentleduck/iam`:

1. Report it privately through
   [GitHub](https://github.com/gentleeduck/duck-iam/security/advisories/new)
   (the Security tab, "Report a vulnerability"), or by emailing
   security@gentleduck.org. GitHub is faster: the report becomes the advisory
   that credits you.
2. Include:
   - A description of the vulnerability.
   - Steps to reproduce, ideally with a minimal repro.
   - The affected version(s).
   - Any known impact.
   - Suggested fix, if you have one.
3. We will confirm receipt within 48 hours.

## Responsible Disclosure

We ask security researchers to give us 90 days to address issues before
public disclosure. We will credit you in the advisory and the release notes
unless you prefer to remain anonymous.

## Scope

In scope:

- The core evaluation engine.
- All shipped adapters: Memory, File, Prisma, Drizzle, Redis, HTTP.
- All shipped server middleware: Express, NestJS, Hono, Next.js, generic.
- All shipped client integrations: React, Vue, Vanilla.
- The condition operators and dollar-path resolution.
- The `explain()` trace builder.

Out of scope:

- Vulnerabilities in third-party dependencies (please report upstream first).
- Issues that require an attacker to already control the policy store or
  role definitions (those are by-design trusted inputs). That includes a
  tenant your app lets save policies or roles: see "Adapter trust".
- Social-engineering or physical attacks against contributors.

## What We Care About Most

- Authorization bypasses: a request that should be denied returning allow.
- Privilege escalation: a user gaining permissions they were not granted.
- Dollar-path injection: malformed `$path` references leaking data across
  the request boundary.
- Prototype pollution: condition field paths reaching `__proto__`,
  `constructor`, or `prototype`.
- ReDoS: regex patterns in the `matches` operator causing pathological
  backtracking.
- Cache poisoning: a stale or attacker-controlled value persisting in the
  LRU cache after invalidation should have run.
- Multi-tenant scope leaks: a permission granted in one scope leaking into
  another scope.

## Deployment Hardening Guide

`@gentleduck/iam` is the authorization engine. Authentication, identity
sourcing, CSRF protection, and multi-tenant isolation are the operator's
responsibility.

### Identity sourcing

`iamAccessMiddleware` / `iamGuard` / `iamNestAccessGuard` / `withIamAccess`
derive a `subjectId` from a `getUserId(req)` callback. Always derive identity from a server-verified
source: a cookie session, a JWT verified by upstream middleware, an mTLS
client certificate, or a session token your auth layer already validated.

```ts
// Cookie session verified by app middleware
app.use(sessionMiddleware)
const guard = iamAccessMiddleware(engine, {
  getUserId: (req) => req.session?.userId ?? null,
})

// JWT verified by app middleware
app.use(jwtMiddleware)
const guard = iamAccessMiddleware(engine, {
  getUserId: (req) => req.user?.sub ?? null,
})
```

Do not derive identity from a client-supplied header or request body.

The Express default reads `req.user?.id`; the Nest default falls back to
`req.user?.sub` when `id` is absent. The Hono default
reads `c.get('userId')` only. The Next `withIamAccess` requires `getUserId`
to be supplied explicitly.

### Scope sourcing

No integration reads a scope by default; `getScope` or a fixed `scope` names
it. A scope the request names, in a header such as `x-org-id`, the path, the
query or the body, is only a claim: the client picks one where it holds a
role. So the record must belong to the scope it is checked in. The guards
name the record by its id and never load it, so look the row up inside the
scope, in `getResourceAttributes` and in the handler, and compare the row's own
tenant with the scope exactly, or deny in a policy when the row's own tenant
differs from `$scope`. The lookup alone is not enough: a column that ignores
case, or a `uuid` column, finds the row for another spelling of the tenant,
while the engine compares the scope as written. Taking the scope from the session keeps the client from naming it,
and the record must still be in it.

### Admin router CSRF

`iamAdminRouter` / `iamBindAdminRouter` / `createIamAdminHandlers` /
`createIamAdminOperations` accept `csrfCheck`. The built-in default,
`iamDefaultCsrfCheck`, refuses a browser request from any other origin:

- `Sec-Fetch-Site` must be `same-origin` or `none`. A page on a sibling
  subdomain sends `same-site`, and it is refused.
- A browser that sends no `Sec-Fetch-Site` must send an `Origin` that names
  the host the request went to: `Host`, or the first `X-Forwarded-Host`.
- A caller that sends neither header is not a browser, and passes.
- A `POST`, `PUT` or `PATCH` must carry `Content-Type: application/json`, or
  a `+json` type. An HTML form or `navigator.sendBeacon` can send a body to
  another site without a CORS preflight, but never as JSON.

```ts
// Default: the admin UI is served from the API's own origin
iamAdminRouter(engine, { authorize: (req) => req.user?.role === 'admin' })

// Bearer-token or mTLS API (no browser)
iamAdminRouter(engine, { authorize, csrfCheck: false })

// The admin UI on admin.example.com, the API on api.example.com
const ADMIN_ORIGINS = new Set(['https://admin.example.com'])
iamAdminRouter(engine, {
  authorize,
  csrfCheck: (req) => iamDefaultCsrfCheck(req) || ADMIN_ORIGINS.has(req.headers.origin ?? ''),
})
```

### Redis invalidator

`createIamRedisInvalidator` defaults to an unsigned envelope on the
default channel `'duck-iam:invalidate'`. Production deployments must set
`secret`, and multi-tenant deployments should pass `tenantId` so
tenant A's revoke cannot wipe tenant B's cache.

A tenant's engine hears only its own channel, in one process too. Where
tenant engines share one store, a write that changes what another
tenant's engine answers, such as an unscoped grant or ban, an edit of a
role two tenants share, or any policy, must also run the matching
`cache.invalidateSubject()`, `cache.invalidateRoles()` or
`cache.invalidatePolicies()` on every other tenant's engine. Each call
publishes on that tenant's channel too. Otherwise the other tenants keep
the old answer, a new ban or a revoked admin included, for up to
`cacheTTL`.

```ts
const invalidator = createIamRedisInvalidator({
  client: redisPubSub,
  secret: process.env.IAM_INVALIDATE_SECRET,
  tenantId: tenant.slug,
  onPublishError: (err, channel) => log.warn({ err, channel }, 'publish failed'),
  onMessageDropped: (reason, channel) => log.warn({ reason, channel }, 'invalidation dropped'),
})
```

Rotating `IAM_INVALIDATE_SECRET` is HMAC-key rotation: a half-rolled-out
secret makes both halves of the fleet drop each other's messages, and every
node then serves up to one `cacheTTL` of stale allow. The drops are not
silent if you wire `onMessageDropped` - during a rotation watch it for
`signature mismatch`, which both halves report. The first rollout of a
secret shows instead as `v:2 envelope received without secret configured`
on the nodes still without one and `unsigned message with secret
configured` on the nodes that have it. Coordinate the rotation window.

### Multi-tenant cache scoping

The `matches`-operator regex cache and the dot-path segment cache are held
**per `IamEngine` instance**, and every `can()` / `permissions()` path passes the
instance's own pair. One tenant flooding cold patterns therefore cannot evict
another tenant's entries, and one engine per tenant is enough to isolate them.
`FAQ.md` §6 describes the same behaviour.

Process-global fallbacks of both caches do still exist, for callers that use
`evaluate()` / the condition operators directly, and for `explain()`, which does
not pass the instance caches. `iamFlushSharedCaches()` clears *those*:

```ts
import { iamFlushSharedCaches } from '@gentleduck/iam/core'
iamFlushSharedCaches()
```

It is not a multi-tenancy mitigation - the per-instance caches it does not touch
are the ones that serve production traffic - so there is no reason to schedule
it on a timer.

### `defaultEffect: 'allow'`

Almost always wrong. A request that no rule decides is allowed, so deleted
policies, an empty store or a typo in a target open the door without a
word. (An adapter that fails does not: that check is denied whatever the
default is.) The engine constructor throws
unless you also pass `allowFailOpen: true`, and warns at construction even
when you do, so an operator grepping logs for fail-open configurations
always finds one. The gate applies in both modes, and the exported
`iamEvaluate*` wrappers carry it too. Chart the `failOpen` field on
`IMetricsEvent` to alert on silent failures.

### `explain()` output

`engine.explain()` returns full rule contents, condition operands,
and `subject.attributes` for development debugging. `mode` defaults to
`'production'`, and `explain()` throws in that mode - it is available only
under `mode: 'development'`. The `summary` string, and the `actual` /
`expected` strings on every rule trace leaf, interpolate operator- and
attacker-influenced IDs verbatim. The explain pipeline never escapes for
any rendering target; run every value-derived string through
`iamEscapeHtml` (`@gentleduck/iam/core/explain`) before it reaches
`innerHTML` or a non-escaping template.

### Client-side checks are not authorization

`@gentleduck/iam/client/{react,vue,vanilla}` read a permission map that a
server serialised and a browser now holds. Every value in it can be edited
from a devtools console. `can()`, `<Can>` and `allowedActions()` decide what
to render; they decide nothing else. Nothing validates the map on arrival -
it is `JSON.parse` output typed as `IamClient.PartialPermissionMap`, and the
readers test `=== true` precisely because a stringified `"false"` is truthy.
Every request the UI fires must be authorized again on the server, by the
engine, against the live policy set. A report that a client hook returned
the wrong answer for a tampered map is not a vulnerability in this package;
a server middleware honouring a client-supplied verdict is.

### Adapter trust

The library never validates what the adapter stores or returns
beyond shape checks. Policies and roles in the store are trusted
inputs. Restrict write access to the store at the storage layer (DB
grants, file permissions, Redis ACLs).

Neither an engine nor a store of its own confines what a tenant saves. A
save replaces whatever row has that id, the platform's ban included, and
neither the schema nor the validators look at ids or tenants. So an
endpoint that lets a tenant save policies or roles must put the tenant's
rows under an id prefix it sets itself and refuse every other id, and
the platform's rows need ids no tenant can write.

### File adapter `rootDir`

Always pass `rootDir` when the file path can be derived from
request data. The adapter enforces containment only when `rootDir` is
set: a textual check at construction, plus a `realpath` re-check on the
first read (cache miss) and before every write. The `realpath` half is
skipped when the filesystem driver does not expose one. A cache hit does
not re-check, so a file swapped for an escaping symlink after the first
read is caught by the next write, not by the reads in between. When the
store's folder is not there yet, the check resolves the folder above it,
and runs again once the write has made the folder; up to 6.0.0 it was
skipped then, so a link in `rootDir` that leaves it took the first write
outside. A part of the path that is a link whose target is not there yet
is refused, through `lstat` when the driver has it, and through creating
a new store with `flag: 'wx'` when the driver writes in place. Omitting
`rootDir` warns once per process and accepts any absolute path.

### HTTP adapter `allowedHosts`

Set `allowedHosts` to your IAM API hostname allowlist. Omitting it warns
once per process and accepts any host. The private/loopback refusal and the
refusal of every redirect (`redirect: 'manual'`, then any 3xx refused) are on by default, but the private-range check reads
the literal `baseUrl` hostname - DNS is never resolved, so a public name
pointing at a private address is constrained only by `allowedHosts`.

### Observability

Wire `onPolicyError`, `onError`, and `onMetrics` on the engine.
Silent failures in an authorization path either deny everything or
allow everything. Use `iamCreateMetricsAggregator()`
(`@gentleduck/iam/observability/metrics`) to chart `failOpen` rate as a
silent-policy-breakage alarm.
