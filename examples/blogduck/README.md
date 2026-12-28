# BlogDuck

A full-stack example app showing how `@gentleduck/iam` handles authorization across a **NestJS API** and **Next.js frontend** with a shared **SQLite + Drizzle** database.

Three users - Alice (viewer), Bob (editor), Charlie (admin) - each see a different UI based on their permissions. The rules are defined once in a shared package and enforced by the API; the frontend receives the resulting permission map and uses it to decide what to render.

## Quick Start

```bash
cd examples/blogduck
./run.sh
```

This builds `@gentleduck/iam`, seeds the database, makes a session key for the run, starts the API on `127.0.0.1:3001` and the frontend on `:3003`. Open `http://localhost:3003`. Press `Ctrl+C` to stop everything and delete `packages/shared/data.db`. With `BLOGDUCK_DB` set, `run.sh` seeds that file instead and deletes nothing.

The same steps by hand, if you want the processes in separate terminals. Set `BLOGDUCK_SESSION_SECRET` to the same value in both, such as one key from `openssl rand -hex 32`:

```bash
(cd ../../packages/duck-iam && bun run build)   # the API imports the built package
bun run setup                                   # seeds packages/shared/data.db
bun run dev:api                                 # 127.0.0.1:3001, needs BLOGDUCK_SESSION_SECRET
bun run dev:web                                 # :3003, needs the same BLOGDUCK_SESSION_SECRET
```

These environment variables shift the defaults:

- `BLOGDUCK_SESSION_SECRET`, on the API and the web app: the key sessions are signed and checked with, at least 32 characters. There is no default: the API does not start without it, and the web app's page fails.
- `PORT`, on the API: default `3001`.
- `API_HOST`, on the API: the address it listens on, default `127.0.0.1`. Set `0.0.0.0` only when other machines must reach it, as from another container. Anyone who can open the web app can sign in as any demo user, so they can then use the API as that user too.
- `WEB_ORIGIN`, on the API: the one origin browsers may call it from, default `http://localhost:3003`. Change it when you open the web app at another address, such as `http://127.0.0.1:3003`.
- `API_URL` / `NEXT_PUBLIC_API_URL`, on the web app: where the API is, both default `http://localhost:3001`.
- `BLOGDUCK_DB`, on the API and the seed: another SQLite file than `packages/shared/data.db`. `run.sh` seeds it but never deletes it, since it is your file.

The frontend port is fixed by `next dev --port 3003` in `packages/web/package.json`.

The API has tests: `cd packages/api && bun test` seeds a database of its own, starts the API the way `bun src/main.ts` does and talks to it over HTTP. They need the built package too. CI does not run them, because `turbo run test` never reaches a package that is not a workspace (see below), so run them by hand after a change here.

The BlogDuck packages are not workspaces of the repo, so nothing links `@blogduck/shared` into `node_modules`. The API finds it through `paths` in `packages/api/tsconfig.json`, which Bun reads. The web app takes one module from it, `@blogduck/shared/session`, and maps it the same way in `packages/web/tsconfig.json`, which Next reads.

## Project Structure

```
blogduck/
|-- run.sh                          # One command to start everything
|-- packages/
|   |-- shared/                     # Access config, DB schema, seed script
|   |   +-- src/
|   |       |-- access.ts           # Roles, engine, permission checks
|   |       |-- db.ts               # Drizzle schema (SQLite)
|   |       |-- seed.ts             # Create tables + seed data
|   |       |-- session.ts          # Signs and checks the session
|   |       +-- index.ts            # Re-exports
|   |-- api/                        # NestJS backend
|   |   |-- test/                   # Starts the API and checks it over HTTP
|   |   +-- src/
|   |       |-- main.ts             # Entry point
|   |       |-- app.module.ts       # Root module with global guard
|   |       |-- access/
|   |       |   |-- access.guard.ts # Wraps iamNestAccessGuard
|   |       |   |-- access.module.ts# Provides engine globally
|   |       |   |-- authorize.ts    # Typed @Authorize decorator
|   |       |   +-- session.middleware.ts  # Sets req.user from the session
|   |       |-- posts/              # CRUD controller + service
|   |       +-- permissions/        # Serves permission map to frontend
|   +-- web/                        # Next.js frontend
|       +-- src/
|           |-- app/page.tsx        # Server component: fetches data + permissions
|           |-- app/api/switch-user/route.ts  # Signs a session for the picked user
|           |-- lib/
|           |   |-- access-client.tsx# Creates AccessProvider, Can, Cannot, useAccess
|           |   |-- api.ts          # Fetch helper, sends the session
|           |   +-- users.ts        # The three demo users
|           +-- components/
|               |-- post-list.tsx   # Posts with permission-gated UI
|               +-- user-switcher.tsx# Switch between Alice/Bob/Charlie
```

## How It Works

### 1. Define your access rules once

Everything starts in `shared/src/access.ts`. You declare your actions and resources, then build roles with a type-safe builder:

```ts
const access = createIam({
  actions: ['create', 'read', 'update', 'delete'] as const,
  resources: ['post', 'user'] as const,
  scopes: ['org-1', 'org-2'] as const,
})

const viewer = access
  .defineRole('viewer')
  .name('Viewer')
  .grant('read', 'post')
  .build()

const editor = access
  .defineRole('editor')
  .name('Editor')
  .inherits('viewer')          // gets all viewer permissions
  .grant('create', 'post')
  .grant('update', 'post')
  .build()

const admin = access
  .defineRole('admin')
  .name('Admin')
  .inherits('editor')          // gets all editor + viewer permissions
  .grant('delete', 'post')
  .grant('create', 'user')
  .grant('read', 'user')
  .grant('update', 'user')
  .grant('delete', 'user')
  .build()
```

The `as const` on the config input is what makes everything type-safe. If you write `.grant('deletee', 'post')`, TypeScript catches the typo at compile time, and so does `@Authorize({ action: 'deletee', resource: 'post' })` in a controller - `packages/api/src/access/authorize.ts` pins `IamAuthorize` to the `AppAction` / `AppResource` unions re-exported from `@blogduck/shared`.

### 2. Store roles in your database

The `IamDrizzleAdapter` reads and writes roles, policies, and assignments from your database. The package ships the tables for each dialect, and `packages/shared/src/db.ts` re-exports the SQLite ones next to the app's own tables:

```ts
// duck-iam's tables, as the package ships them for SQLite
import { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from '@gentleduck/iam/adapters/drizzle/sqlite'

const adapter = new IamDrizzleAdapter({
  db,
  dialect: 'sqlite', // the default is 'pg'
  json: 'string',    // SQLite keeps the JSON columns as text
  tables: { policies: iamPolicies, roles: iamRoles, assignments: iamAssignments, attrs: iamSubjectAttrs },
  ops: { and, eq, isNull, or },
})
```

Leave out `dialect` or `json` on SQLite and the adapter writes as it would to Postgres: `saveRole` and `savePolicy` throw, and `deleteRole` stops half way. Tables of your own that lack the shipped columns lose more: a grant given with `startsAt` or `expiresAt` is stored with no window, so "admin for one hour" stays admin. `seed.ts` creates the shipped tables, so a `data.db` made before this change needs `bun run db:seed` again.

The seed script inserts roles and assigns them to users. In production, you'd do this through an admin UI or migration. Either one runs in a process of its own, so see [Caching](#caching-and-where-a-revoke-runs) for when the API sees the change.

### 3. Protect API routes with a decorator

The NestJS integration gives you `@Authorize` - a typed decorator that checks permissions before the handler runs:

```ts
@Post()
@Authorize({ action: 'create', resource: 'post' })
create(@Req() req: SessionRequest, @Body() body: unknown) {
  // Only reached if the session's user has 'create' permission on 'post'
  if (req.user === undefined) throw new UnauthorizedException()
  const { title, body: text } = writableFields(body)
  if (title === undefined || text === undefined) throw new BadRequestException('A post needs a title and a body.')
  return this.posts.create(req.user.id, { body: text, title })
}
```

The handlers take only the title and the body from the request. The author is the session's user and the id is the database's, so a body naming either changes neither, and an edit keeps the author.

Behind the scenes, `main.ts` runs `sessionMiddleware` before every route. It checks the session the request carries in `Authorization: Bearer`, its signature and its expiry, and sets `req.user` from it. The global `AccessGuard` is `iamNestAccessGuard` with its default `getUserId`, which reads `req.user.id`. It looks up that user's roles in the database, resolves inherited permissions, and evaluates the request. Without a valid session an `@Authorize` route answers 401. A user the rules do not allow gets 403. Only that session names the user: `x-user-id`, or any other header a caller writes, names no one. You write one guard, register it once, and every `@Authorize` decorator just works.

Routes without `@Authorize` are public - the guard sees no metadata and lets them through. `GET /permissions` is one of them, and answers 401 itself when there is no session.

### 4. Gate UI elements on the frontend

The server component fetches a **permission map** - a flat `{ "create:post": true, "delete:post": false, ... }` object - and passes it to the client through `AccessProvider`:

```tsx
// Server component (page.tsx)
const permissions = await apiFetch('/permissions', session)

return (
  <AccessProvider permissions={permissions}>
    <PostList posts={posts} session={session} />
  </AccessProvider>
)
```

The page reads the session from its cookie and sends it to the API. It hands it to the post list too, which sends it with its own calls. So the token is in the page itself, where any script on the page can read it: the cookie's `HttpOnly` flag only keeps it out of `document.cookie`. A real app keeps the token on the server and lets the browser call the API through a route handler of the web app.

Client components use `<Can>`, `<Cannot>`, and `useAccess()` to show or hide UI:

```tsx
// Show the create form only to users who can create posts
<Can action="create" resource="post">
  <CreatePostForm />
</Can>

// Show a message to users who can't
<Cannot action="create" resource="post">
  <p>You don't have permission to create posts.</p>
</Cannot>

// Programmatic check
const { can } = useAccess()
if (can('delete', 'post')) { ... }
```

### 5. Permissions are enforced on both sides

This is the key architectural point. The frontend gates are cosmetic - they hide buttons and forms. The real enforcement happens on the API. Someone who bypasses the UI and sends `DELETE /posts/1` gets 401 without a valid session, and 403 with the session of a user who may not delete posts. Adding `x-user-id: charlie` changes nothing.

The API takes the user from the session alone, and only the web app and the API hold `BLOGDUCK_SESSION_SECRET`, the key it is signed with. Signing in is the part that is a demo: the switcher signs you in as whichever seeded user you pick, with no password. A real app checks a password or a provider in `app/api/switch-user/route.ts`, and the API stays as it is.

The API listens on `127.0.0.1` unless `API_HOST` says otherwise, and its CORS answers the web app's origin alone (`WEB_ORIGIN`). A page on another site can neither send the session header nor read an answer.

The rules live in one place: `@blogduck/shared` owns the role definitions, the API is the only thing that evaluates them, and the frontend receives the result as a map. There is no second copy of the rules to drift.

## The Data Flow

```
                   +-------------------------------------+
                   |           @blogduck/shared          |
                   |                                     |
                   |  access.ts   roles, engine, CHECKS  |
                   |  db.ts       drizzle schema + conn  |
                   |  seed.ts     create tables + data   |
                   |  session.ts  signs + checks session |
                   +----------+----------+---------------+
                              |          |
                    +---------v--+  +----v-------------+
                    |  API        |  |  Frontend         |
                    |  (NestJS)   |  |  (Next.js)        |
                    |             |  |                   |
                    |  Guard      |  |  GET /permissions |
                    |  checks     |<--|  on each page     |
                    |  engine.can |  |  load             |
                    |  per route  |  |                   |
                    |             |  |  AccessProvider   |
                    |  POST/PUT/  |  |  wraps the page   |
                    |  DELETE     |  |                   |
                    |  blocked if |  |  <Can>/<Cannot>   |
                    |  no perm    |  |  gate UI elements |
                    +-------------+  +-------------------+
```

1. **Page load**: the Next.js server component reads the session cookie, calls `GET /permissions` with the session, gets back a permission map
2. **Render**: `AccessProvider` makes the map available to all client components. `<Can>` and `<Cannot>` conditionally render based on permissions
3. **User action**: when a user clicks "Create Post", the frontend sends `POST /posts` with the session in `Authorization`
4. **Guard**: `sessionMiddleware` checks the session and sets `req.user`. `AccessGuard` then calls `engine.can(req.user.id, 'create', { type: 'post' })` and either allows or rejects it
5. **Response**: if allowed, the controller runs and returns the new post. Without a valid session NestJS returns 401, and if denied 403

## What `@gentleduck/iam` Gives You

### Type safety from config to UI

The `as const` config propagates literal types through everything that imports `@blogduck/shared`. Your actions are `'create' | 'read' | 'update' | 'delete'`, not `string`. Your resources are `'post' | 'user'`, not `string`. This means:

- `@Authorize({ action: 'publish', resource: 'post' })` - compile error, `'publish'` is not a valid action
- `engine.can(userId, 'deletee', { type: 'post' })` - compile error, typo caught

The client factories are generic but default to `string`, and `packages/web` takes only the session helper from `@blogduck/shared`, not its types, so `<Can>` here accepts any string. Pass the unions to get the same protection in the UI:

```tsx
export const { AccessProvider, useAccess, Can, Cannot } =
  createIamAccessControl<AppAction, AppResource>(React)
```

### Role inheritance

`editor` inherits from `viewer`. `admin` inherits from `editor`. You don't repeat permissions - you build a hierarchy. When the engine evaluates `admin`, it resolves the full chain: admin's own grants + editor's grants + viewer's grants.

### Database-backed roles (not hardcoded)

Roles, policies, and assignments live in your database, not in code. The `IamDrizzleAdapter` reads them at runtime. This means:

- You can add new roles without redeploying
- You can assign and revoke roles through an admin API (`engine.admin.assignRole()`, `engine.admin.revokeRole()`). Those calls clear the cache of the engine that makes them, and no other, so with a cache only a revoke made by the serving process takes effect at once
- You can change what a role can do at runtime (`engine.admin.saveRole()`)

The seed script inserts roles from code, but that's just for bootstrapping. In production, roles evolve independently of deploys.

### Scoped roles

`access.ts` declares `scopes: ['org-1', 'org-2']`, but the seed assigns every role unscoped, so nothing in the running app exercises them. A scoped assignment makes a user an `editor` in `org-1` and a `viewer` in `org-2`:

```ts
await engine.admin.assignRole('alice', 'editor', 'org-1')
await engine.admin.assignRole('alice', 'viewer', 'org-2')

await engine.can('alice', 'create', { type: 'post' }, undefined, 'org-1')  // true
await engine.can('alice', 'create', { type: 'post' }, undefined, 'org-2')  // false
```

### ABAC policies (beyond RBAC)

The engine also supports attribute-based policies with conditions - time-of-day restrictions, IP allowlists, resource ownership checks. You can combine RBAC and ABAC in the same engine. This example only uses RBAC for simplicity.

### Framework integrations that compose

Each integration is a thin layer:

| Layer | What it does | Import |
|-------|-------------|--------|
| `iamNestAccessGuard` | Creates a NestJS-compatible guard function | `@gentleduck/iam/server/nest` |
| `IamAuthorize` | The `@Authorize` decorator itself, already generic | `@gentleduck/iam/server/nest` |
| `createIamEngineProvider` | NestJS DI provider for the engine | `@gentleduck/iam/server/nest` |
| `generateIamPermissionMap` | Batch-evaluates permissions for a user | `@gentleduck/iam/server/generic` |
| `createIamAccessControl` | React context + `Can`/`Cannot` components | `@gentleduck/iam/client/react` |

> 5.0.0 prefixed the public surface with `Iam`. One name did not survive the
> rename: `createTypedAuthorize` was **removed**, not renamed — `IamAuthorize` is
> the decorator, not a factory that returns one. See `src/access/authorize.ts`
> for the one-line alias that keeps the `@Authorize({ ... })` call sites intact.

None of these are magic. `iamNestAccessGuard` is one function (`src/server/nest/index.ts`) that validates the decorator metadata, resolves the action and resource, and calls `engine.can`. `createIamAccessControl` is a React context with a `can()` function. You can read the source and understand exactly what happens.

### Caching and where a revoke runs

The engine can cache role lookups and policy evaluations with an LRU cache (`cacheTTL`, in seconds). BlogDuck turns it off:

```ts
const engine = access.createEngine({
  adapter,
  cacheTTL: 0, // no cache: every check reads the database
})
```

`engine.admin.*` and `engine.cache.invalidate()` / `engine.cache.invalidateSubject('alice')` clear only the engine that runs them. BlogDuck's roles change from other processes: the seed, a migration, an admin script. With `cacheTTL: 30` the API would keep honouring a role revoked that way for up to 30 seconds, and a cache-bust call in the script would change nothing for it. With no cache the API reads the change on the next request.

To cache in your own app, make every role change through the process that serves the checks, so its own `engine.admin` call clears its cache, or wire an invalidator (`@gentleduck/iam/invalidators/redis`) so every engine hears of the change. Otherwise a revoke is honoured for up to `cacheTTL`.

## Users and Permissions

| User | Role | create:post | read:post | update:post | delete:post | read:user | delete:user |
|------|------|:-----------:|:---------:|:-----------:|:-----------:|:---------:|:-----------:|
| Alice | viewer | | x | | | | |
| Bob | editor | x | x | x | | | |
| Charlie | admin | x | x | x | x | x | x |

Switch between users in the frontend to see the UI change. Signed out, or as Alice, you see a read-only list. Bob sees a create form. Charlie sees create + delete buttons on every post.
