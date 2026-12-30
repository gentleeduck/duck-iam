# duck-iam · TanStack Start example

End-to-end ABAC + RBAC demo of [`@gentleduck/iam`](../../../) using TanStack
Start (router + query + devtools) and an in-memory mock backend.

No database. No server. The mock backend lives in `src/iam/mock-backend.ts`
and persists nothing across reloads.

## What it shows

- Typed access config with `actions`, `resources`, `roles`, `scopes`,
  and a per-resource attribute map for `post`, `comment`, and `user`.
- RBAC role tree: `guest → reader → author → editor → admin`.
- ABAC policy bundle covering:
  - **Workspace gate** — allows reading, updating, deleting and commenting
    on a post of the subject's own workspace. Every rule of the policy checks
    the workspace, so nothing in it reaches another workspace's posts or
    comments. Creating a post, reading a comment and users have no rule, so
    the roles alone decide them.
  - **Draft visibility** — drafts hidden from non-owners unless editor+.
  - **Publish window** — editors publish a post of their own workspace from
    9am to midnight. Admins may at any hour, still in their own workspace.
  - **Comment delete** — names the owner, editors and admins, for a comment
    of the subject's own workspace. Only the editor and admin roles grant
    deleting a comment, though, so an owner below editor cannot.
  - **Comment write** — allows creating and updating a comment of the
    subject's own workspace. Only the admin role grants either, and its role
    holds in every workspace, so without this rule an admin could write
    comments in another workspace.
- TanStack Query hooks that cache decisions per
  `(subjectId, action, resource, scope)`.
- `<Authorize>` component for declarative UI gating, plus `useCan` and
  `useExplain` hooks. They check in the workspace the resource names in
  `attributes.workspaceId`, and a comment names its post's. They pass it as
  the scope argument of `engine.can` and `engine.explain`, the one after the
  environment. So a role assigned in a workspace, as the users page assigns
  them, counts for that workspace's posts, comments and users alone. A
  resource that names no workspace, such as the users list, is checked
  without a scope, where only roles assigned without one count. The seeded
  roles are assigned without one, so they hold in every workspace. The
  publish and delete buttons on the posts page check when clicked, with
  `gateAction`, the same way, so a click gets the answer the gates and the
  `Why publish?` trace give.
- The full [`@gentleduck/iam/dt`](../../../packages/duck-iam/src/dt) devtools panel mounted at
  `/iam`, wired to the same engine + metrics aggregator the app uses.

## Run

```bash
bun install   # from the monorepo root
bun --bun run dev
```

Then open <http://localhost:3000>.

Use the **Acting as** dropdown in the top bar to switch subjects:

| User | Role | Workspace | Tier |
|---|---|---|---|
| Alice | admin | alpha | pro |
| Bob | author | alpha | free |
| Cara | editor | beta | pro |
| Dan | reader | alpha | free |

Switch users and watch buttons appear/disappear, posts get hidden by the
workspace gate, and `Why publish?` traces flip from ALLOW to DENY.

## Test

```bash
bun run test
```

`src/iam/hooks.test.tsx` renders `useCan` and `useExplain` in jsdom, and the
users and post pages too. It makes Dan an editor in `workspace-alpha` alone
and checks that he may create posts there, and not in `workspace-beta` or
for a post that names no workspace. It also checks that a role he holds in
`workspace-alpha` lets him manage alpha's users and delete comments under
alpha's posts, and opens neither for `workspace-beta`. And it checks that
his click on publish goes through for an alpha post, as the `Why publish?`
trace allows, and not for a beta post. `vitest.config.ts`
points `@gentleduck/iam` at the package source, so the tests need no build
first, and it leaves out the TanStack Start plugins of `vite.config.ts`.

## Project layout

```
src/
├── iam/                       # all duck-iam wiring
│   ├── types.ts               # AppAction / AppResource / AppRole + typed Ctx
│   ├── config.ts              # createIam
│   ├── roles.ts               # RBAC tree
│   ├── policies.ts            # ABAC rules + bundle
│   ├── mock-backend.ts        # in-memory store w/ simulated latency
│   ├── engine.ts              # IamMemoryAdapter + metrics + Engine
│   ├── auth-context.tsx       # current subject + user switcher state
│   ├── hooks.tsx              # useCan, useExplain, <Authorize>, gateAction
│   ├── hooks.test.tsx         # hooks and pages check in the resource's workspace
│   └── queries.ts             # TanStack Query hooks for posts/comments/users
├── components/
│   ├── Header.tsx
│   ├── Footer.tsx
│   ├── ThemeToggle.tsx
│   └── UserSwitcher.tsx
├── integrations/
│   └── tanstack-query/
│       ├── root-provider.tsx
│       └── devtools.tsx
└── routes/
    ├── __root.tsx
    ├── index.tsx              # landing
    ├── posts.tsx              # list + create + delete (all gated)
    ├── posts.$postId.tsx      # detail + comments + live explain trace
    ├── users.tsx              # assign / revoke RBAC roles
    └── iam.tsx                # <IamDevtools engine={engine} metrics={metrics} />
```

## Swap the mock backend

This example builds the engine, its store and its admin writes in the
browser (`src/iam/engine.ts`) only because its backend is a mock that lives
in the page and guards nothing. Do not swap a real store in there. Whatever
the browser holds, a visitor can read and change. An engine over
`@gentleduck/iam/adapters/http` in the browser puts the role store, and the
credential that writes to it, in every visitor's hands: anyone could make
themselves admin with `engine.admin.assignRole`, as `useAssignRole` in
`src/iam/queries.ts` does, and read or overwrite every subject's attributes,
as `seedSubjectAttributes` does on each page load.

To use a real store (`@gentleduck/iam/adapters/prisma`, `/drizzle`,
`/redis`, `/file` or `/http`):

- Build the engine and its adapter in server code that authenticates each
  request and takes the subject from the session, never from the client.
- Keep any store credential, such as the HTTP adapter's token, in a
  server-only environment variable.
- Send the browser a permission map (`generateIamPermissionMap` from
  `@gentleduck/iam/server/generic`) and gate the UI on it, and make role and
  attribute changes through server endpoints that check the caller first.
- Mount the devtools panel only in development, over that server engine.

So the hooks, the users page and the devtools page change too: they ask the
server instead of an engine in the page.

## Workspace tracking

The root `package.json` workspace pattern includes `**/examples/*/*` and
`**/examples/*/packages/*` so this nested client is automatically linked
to the workspace copy of `@gentleduck/iam`. Re-run `bun install` after
editing the iam package to refresh the symlink.

## Linting

```bash
bun --bun run lint
bun --bun run format
bun --bun run check
```
