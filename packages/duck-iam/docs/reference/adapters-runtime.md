# Runtime adapters and the adapter contract

Four adapters ship for storage that is not a SQL database: memory, file, HTTP
and Redis. They are held to one contract, and that contract is not a doc — it
is `src/adapters/__compliance__/`, a shared vitest suite every adapter is run
against, so "what an adapter must do" is a thing that fails CI rather than a
thing that is written down. This page documents the contract method by method,
the optional-method matrix, then each of the four adapters: construction,
storage layout, and the specific ways each one can bite.

The SQL adapters (drizzle, prisma) are in [`adapters-sql.md`](./adapters-sql.md)
and appear here only in the support matrix. The Redis *invalidator* is a
different module and lives in [`operations.md`](./operations.md) — it is not the
Redis adapter and shares no code with it.

---

## 1. The contract

`IamAdapter.IAdapter` (`src/core/types/adapter.ts`) is three interfaces
merged, plus five optional methods:

```ts
export interface IAdapter<TAction, TResource, TRole, TScope>
  extends IPolicyStore<TAction, TResource, TRole>,
    IRoleStore<TAction, TResource, TRole, TScope>,
    ISubjectStore<TRole, TScope> {
  withClient?(client: unknown): IAdapter<TAction, TResource, TRole, TScope>
  assertWritableId?(kind: 'policy' | 'role', id: string): void | Promise<void>
  assertWritableRow?(kind: 'policy' | 'role', row: IPolicy | IRole, opts?: IActorOptions): void | Promise<void>
  assertWritableGrant?(subjectId: string, roleId: TRole, scope?: TScope, opts?: IAssignOptions): void | Promise<void>
  idsKeptAsOne?(kind: 'policy' | 'role', ids: readonly string[]): Promise<IIdsKeptAsOne | undefined>
}
```

Every method is `async`. Every read takes an optional
`IReadOptions { signal?: AbortSignal }` (`src/core/types/adapter.ts`); only
`IamHttpAdapter` does anything with it — the rest accept it for interface
compatibility and name the parameter `_opts` to say so.

### 1.1 Every method

Every write's options carry an optional `signal` (`IWriteOptions`, since 6.1.0), aborted when the engine gives up
at `adapterTimeoutMs` or the caller's own signal aborts. `IamHttpAdapter` sends nothing once it aborted, and lets a
request already sent run on under `timeoutMs`, so the engine still hears when it lands; the other shipped adapters
ignore it, and a custom adapter may too.

| Method | Signature | Required | Contract |
| --- | --- | --- | --- |
| `listPolicies` | `(opts?) => Promise<IPolicy[]>` | yes | Every stored policy, each id once. `[]` on an empty store, never `null`. Read past any page or row cap of the driver: a policy left out is a deny dropped, with no error. The engine refuses an answer that is not a list, or that holds one id twice, and caches no list it refuses. Under `first-applicable` the order decides; memory, file and Redis list in the order saved. |
| `getPolicy` | `(id, opts?) => Promise<IPolicy \| null>` | yes | `null` on a miss — a miss is not an error. |
| `savePolicy` | `(policy, opts?: IActorOptions) => Promise<void>` | yes | Upsert by `id`: a second save replaces the whole row, its rules too. Validates before writing; refuses an unknown field. |
| `deletePolicy` | `(id, opts?: IWriteOptions) => Promise<void>` | yes | No-op when absent. |
| `listRoles` | `(opts?) => Promise<IRole[]>` | yes | Every stored role, read past any page or row cap, and a deleted role no more. |
| `getRole` | `(id, opts?) => Promise<IRole \| null>` | yes | `null` on a miss. |
| `saveRole` | `(role, opts?: IActorOptions) => Promise<void>` | yes | Upsert by `id`: a second save replaces the whole row, its permissions and `inherits` too. Validates before writing. |
| `deleteRole` | `(id, opts?: IWriteOptions) => Promise<void>` | yes | Deletes the role, **every grant that named it**, at every scope, and **every `inherits` edge that named it**. The grants are deleted, not left out of the reads by a join: a role saved again under the id would go back to every holder. |
| `getSubjectRoles` | `(subjectId, opts?) => Promise<TRole[]>` | yes | **Global (unscoped) grants only.** Deduplicated. Only the grants live at a clock read before the query: from `startsAt`, inclusive, to `expiresAt`, exclusive. A *corrupt* row throws rather than answering the grants it could read — see below. |
| `getSubjectScopedRoles` | `(subjectId, opts?) => Promise<IScopedRole[]>` | optional | **Scoped grants only** — the complement of the above, never overlapping it — and only those live at a clock read before the query, since the engine reads no window off an entry. A *corrupt* row throws here too. The engine refuses an answer that is not a list, or holds an entry without a text `role` and a text `scope`. |
| `assignRole` | `(subjectId, roleId, scope?, opts?: IAssignOptions) => Promise<void>` | yes | Idempotent per `(subject, role, scope)`. Refuses an unstored role. Refuses `opts` it cannot store, except `actor`, which it ignores. Then reads the role again, and when it is gone removes the grant it wrote and refuses, as a grant written while `deleteRole` sweeps would outlive the role (§7). |
| `revokeRole` | `(subjectId, roleId, scope?, opts?: IRevokeOptions) => Promise<void>` | yes | With a scope: that row only, matched exactly, so a revoke at `org-1` keeps the grant at `org-10`. **Without a scope: every row for that role, scoped ones included.** It cannot say whether a grant was there; `revokeRoleMany` reports which rows it removed. A revoke under another spelling of a grant held, as `Org-1` for `org-1`, throws `IAM_ENGINE_PARAM_INVALID` (`reason: 'collides'`) and removes nothing (`iamRefuseRevokeOfOtherSpelling`, `shared/exact-id.ts`); memory and file also check another spelling of the subject. |
| `updateAssignmentScope` | `(subjectId, roleId, fromScope, toScope, actor?) => Promise<boolean>` | optional | Moves one grant in a single write, keeping its `startsAt`, `expiresAt` and attributes. `false` only when the write touched no row, judged by the write and not by a read before it — and `false` must mean *nothing was written*. A store that cannot find the row throws instead. When the subject already holds the role at `toScope` on the same terms, the source row goes and the held one stays; on other terms it throws `IAM_ASSIGN_GRANT_HELD` and writes nothing. A move to the scope the grant already has keeps it and returns `true`, and so does a move to a scope the store takes for that one, such as `ORG-1` for `org-1` on a column that ignores case, or `orgé` for `orge` on one that ignores accents. Both ends go through `iamAssertAssignableScope`: the `from` as a lookup, the `to` as a grant. |
| `assignRoleMany` | `(rows: readonly IAssignRow[]) => Promise<readonly number[] \| null>` | optional | Set-based assign. Returns indices into `rows` of the grants actually written, or `null` when the driver cannot say. All or nothing to a reader, as one statement or one transaction is: the engine writes through it a batch that gives one subject more than one role, which it refuses to write row by row outside a transaction (`IAM_ENGINE_BATCH_NOT_ATOMIC`). An adapter that cannot promise that, on some driver or for some batch, leaves the method out or refuses such a batch itself with that code. |
| `revokeRoleMany` | `(rows: readonly IRevokeRow[]) => Promise<readonly number[] \| null>` | optional | Set-based revoke, same reporting rule, and all or nothing to a reader as `assignRoleMany` is. A row with no `scope` revokes the role at every scope, as `revokeRole` does. `engine.admin.revokeRole` goes through it with one row where it exists, so its event carries `changed`. |
| `getSubjectGrantBoundary` | `(subjectId, opts?) => Promise<number \| null>` | optional | Earliest `startsAt`/`expiresAt` across the subject's grants ahead of a clock read before the query, or one that passed just before it (Drizzle names one up to a second old), epoch ms, so the engine can cap its cache entry there; a bound already past caches nothing. `null` when nothing is time-boxed. If it throws, rejects or answers something that names no moment, the engine warns, answers with the roles it read and caches nothing for that subject. |
| `storesGrantWindows` | `boolean` property | optional | `false` declares that no grant the store holds has a `startsAt` or `expiresAt`. With no `updateAssignmentScope` and no `getSubjectGrantBoundary`, the engine moves a grant only when this is `false`, as a grant and a revoke would drop a window. |
| `getSubjectAttributes` | `(subjectId, opts?) => Promise<Attributes>` | yes | `{}` when nothing is recorded — but a *corrupt* row throws, it does not answer `{}`. The engine refuses an answer that is not an object, such as `null`, text, a list or a `Map`. |
| `setSubjectAttributes` | `(subjectId, attrs, opts?: IActorOptions) => Promise<void>` | yes | Shallow **merge**, per key. Keys absent from `attrs` survive. |
| `withClient` | `(client: unknown) => IAdapter` | optional | Re-binds to a driver handle, typically a transaction. Absent means `IamEngine.withTransaction` throws rather than silently writing outside the caller's transaction. |
| `assertWritableId` | `(kind: 'policy' \| 'role', id: string) => void \| Promise<void>` | optional | Throws, as the writes would, for an id the adapter cannot write. `engine.admin.import` asks it of every id it would save or delete before its first write, and awaits it (`assertWritableRows`), so such an id cannot stop an import halfway. `IamHttpAdapter` refuses what `segment` refuses; drizzle and prisma refuse an id longer than its column, or on Postgres over the 2,692 bytes a btree key holds (`shared/store-limits.ts`). |
| `assertWritableRow` | `(kind: 'policy' \| 'role', row, opts?: IActorOptions) => void \| Promise<void>` | optional | Throws, as the save would with `opts`, for a row the adapter cannot keep as it is. `import` asks it of every row it would save, before its first write, with the import's actor, and awaits it. drizzle runs `_assertFits` on the id, name, description, role scope and actor, the Postgres key limit on a role scope (`idx_iam_roles_scope`), and on MySQL the 100-level `JSON` depth (`shared/store-limits.ts`); prisma refuses on MySQL, or a provider the client does not name, any of those text values over 191 characters and the same depth, and on Postgres the key limit on an id or a role scope. |
| `assertWritableGrant` | `(subjectId, roleId, scope?, opts?: IAssignOptions) => void \| Promise<void>` | optional | Throws, as `assignRole` would, for a grant the adapter cannot write. The engine asks it, and awaits it, of every row of a grant batch it writes one `assignRole` at a time (`assertLoopGrantsWritable`), and of both ends of a scope move it makes as a grant and a revoke (`prepareMove`), before the first write. Up to 6.0.0 the move revoked first, and a grant refused after that revoke was gone, a ban with it. `IamHttpAdapter` refuses what its `assignRole` refuses, a grant whose revoke URL would pass 8 KiB included. Since 6.1.0. |
| `idsKeptAsOne` | `(kind: 'policy' \| 'role', ids: readonly string[]) => Promise<IIdsKeptAsOne \| undefined>` | optional | The first of the ids an import writes that the store keeps as one with an earlier one (`with`: its index) or with a row of another spelling (`with: 'stored'`). `engine.admin.import` asks it before its first write and refuses with `IAM_ENGINE_PARAM_INVALID`, `reason: 'collides'`, naming both rows. |

Every write must throw, never resolve, when the store fails it: a revoke that
resolved on a failed store was reported done, with `role.revoked` sent, while
the grant kept granting.

Indices rather than rows from `assignRoleMany` so two rows asking for the same
write stay distinguishable; `core/batch`'s `creditWrites` credits a write to the
first row that accounts for it, so a write that happened once is never reported
twice (`src/core/types/adapter.ts`).

### 1.2 Who implements what

`src/adapters/__compliance__/optional-support.ts` is the authoritative
matrix. It is *declared*, not derived from the instances:

| Optional method | memory | file | http | redis | drizzle | prisma |
| --- | :-: | :-: | :-: | :-: | :-: | :-: |
| `getSubjectScopedRoles` | yes | yes | yes | yes | yes | yes |
| `updateAssignmentScope` | yes | yes | yes | yes | yes | yes |
| `getSubjectGrantBoundary` | — | — | yes | — | yes | — |
| `assignRoleMany` | — | — | — | — | yes | yes |
| `revokeRoleMany` | — | — | — | — | yes | — |
| `withClient` | — | — | — | — | yes | yes |
| `assertWritableId` | — | — | yes | — | yes | yes |
| `assertWritableRow` | — | — | — | — | yes | yes |
| `assertWritableGrant` | — | — | yes | — | — | — |
| `idsKeptAsOne` | — | — | — | — | yes | yes |

One exists on drizzle alone: `revokeRoleMany`. `getSubjectGrantBoundary` exists
on drizzle, whose schema carries `starts_at` / `expires_at`, and on http, which
reads the window its server sends, at the cost of one more request per subject
load (§5.1).

`updateAssignmentScope`, `assignRoleMany` and `revokeRoleMany` are optimisations
the engine falls back for — assign-then-revoke, and a per-row loop, which
refuses outside a transaction a batch that gives one subject more than one
role — so the behaviour behind them is pinned on all six adapters by
`runEngineCapabilityCompliance` (§2.2) regardless of what this table says. The
other three have no fallback:

- Without `getSubjectScopedRoles` the engine never sees a scoped grant, so a
  scoped suspension would never apply. The admin then refuses a grant in a scope,
  and a move into one, with `IAM_ASSIGN_OPTIONS_UNSUPPORTED` and `fields:
  ['scope']`, before it writes any row. Up to 6.0.0 it wrote them. An adapter that
  stores a scope has to read it back.
- Without `getSubjectGrantBoundary` a grant with a time window can be served from
  the cache for up to one `cacheTTL` after it ends. An adapter that stores no
  window has nothing to report, and declares `storesGrantWindows: false` instead,
  as memory and Redis do, so the assign-then-revoke scope move may run. Without
  either, that move is refused.
- Without `withClient`, `engine.withTransaction` throws.

### 1.3 Rules that hold across every method

**Honour or refuse, never accept-and-drop.** This is the spine of the whole
contract. Five adapters used to accept `assignRole(..., { expiresAt })` and
throw it away, so a break-glass grant issued with a one-hour expiry was
permanent and the batch API still reported `applied: 1`. Now an adapter that
cannot store an option throws `IAM_ASSIGN_OPTIONS_UNSUPPORTED`
(`src/shared/assign-options.ts`), and its `meta` names the adapter and the
options: `{ adapter: 'memory', fields: ['expiresAt'] }`. Use the drizzle adapter
for a grant with a time window or attributes of its own, or revoke the role when
it should end.

The same rule governs ids: an adapter either round-trips an id or rejects the
write by name. A store that accepts `a/b` and then cannot find it is the failure
mode the clause exists to catch, and a refusal must not be followed by a read
that answers something.

**A grant naming a role that is not stored is refused.** Memory, file, redis,
drizzle and prisma check before writing. Redis, drizzle and prisma look again
after writing, and drop the grants of a role that is gone by then (see 6.2):
redis has no key to refuse a grant that races a role delete, SQLite checks
`fk_iam_assignments_role` only on a connection that turns the checks on, and
Prisma's `relationMode = "prisma"` never on a create. Their `deleteRole` deletes
the grants before the role and again after it, so a grant stored in between goes
too. Inside a transaction of the caller's, another connection sees the role until
it commits, so there a grant can still outlive it without the key. http
delegates to the operator's server. The refusal is the same on
every adapter that owns its roles: `IAM_ROLE_NOT_FOUND`, with only the adapter's
name in `meta`. It deliberately does not echo the role id back, because it
reaches operator logs (`iamUnknownRoleError` in `src/shared/assignment-target.ts`;
the adapters reach it through `iamAssertRoleExists`).

**`deleteRole` cascades.** The SQL schemas take the grants with the role, and
the Drizzle and Prisma adapters delete them themselves too, for a database that
does not check the key. Every other adapter must as well, or one call gives two
answers. Keeping the orphan
is not the harmless option: it still reads as a grant, and a role later
recreated under the reused id hands it back to everyone who once held it with
nobody granting anything.

**Scope spelling** (`src/shared/scope.ts`). `undefined` is a global grant.
The empty string is refused everywhere, on assign and on revoke — the encodings
spell "no scope" as an empty tail, so an empty scope would decode as global,
which is strictly more power than was granted. `'*'` is refused on a *grant* and
accepted on a *lookup*: a scoped assignment is matched literally, so a grant
stored at `'*'` would answer only a request whose own scope is the string `"*"`.

**Reads fail closed, for policies and for the role catalog.** A stored policy or
role row that will not parse is reported through `onPolicyError` and then throws
`IAM_UNREADABLE_POLICY` or `IAM_UNREADABLE_ROLE`, and the engine denies. The
dropped policy could be the one that denies. The dropped role could be what a
deny selects on: `targets.roles` and a `subject.roles contains` condition both
match a role's *id*, and skipping the row takes that id, or the ids it inherits,
out of what the subject holds.

A corrupt attribute bag throws rather than answering `{}`, for the same reason
policies do: `{}` silently retires every deny rule that tests an attribute. A
corrupt **assignments** row throws for the same reason again, which is less
obvious — a lost grant looks like less authority, but `targets.roles` names the
subject's *grants*, so a policy that denies for `banned` stops applying the
moment that grant cannot be read. Answering with the grants that did parse turns
a deny into an allow. The file and http adapters can meet a partial row, and both
refuse it; redis decodes every member, and the SQL adapters type the column.
A grant's own `attributes` bag fails closed the same way. Drizzle reports one
that does not parse, gives a key twice or holds no object through
`onPolicyError`, and `getSubjectScopedRoles` then throws `IAM_ATTRIBUTES_CORRUPT`
(`reason: 'parse-failed'` or `'not-object'`) for the whole subject. The HTTP
adapter throws `IAM_ATTRIBUTES_CORRUPT` (`reason: 'not-object'`, with the
grant's `index`) for a bag on `/scoped-roles` that is not a flat record. Either
way the engine denies that subject until the row is repaired. A grant whose
window has ended is not read, so its bag refuses nothing. Up to 6.0.0 Drizzle
dropped the bag and kept the grant, and HTTP dropped every grant's bag, so a
deny that reads a grant's attributes, such as `subject.grants.0.attributes.suspended`,
missed while the role still granted.

**Policies come back in one shape on every backend.** `savePolicy` runs the row
through `iamNormalizePolicy` (`src/shared/rows.ts`), which defaults
`version: 1`; the compliance suite asserts the round-tripped keys sort to
`['algorithm', 'id', 'name', 'rules', 'version']` on all six, and that saving a
round-tripped policy back into a fresh adapter reproduces it exactly.

---

## 2. The compliance suite

### 2.1 `runAdapterCompliance`

```ts
export function runAdapterCompliance(
  adapterName: string,
  factory: () => AnyAdapter | Promise<AnyAdapter>,
  opts: IComplianceOptions,
): void
```

`src/adapters/__compliance__/compliance.ts`. The factory must return a
**fresh, empty** adapter on every call, because each case builds its own. Clause
groups: `IPolicyStore`, `IRoleStore`, cross-adapter edge cases, `ISubjectStore`.
They also read every role and policy back whole after each save and delete,
list 1,001 policies and 1,001 roles, save a deleted role again and check nobody
holds it, revoke at `org-1` and keep the grant at `org-10`, replace a list or a
record attribute whole, refuse a grant at `'*'`, and check windows and grant
attributes at a scope, on a move and on a batch.

```ts
export interface IComplianceOptions {
  readonly supports: OptionalSupport
  readonly delegatesRoleExistence?: boolean
  readonly failingStore?: (write: StoreWrite) => AnyAdapter | Promise<AnyAdapter>
}
```

`supports` decides which clauses are *registered*. `delegatesRoleExistence` is
set by `IamHttpAdapter` alone: the operator's server owns the role catalog, so
the adapter cannot raise the unknown-role refusal itself. Only the *code* of that
refusal is waived — the refusal itself is still asserted.

`failingStore` returns a fresh, empty adapter over a store that fails the call
one write makes, as a dropped connection would; the calls that set the write up
still work. The suite then checks that each write rejects there and resolves on
a store from `factory`: the seven required writes, and `updateAssignmentScope`,
`assignRoleMany` and `revokeRoleMany` where `supports` declares them
(`STORE_WRITES`). An adapter that caught the store's error and resolved passed
every other clause, while the engine reported the revoke done and sent
`role.revoked`. Without the option, a store failure is the author's to test.

**Declared, not probed.** Before commit `70a90b4c`, nineteen clauses opened with
`if (!a.someMethod) return` and reported PASSED on any adapter lacking the
method — 84 green ticks asserting nothing across both tiers. The direction of
failure was the bad half: deleting `assignRoleMany` from the drizzle adapter
would have turned five asserting tests into five silent ones and made the run
*greener*. That commit converted the early-outs to `ctx.skip()` and added
`src/adapters/__tests__/optional-method-matrix.test.ts`. The suite has since
moved one step further: there is no `ctx.skip()` left in `compliance.ts` at all,
and no probe either. Clauses for an unsupported method are not registered, so
they do not appear in the run as passes *or* as skips. Two `updateAssignmentScope`
clauses are the exception: they return early, so http passes them without
asserting anything. Drift is caught entirely by the matrix test, which reads the
six adapter prototypes and asserts them against `OPTIONAL_SUPPORT`.

Registration is gated on `updateAssignmentScope`, `assignRoleMany`,
`revokeRoleMany` and, for one clause, `getSubjectScopedRoles`. That last one also
gates read-backs *inside* clauses that run either way, so declaring it `false`
drops those assertions too — all six shipped adapters declare it `true`. Where a
read-back does run, `requireScoped(a)` throws loudly if a declared
`getSubjectScopedRoles` is absent, rather than letting the assertion evaporate —
the same drift, one level down.

`getSubjectGrantBoundary`, `withClient`, `assertWritableId`,
`assertWritableRow`, `assertWritableGrant` and `idsKeptAsOne` are in
`OPTIONAL_METHODS` but gated by no clause in either suite; the matrix test
asserts that exclusion explicitly. `getSubjectGrantBoundary` is read once, after
a move, where the adapter has it, to check the moved grant still ends when it
did. `assertWritableId`, `assertWritableRow` and
`idsKeptAsOne` are covered by `import-validates-before-write`,
`http-path-segments` and the drizzle and prisma suites, and
`assertWritableGrant` by `a-scope-move-without-an-update` and
`http-path-segments`.
They are covered elsewhere — `grant-expiry-vs-cache` and the drizzle suites for
the boundary, `drizzle/__tests__/with-client` and
`prisma/__tests__/prisma-with-client` for the client re-bind.

### 2.2 `runEngineCapabilityCompliance`

```ts
export function runEngineCapabilityCompliance(
  adapterName: string,
  factory: () => AnyAdapter | Promise<AnyAdapter>,
  options?: { movesUnscopedGrants?: boolean },
): void
```

`src/adapters/__compliance__/engine-capability.ts`. One rung up: it wraps the
adapter in an `IamEngine` with an `onMutation` hook and asserts
`engine.admin.updateAssignmentScope`, `moveRoleScopes`, `assignRoles` and
`revokeRoles`. Because the engine falls back for the three optional writes,
every clause runs on every adapter. One thing differs: with no
`updateAssignmentScope` the engine refuses to move an unscoped grant, so an adapter
like that passes `{ movesUnscopedGrants: false }`, and those clauses assert the
refusal and that nothing was written. No shipped adapter does since 6.1.0, when
http got its own move. The engine moves a scoped grant as a grant and a revoke
only when no window would be dropped, so an adapter with neither
`updateAssignmentScope` nor `getSubjectGrantBoundary` declares
`storesGrantWindows = false`; without it every scoped move in this suite fails
with `IAM_ENGINE_SCOPE_MOVE_FAILED` (`reason: 'window-unknown'`). It requires
`getSubjectScopedRoles`; all six shipped adapters have it.

That layer is also where a bug lived that no adapter-level clause could see:
the engine's move conflated "this adapter has no in-place update" with "there is no such
grant", so moving a grant the subject did not hold **created** it at the
destination — on an adapter whose own `updateAssignmentScope` passed the clause
forbidding exactly that. `creates nothing when the subject holds no such grant`
is that regression.

### 2.3 Running it against your own adapter

The suite is not in the package's `exports` map — `package.json` publishes
`./adapters/memory`, `./adapters/file`, `./adapters/http`, `./adapters/redis`
and the SQL entry points, but nothing under `__compliance__`. In-repo adapters
import it by relative path; an out-of-tree adapter has to vendor the three files
or add the export first.

```ts
import { runAdapterCompliance } from '../__compliance__/compliance'
import { runEngineCapabilityCompliance } from '../__compliance__/engine-capability'

// MyAdapter has no updateAssignmentScope and no getSubjectGrantBoundary, so it declares
// `readonly storesGrantWindows = false` (§2.2).
runAdapterCompliance('MyAdapter', () => new MyAdapter({ /* fresh store */ }), {
  // A store that fails the one call `write` makes, as a dropped connection would.
  failingStore: (write) => new MyAdapter({ /* fresh store that fails `write` */ }),
  supports: {
    getSubjectScopedRoles: true,
    updateAssignmentScope: false,
    getSubjectGrantBoundary: false,
    assignRoleMany: false,
    revokeRoleMany: false,
    withClient: false,
    assertWritableId: false,
    assertWritableRow: false,
    assertWritableGrant: false,
    idsKeptAsOne: false,
  },
})

// With no updateAssignmentScope the engine refuses to move an unscoped grant, and these clauses
// assert the refusal.
runEngineCapabilityCompliance('MyAdapter', () => new MyAdapter({ /* fresh store */ }), {
  movesUnscopedGrants: false,
})
```

A third-party adapter passes its own object literal rather than a key from
`OPTIONAL_SUPPORT`. Declaring `true` for a method you do not implement fails
loudly at the first clause; declaring `false` for one you do implement leaves it
untested.

---

## 3. `IamMemoryAdapter`

`@gentleduck/iam/adapters/memory` — `src/adapters/memory/index.ts`.

Four `Map`s: policies, roles, assignments (`Array<{ role, scope? }>` per
subject), attributes. No persistence, no serialisation, no I/O. The class
docblock says "tests + prototypes only" and means it.

```ts
import { IamMemoryAdapter } from '@gentleduck/iam/adapters/memory'

const adapter = new IamMemoryAdapter({
  policies: [ownershipPolicy],
  roles: [{ id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] }],
  assignments: { 'user-1': ['editor'] },
  attributes: { 'user-1': { tier: 'gold' } },
})
```

`IamMemory.IInit` (`src/adapters/memory/index.ts`) is the whole surface:
`policies`, `roles`, `assignments` (subject id to **unscoped** role ids only —
the seed has no way to express a scope), `attributes`. `iamMemoryAdapter(init)`
is the same thing without `new`.

### The seed obeys the write path

Commit `e5775c6a` closed three ways the constructor could reach a state the
adapter's own methods forbid:

- **Policies** go through `iamNormalizePolicy`, the same normaliser
  `savePolicy` uses. Before, one adapter answered `getPolicy` two different ways
  for the same policy depending on whether it arrived by constructor or by
  write, and `export()` on a seeded store produced a snapshot `import()` then
  stored in a different shape.
- **Assignments** go through `iamAssertRoleExists`, the same refusal
  `assignRole` applies. Seeding `{ u1: ['ghost'] }` with no roles at all used to
  produce a live grant: `getSubjectRoles` returned `ghost`, `resolveEffectiveRoles`
  kept it (a directly-assigned role, not a dangling `inherits` id), and a
  hand-written ABAC rule testing `subject.roles contains 'ghost'` fired. Measured:
  an ALLOW. Roles are seeded before assignments, so an init naming its own roles
  is unaffected — but an init naming a role it does not also define now throws
  from the constructor.
- **Attributes** are copied (`iamCopyAttributes`) rather than stored by
  reference, matching `setSubjectAttributes`, which builds a fresh object on every
  write.

`getSubjectAttributes` returns a copy for the same reason
(`src/adapters/memory/index.ts`), built by `iamCopyAttributes`
(`src/shared/attributes.ts`). The copy goes one level into each value: the
bag is rebuilt, an array value is rebuilt with `[...value]`, and a record value
with `{ ...value }`. That is exactly as deep as `IamPrimitives.AttributeValue`
goes — a scalar, an array of scalars, or a flat record of scalars — so the
returned bag shares no mutable object with the store. Measured: reading
`{ tier: 'gold', groups: ['a'], meta: { k: 'v' } }`, then pushing to `groups`,
writing `meta.k` and reassigning `tier` on what was returned, leaves the stored
bag unchanged.

### Limits

Everything is per-process and lost on exit. `updateAssignmentScope` is
implemented and merges rather than duplicating when the destination scope is
already held. There is no `withClient`, so `IamEngine.withTransaction` throws.

Copying runs in **both** directions. The constructor seed (`index.ts`),
`getSubjectAttributes` and `setSubjectAttributes` all route
through `iamCopyAttributes`, so neither the object you pass in nor the one you
read back stays connected to stored state. Mutating a caller-side array after
the write returns leaves the store unchanged.

---

## 4. `IamFileAdapter`

`@gentleduck/iam/adapters/file` — `src/adapters/file/index.ts`.

One JSON file, read through an in-memory copy, read again when its inode,
size or mtime changed, and rewritten in full on every write. Several processes
may read it, and a write starts again from the file when another landed first
(see Concurrency), but there is no lock: keep writes to one process.

```ts
import * as fs from 'node:fs/promises'
import { IamFileAdapter } from '@gentleduck/iam/adapters/file'

const adapter = new IamFileAdapter({
  path: '/var/lib/app/iam.json',
  rootDir: '/var/lib/app',
  fs,
  onPolicyError: (err, ctx) => log.error({ adapter: ctx.adapter, rowId: ctx.rowId }, err.message),
})
```

`IamFile.IInit` (`src/adapters/file/index.ts`):

| Option | Required | Notes |
| --- | --- | --- |
| `path` | yes | Must be **absolute as supplied**, and must not contain a `..` segment. Both are checked before `path.resolve`, which would silently collapse a `..` and silently join `cwd` to a relative path. |
| `fs` | yes | Any `IamFile.IFS`. `await import('node:fs/promises')` satisfies it. |
| `rootDir` | no | Containment root. `path` must resolve inside it, and — when the driver has `realpath` — must still be inside it after symlink resolution. Omitting it emits a one-shot `console.warn` per process and accepts any absolute path. |
| `onPolicyError` | no | `(err, { adapter: 'file', rowId }) => void`. Called for every malformed row. Without it the row is named through `console.warn`. |

`IamFile.IFS` (`src/adapters/file/index.ts`) needs `readFile`, `writeFile`
and `mkdir`; `realpath`, `lstat`, `rename`, `stat`, `chmod`, `chown` and `unlink` are optional and
each disables a protection when absent. With `realpath` and `rootDir`, `lstat`
tells a link whose target is not there yet from nothing at all, and the adapter
refuses such a link with `IAM_FILE_PATH_INVALID` `reason: 'dangling-symlink'`;
a driver without `lstat` and without `rename` creates a new store with
`flag: 'wx'`, which refuses it the same way. `stat` and `chmod` work as a pair: with
both, a write keeps the store's file mode, and its group when `stat` reports
`gid`. `chown` lets it keep a group the temp file did not get. `mkdir` is called with
`{ mode: 0o700 }` and never `recursive`, so only the immediate parent is
created, readable by its owner alone, and a driver whose `mkdir` takes no
options makes it as before. A typo in `path` cannot silently build a deep tree,
and a missing grandparent throws `IAM_FILE_MKDIR_FAILED` (`{ path, code }`).

### On-disk format

```json
{
  "policies":   { "<policyId>": { "id": "...", "name": "...", "version": 1, "algorithm": "...", "rules": [] } },
  "roles":      { "<roleId>":   { "id": "...", "name": "...", "permissions": [] } },
  "assignments":{ "<subjectId>": [ { "role": "editor" }, { "role": "editor", "scope": "org-1" } ] },
  "attributes": { "<subjectId>": { "tier": "gold" } }
}
```

Written indented by two spaces down to twelve levels, and each value deeper
than that on one line (`storeJson`), so a deep row cannot grow the file a
hundred times its size; a store of ordinary depth is written as
`JSON.stringify(state, null, 2)` writes it. An assignment with no `scope` key
is a global grant; `scope` must be a non-empty string when present.

**Policy order.** `listPolicies` lists policies in the order they were saved: a
new one last, one saved again in its place, one deleted and saved again last.
Under `first-applicable` that order decides, and an object, `JSON.parse`'s
included, lists whole-number keys such as `"2024"` first. So when the keys
alone would not keep the order, the file carries a top-level
`"policyOrder": ["<policyId>", ...]`. On load an id it names that is not stored,
or names twice, is skipped, and a policy it leaves out goes after the rest in
key order; a `policyOrder` that is not a list of strings throws
`IAM_FILE_STORE_FIELD_INVALID` with `field: 'policyOrder'`. A file without one,
as 6.0.0 wrote them, lists in key order, as 6.0.0 did. Up to 6.0.0 a policy
`2024` saved after a deny listed before it.

### Load-time behaviour

Every call goes through `_base` (`src/adapters/file/index.ts`). It stats the
store and reads it again when its stamp, the inode, size and `mtimeMs`, differs
from the one the state was read at. Every adapter over one path and one driver
in the realm shares that state and one queue, which every read of the file and
every write goes through in the order they came, through a registry on
`globalThis` under `Symbol.for('@gentleduck/iam/file-store/v1')`,
held weakly so a path no adapter uses any more is collected. A module namespace
and the CommonJS exports behind it count as one driver. A read that finds the
stamp unchanged answers from the shared state without waiting; one that must
read the file waits in the queue, and finds it read when a read ahead of it
did. In the queue the file only gets newer from one operation to the next, so
an older read cannot publish over a newer one or over a write; the cost is
that reads of the file and writes wait for each other. A failed read is not
kept, so a symlink-escape or a read error cannot pin the adapter in permanent
failure.
Each adapter runs its own `rootDir` check before it answers from a state
another one read. A driver whose `stat` reports neither `size` nor `mtimeMs`,
or that has no `stat`, gives no stamp: then each adapter reads the file once,
as up to 6.0.0, when the adapter read the file once with every driver and a
process never saw another's write, invalidator and `engine.cache.invalidate()`
included.

| On disk | Result |
| --- | --- |
| File absent (`ENOENT`), and never read or written in this realm | Empty null-prototype state. |
| File absent after this realm read or wrote it | Throws `IAM_FILE_READ_FAILED` with `code: 'ENOENT'`, and nothing is kept: a store that is gone is not an empty one. Replace the file by a rename, never by removing it first. |
| A UTF-8 byte-order mark at the start | Taken off before the parse; the next write leaves it out. Up to 6.0.0 it failed the whole store. |
| Any other read error | Throws `IAM_FILE_READ_FAILED` (`{ code, detail }`). |
| Not JSON | Throws `IAM_FILE_STORE_CORRUPT` (`{ path, reason: 'parse-failed' }`). Restore the file from a backup. The cache is never set to `{}` — a later write would erase a recoverable file. A write starts from the file, so it throws too. |
| A key twice in one object, at the top or in any row | Reported, then throws `IAM_FILE_STORE_CORRUPT` (`{ path, reason: 'parse-failed', got: 'duplicate key' }`). Up to 6.0.0 the later one won with no report. |
| Root is an array/null/scalar | Throws `IAM_FILE_STORE_CORRUPT` (`{ path, reason: 'not-object', got }`). |
| A top-level key besides `policies`, `roles`, `assignments`, `attributes` and `policyOrder` | Reported, then throws `IAM_FILE_STORE_CORRUPT` (`{ path, reason: 'parse-failed', got: 'unknown key' }`). Up to 6.0.0 it was ignored, so a ban kept under a misspelt `Assignments` lifted, and the next write dropped the key. |
| `policyOrder` is not a list of strings | Throws `IAM_FILE_STORE_FIELD_INVALID` with `field: 'policyOrder'`: under `first-applicable` the order decides, so it is not guessed. |
| `policies`, `roles`, `assignments` or `attributes` field is not an object | Throws `IAM_FILE_STORE_FIELD_INVALID` (`{ field, got }`). Treating a corrupt `policies` field as `{}` would report zero policies, which reads as "no denies exist"; a corrupt `assignments` or `attributes` would take away what those denies look at. |
| One malformed policy row | Reported, then throws `IAM_UNREADABLE_POLICY`. |
| One malformed role row | Reported, then throws `IAM_UNREADABLE_ROLE`. No part of the catalog loads. |
| A valid policy or role row whose `id` is not its key | Reported and thrown the same way, with the key as the id in the error. Reads go by key and the engine keeps one role per `id`, so a role copied under a new key that kept the old `id` stood in for the original. |
| One malformed assignment **entry** | Reported with its index, and the whole row moves into `corruptAssignments`, keyed by subject. Serving the entries that did parse is what turns a `targets.roles` deny into an allow. |
| One malformed attributes row | Moved into `corruptAttributes`, keyed by subject. |

Every dict is `Object.create(null)`, so a subject id of `__proto__` cannot read
`Object.prototype` back or pollute it through a setter assignment.

A subject in `corruptAttributes` makes `getSubjectAttributes` **throw** until an
admin `setSubjectAttributes` repairs the row. A subject in `corruptAssignments`
makes `getSubjectRoles` and `getSubjectScopedRoles` throw, and `assignRole`,
`revokeRole` and `updateAssignmentScope` refuse: an incremental edit would write
back a row missing the entry nobody could read. Repair that one by editing the
file — the raw row is still there.

The raw corrupt value is written back out verbatim on every write
(`_serializableState`, `src/adapters/file/index.ts`) and the marker itself
never reaches the file — otherwise an unrelated write would quietly repair a
store the adapter had refused to read, and the `Map` would serialise as `{}` (it
has no enumerable own properties). `deleteRole` cannot sweep a corrupt row for
the same reason, and reports each one it had to skip instead of implying it
swept them.

### Attribute reads are copied

`getSubjectAttributes` (`src/adapters/file/index.ts`) returns
`iamCopyAttributes(s.attributes[id])`, not the cached object itself. That
matters more here than on any other adapter: the shared state *is* the store,
and every write serialises the whole of it — an edit to a returned bag would
have reached disk on the next write of any kind, for any subject. The copy is the same
one-level-into-each-value rebuild described in §3, so nothing mutable is shared.
Measured: pushing to a returned `groups` array and reassigning a returned scalar
both leave the stored bag intact.

`setSubjectAttributes` copies the other direction too (`index.ts`): the
patch goes through `iamCopyAttributes` before it is merged onto the stored bag,
so an array you pass in and then mutate does not follow into the store.

### Write durability

```mermaid
stateDiagram-v2
    [*] --> Queued: _mutate chains onto the shared chain
    Queued --> Based: _base stats, rereads a changed file
    Based --> Drafted: apply on draftOf(state)
    Drafted --> Writing: _writeState
    Writing --> Based: store changed since the base, attempt under 5
    Writing --> Refused: store changed, fifth attempt
    Writing --> Swapped: writeFile tmp + rename ok
    Writing --> Failed: driver threw
    Swapped --> [*]: the draft becomes the shared state
    Failed --> [*]: the shared state is as it was
    Refused --> [*]: throws IAM_FILE_STORE_CHANGED
```

With `rename` available, `_writeState` (`src/adapters/file/index.ts`) writes
`${path}.${base36-time}-${random}.tmp` and renames it over the store. A crash
mid-write leaves the previous file intact instead of a truncated one that would
load as zero policies — that is, as if every deny had been deleted. Without
`rename` the adapter writes in place, which a crash can truncate; this is
documented on `IamFile.IFS.rename` and is the reason to pass the real
`node:fs/promises`.

The rename gives the store the temp file's mode, owner and group, so with
`stat` and `chmod` available `_writeState` reads the store's first
(`_storeOwnership`: `0600` and no owner when there is no store yet). It creates
the temp file with the owner's bits alone (`mode & 0o700`), so no group or
other user can read it before its group is right, as long as the driver's
`writeFile` honours `mode`. `_takeOwnership` then compares the temp file's
`uid` and `gid` with the store's. When they differ it tries `chown` to the
store's owner and group, which only root may do, then to the process's own
user with the store's group, which a member of that group may do. The mode set
with `chmod` before the rename is the store's, or the store's without its group
bits (`& ~0o070`) when the group could not be kept or `stat` reports no `gid`.
The temp file's group is the process's, or the folder's on macOS and BSD and
under a setgid folder, so keeping the group bits there made a store at `0640`
readable by another group. Without the pair the temp file gets the driver's
default, which was `0644` under umask `022` for a store kept at `0600`. An
error from `stat` other than `ENOENT`, or from `chmod`, fails the write; a
refused `chown` does not, it narrows the mode. ACLs and extended attributes
are not copied. Without `rename`, a write in place keeps an existing store's
mode, owner and group, and a new store is created `0600` when the driver has
the pair.

A write builds its change on a copy (`draftOf`, `_mutate`,
`src/adapters/file/index.ts`) and makes the copy the shared state only after
the rename, so a read in between answers from what is on disk, and a **failed**
write leaves nothing in memory. Up to 6.0.0 a write changed the cache first:
a read in between answered from a write that could still fail, and a failed
write discarded the cache, so a write queued behind it rejected with
`IAM_FILE_STATE_DISCARDED`. That code is no longer thrown by the file
adapter; a queued write now starts from the file and lands. Before the discard
was added, a rejected write even stayed in memory and an unrelated later write
committed it to disk.

### Concurrency

The shared queue serialises writes in the realm, so one write/rename pair
completes before the next begins, and at most one `.tmp` file exists at a time.
Each write starts from `_base`, so writes through two adapters over one file in
one process both land.

Across processes there is no lock. A write stats the store before it writes its
temp file, and again before the rename when the driver has `unlink`; when the
store's stamp is not its base's, it removes the temp file and starts over from
the file as it is, up to `MAX_WRITE_ATTEMPTS` (5), then throws
`IAM_FILE_STORE_CHANGED` (`{ path, attempts }`, 409) and writes nothing. So a
write from a process that read the file before another's revoke does not put
the grant back. A write that lands between the last stat and the rename can
still be lost, and a write in place by another program that keeps the size
within the mtime's resolution is not seen. Up to 6.0.0 two adapters on one path
each rewrote the whole file from their own copy.

---

## 5. `IamHttpAdapter`

`@gentleduck/iam/adapters/http` — `src/adapters/http/index.ts`.

Delegates storage to an HTTP service the operator runs. The adapter owns
transport concerns — timeout, retry, circuit breaker, SSRF defence, body caps,
row narrowing — and owns no data.

```ts
import { IamHttpAdapter } from '@gentleduck/iam/adapters/http'

const adapter = new IamHttpAdapter({
  baseUrl: 'https://iam.example.com/access',
  allowedHosts: ['iam.example.com'],
  headers: async () => ({ Authorization: `Bearer ${await token()}` }),
  timeoutMs: 5_000,
  retries: 2,
})
```

### 5.1 The wire protocol

Paths are appended to `baseUrl` verbatim, so a mount prefix in `baseUrl`
(`/access` above) carries through. Ids are `encodeURIComponent`-escaped path
segments. Every request carries `Content-Type: application/json`, unless
`headers` names a `Content-Type` in any case, which is then sent alone, plus
whatever else `headers` supplies. Every request is sent with `redirect: 'manual'` and, where
the platform's `Request` takes it, `cache: 'no-store'`, which the adapter asks
once, of a `Request` it never sends; workerd before compat date 2024-11-11
throws on that field. `cache: 'no-store'` reaches only the platform's own
fetch cache, not a proxy or CDN in front of the server, so the server must
answer every request, a 404 included, with `Cache-Control: no-store`. A redirect, a 3xx or an `opaqueredirect`'s status 0, is
refused with `IAM_HTTP_REDIRECT_REFUSED`: not followed and not sent again. Up
to 6.0.0 the adapter sent `redirect: 'error'`, which workerd refuses, and no
`cache` field, so Next's Data Cache under `fetchCache = 'default-cache'` kept
its reads and a revoke never reached the checks.

| Call | Request | Expected response |
| --- | --- | --- |
| `listPolicies` | `GET /policies` | JSON array of policy rows |
| `getPolicy` | `GET /policies/{id}` | policy row; **404 means `null`**, not an error |
| `savePolicy` | `PUT /policies`, body = the full policy JSON | any 2xx |
| `deletePolicy` | `DELETE /policies/{id}` | any 2xx |
| `listRoles` | `GET /roles` | JSON array of role rows |
| `getRole` | `GET /roles/{id}` | role row; 404 means `null` |
| `saveRole` | `PUT /roles`, body = the full role JSON | any 2xx |
| `deleteRole` | `DELETE /roles/{id}` | any 2xx — **and the server must drop the role's grants, and its id from every other role's `inherits`** |
| `getSubjectRoles` | `GET /subjects/{id}/roles` | JSON array of **unscoped** role id strings — every element, or the read throws |
| `getSubjectScopedRoles` | `GET /subjects/{id}/scoped-roles` | JSON array of `{ role, scope, attributes?, startsAt?, expiresAt? }`, `role` and `scope` non-empty strings — every element, or the read throws. `attributes` is a flat bag or `null`; `startsAt` and `expiresAt` are RFC 3339 text with a zone (`2027-01-05T00:00:00.000Z`) or `null`. Other fields are ignored |
| `getSubjectGrantBoundary` | `GET /subjects/{id}/scoped-roles` again | read as for `getSubjectScopedRoles`; answers the earliest `startsAt` / `expiresAt` ahead of a clock read before the request, or `null`. Not sent under `storesGrantWindows: false`. Since 6.1.0 |
| `assignRole` | `POST /subjects/{id}/roles`, body `{"roleId":"...","scope":"..."}` | 2xx — **and a 4xx when the role is not stored** |
| `revokeRole` | `DELETE /subjects/{id}/roles/{roleId}` plus `?scope=<encoded>` when scoped | 2xx. No `scope` param means remove the role in every scope. |
| `updateAssignmentScope` | `PATCH /subjects/{id}/roles/{roleId}`, body `{"fromScope":"..."\|null,"toScope":"..."\|null}` | `{"moved":true}`, or `{"moved":false}` with nothing written when no such grant is held. The server moves exactly that grant in one transaction, keeping its window and attributes. Any answer with no boolean `moved` throws `IAM_ENGINE_SCOPE_MOVE_FAILED`, `reason: 'unread'`; a 404 or 405 from a server without the route throws `IAM_HTTP_RESPONSE_ERROR`. Since 6.1.0; up to 6.0.0 the engine sent a `DELETE` and then a `POST`, which lifted a ban between them. |
| `getSubjectAttributes` | `GET /subjects/{id}/attributes` | JSON object whose values are scalars, arrays of scalars or flat records of scalars |
| `setSubjectAttributes` | `PATCH /subjects/{id}/attributes`, body = the partial bag | 2xx — the server **merges**, it does not replace |

**A subject's grant list is read whole or not at all.** The three subject reads
parse strictly: `getSubjectAttributes` refuses a bag with any value the column
above does not allow, and `getSubjectRoles` / `getSubjectScopedRoles` reject the
*element* that will not parse rather than returning the elements that did. Answering with the readable
half is the failure mode the file store's `corruptAssignments` exists to
prevent, and it is worse over HTTP because the payload is remote: a role is not
allow-only, so the entry that went missing may be the one a `targets.roles` deny
names, and the request is then allowed with nothing logged. The endpoints are
disjoint, so a row carrying no `scope` on `/scoped-roles` is the server mixing
them up, not a global grant, and it throws for the same reason. A *catalog* role
row from `GET /roles` that will not parse is refused as well, with
`IAM_UNREADABLE_ROLE`, as it is on every other adapter (§1.3).

**A scoped grant carries its terms.** Each `/scoped-roles` row is read with its
`attributes` and its window, as the Drizzle adapter reads a grant row
(`parseHttpSubjectScopedRoles`). A grant is live in `[startsAt, expiresAt)`, a
missing or `null` bound open, at a clock read once after the answer, and a
grant that is not live is left out; the rest go to the engine with their bags,
so `subject.grants` and `subject.scopedRoles` read them as on Drizzle. A bound
that is not RFC 3339 text with a zone throws
`IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID` with `reason: 'entry-window-invalid'`,
`index` and `field`: a number is refused, since epoch seconds and epoch
milliseconds cannot be told apart, and so is text with no zone, a day such as
February 30, or an hour 24. A bag `iamNarrowAttributes` refuses throws
`IAM_ATTRIBUTES_CORRUPT` with `adapter: 'http'`, `reason: 'not-object'` and
`index`, and the engine denies the subject. Since 6.1.0. Up to 6.0.0 both were
dropped, so a deny that reads a grant's `suspended` never fired and a grant
whose window had ended kept granting, unless the server left it out itself.
`GET /subjects/{id}/roles` answers ids, which carry no window, so the server
must still leave out a global grant that is not live. `getSubjectGrantBoundary`
reads `/scoped-roles` once more, with a clock read before the request, and
answers the earliest bound ahead of it, so the engine ends a cached subject when
a grant ends or starts. That is one more request per subject the engine loads.
Under `storesGrantWindows: false` it sends nothing and answers `null`, and a
grant answered with a window throws with `reason: 'entry-window-undeclared'`,
since no boundary would end the cache entry for it.

`src/adapters/http/__tests__/http-compliance.test.ts` contains
`makeReferenceServer()`, a complete implementation of the above that the full
compliance matrix is run against. It is the specification of the two obligations
this adapter cannot enforce itself: `DELETE /roles/{id}` strips the deleted role
from every subject's assignments and from every other role's `inherits`, and
`POST /subjects/{id}/roles` answers 422 when `roleId` names no stored role. Both are part of the contract; the adapter
surfaces the non-2xx as a throw.

**Auth** is `headers` and nothing else: a `Record<string, string>` or a
(possibly async) function returning one, merged over `Content-Type` on every
request. Headers that are not a plain object with own enumerable keys, such as
a `Headers` or a `Map`, a name that is not an HTTP token, and a value holding a
control character other than tab, DEL, or a character above U+00FF are refused
with `IAM_HTTP_OPTION_INVALID`, naming the header and never its value. Up to
6.0.0 such headers were spread into a plain object, which dropped their fields. The internal request type deliberately carries no per-call `headers`
field — the wide `HeadersInit` type had three shapes and the merge handled one
of them by spreading, so a `Headers` instance carrying `Authorization` spread to
`{}` and the write went out unauthenticated with nothing to see.

**Response handling.** A `>= 500` is thrown as *transient* (a read retries it,
a write is not sent again; §5.4); any
other non-2xx throws `IAM_HTTP_RESPONSE_ERROR` (`{ status, body }`) after reading
at most 4 KB of the body and cutting `body` to 200 characters
(`readBodyCapped`, `src/adapters/http/index.ts`). Success bodies are read
through `readJsonCapped` with a 4 MiB cap: a body of exactly 4 MiB is read,
and one byte more stops the read and throws `IAM_HTTP_RESPONSE_TOO_LARGE`
(`{ capBytes }`). A response from a custom `fetch` with no body stream is held
to the same cap. `204`, `205` and an empty body yield `undefined`. A list endpoint that answers a non-array is reported, and
the read throws `IAM_HTTP_LIST_INVALID` (`{ path, got }`): read as an empty list,
an unreadable `/policies` would drop every deny while the role grants stayed. A
subject endpoint that answers the wrong shape throws, naming the subject and what
it got.

### 5.2 Numeric options, validated at construction

Commit `ebc38e8a` moved these from `config.x ?? default` to a checked read
(`_number`, `src/adapters/http/index.ts`), because the silent failures were
severe. `retries: NaN` made `while (attempt <= this._retries)` false
immediately, so `_fetchWithRetry` issued **no request at all** and then threw
the `lastError` it never assigned — `undefined`, cast to `Error` on the way out.
A read that never happened, reported as a thrown `undefined`. `NaN` arrives the
ordinary way: `Number(process.env.IAM_HTTP_RETRIES)` on an unset variable.
`timeoutMs: NaN` is the same shape one layer down — `setTimeout(fn, NaN)` fires
next tick, so every request aborts before it can answer — and
`circuitBreakerThreshold: 0` opens the breaker on a request that has not failed.

| Option | Default | Bound | Integer |
| --- | --- | --- | --- |
| `timeoutMs` | `5_000` | `>= 0` (`0` disables the adapter timeout) | no |
| `retries` | `2` | `>= 0` | yes |
| `backoffMs` | `100` | `>= 0` | no |
| `circuitBreakerThreshold` | `5` | `>= 1` | yes |
| `circuitBreakerCooldownMs` | `30_000` | `>= 0` | no |

`storesGrantWindows` is the one boolean option: `false` tells the engine the
server keeps no grant windows. It changes no move, since the adapter moves a
grant itself, in one `PATCH`. A value that is not a boolean throws the same
`IAM_HTTP_OPTION_INVALID`.

`undefined` takes the default; anything else must be a number the adapter can
act on. The throw is at construction, beside the base-URL validation, because
that is where an operator can still see it. It is `IAM_HTTP_OPTION_INVALID`, and
`meta` says what was wrong:
`{ field: 'retries', got: 'null', constraint: 'finite integer >= 0' }`.

One entry in that table deserves spelling out: **the breaker has no disable
switch.** `circuitBreakerThreshold` is read through
`_number(..., { integer: true, min: 1 })` (`src/adapters/http/index.ts`), so
`circuitBreakerThreshold: 0` throws the same `IAM_HTTP_OPTION_INVALID`. There are
`_cbThreshold <= 0` branches inside `_circuitState` and the trip check, but no
accepted config value reaches them; they are a total function
over the field, not a supported off switch. To make the breaker effectively
inert, set a high threshold.

### 5.3 SSRF and path-segment defences

`_validateBaseUrl` (`src/adapters/http/index.ts`) requires `http:` or
`https:`, refuses a `baseUrl` carrying a query string or fragment, strips one
trailing slash, refuses a hostname in a
private, loopback or reserved range (IPv4 `0.0.0.0/8`, `10.0.0.0/8`,
`100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`,
`192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
`198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`; IPv6 `::`,
`::1`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`, `100::/64`,
`2001:2::/48`, `2001:db8::/32`, `3fff::/20`, `5f00::/16`, and every form that
carries an IPv4 address) unless
`allowPrivateHosts: true`, and — when `allowedHosts` is set — requires a match.
Allow-list matching normalises both sides — lower-cased, FQDN trailing dot
removed, IDN punycoded; a bare host entry matches any port, a `host:port` entry
matches only that port, the scheme's default included, so `example.com:443`
matches `https://example.com`. Up to 6.0.0 it was compared with the URL's own
port, empty for the default, so such an entry never matched and construction
refused its own host. Omitting `allowedHosts` warns once per
process. DNS names are not resolved (that would need sync I/O at init), so a
name pointing at a private address is constrained only by `allowedHosts`.

A user or password in `baseUrl` is sent as given, and warned about once: Node
and workerd refuse such a URL, so every request fails there. `_safe` takes both
out of every error the adapter throws, its message, own fields and causes, as a
copy with the same prototype, code and transient mark, so `onError` and
`healthCheck().lastError` never quote them. It also strips the user and password
of any URL in those texts, however many slashes follow its scheme. It fails
closed: an object more than eight levels down becomes `'[redacted: too
deep]'`, and one met twice, as in a cycle, is its copy. The retry rules read
the error before it is copied. An unparseable `baseUrl` is quoted in
`meta.baseUrl` with everything before its last `@` taken out but an `http:` or
`https:`.

`assignRole` also refuses, before any request, a scope over 1024 units and a
grant whose revoke URL, `baseUrl` included, would pass `MAX_REVOKE_URL_BYTES =
8192` (`reason: 'url-too-long'`). The revoke carries the subject, the role and
the scope in its URL, and a BMP character outside ASCII takes 9 bytes there,
so a 1024-unit CJK subject and scope made an 18 KB URL that Node's server
answers with 431, and the grant could not be revoked by its scope. A cap in
`segment()` would have broken reads of ids already stored, and would not bound
the sum of three. `revokeRole` measures nothing.

`segment()` (`src/adapters/http/index.ts`) refuses an empty id, a `/` or
`\`, an all-dots segment, and anything over `MAX_ID_LENGTH = 1024` before
encoding. Encoding alone is not enough: `encodeURIComponent` leaves `.` alone,
and servers differ on whether they decode `%2F` before routing. The length cap
lives in `segment` rather than on the five read methods because the sibling
writes had no cap at all — an over-long id wrote fine and every later read of it
answered `null`, `[]` or `{}` with nothing logged. The `{}` was the sharp end: a
rule denying on `attributes.suspended === true` evaluated as though the
attribute were absent, so a guard meant to bound a URL was quietly retiring deny
rules. `assertReadableId` extends the same checks to `savePolicy`/`saveRole`,
which PUT to a collection URL, and to the role id in `assignRole`'s body. None of
the three reaches `segment` by itself. An id, or a scope in `assignRole`'s body
or `revokeRole`'s query, that holds half of a surrogate pair is refused too, with
`reason: 'not-well-formed'`: such text has no UTF-8 form, so `encodeURIComponent`
threw a bare `URIError` on it, in 6.0.0 as well. This holds for revokes and
deletes. The SQL and Redis adapters look such an id up as its U+FFFD form; this
adapter does not send that form, since it names another id.

### 5.4 Retry and the circuit breaker

Retries apply to *transient* failures only: `>= 500`, network errors, and a
per-request timeout. 4xx is never retried. The timeout covers the body: the
timer stays armed until `_fetchOnce` has read it, the capped read of an error
body included, so a body that stalls after the headers is aborted at
`timeoutMs` and retried like a request that got no answer. A 4xx, or a body
that arrives whole but is not JSON, is an answer: it is not retried, and the
breaker counts it as a success. A write (any request with a method) is sent
again only when it cannot have reached the server (`neverSent`): it failed
before the request went out, as a `headers()` that throws does, or the error, or
the `cause` that Node's fetch wraps it in, is `ECONNREFUSED`, `ENOTFOUND` or
`EAI_AGAIN`. Once any status has come back, a 5xx included, and after
`ECONNRESET`, `ETIMEDOUT`, `UND_ERR_SOCKET`, an abort or a `TypeError` with no
such cause, the server may have applied it: a gateway answers 502 or 504 after
the origin applied the write, and a second copy could land after a later write,
such as a grant after its revoke. 6.0.0 sent a write that got a 5xx again, so a
revoke sent during the backoff was undone. The error is thrown as it was once
the retries ran out. A write has one deadline, `timeoutMs` from the call's
start, across all its tries, on the steady clock: no try and no backoff
starts past it, and with `timeoutMs: 0` a write is tried once. One case still sends a write twice, in 6.0.0 as now. A
custom `fetch` that retries by itself can have its first try applied and its
second refused, and `neverSent` then reads the `ECONNREFUSED` as a request that
never left, so such a `fetch` must not retry writes. A write the timeout aborted
is not sent again, but it may still land on the server later, so a read made
right after the timeout can miss it. The breaker counts a 5xx as a failure and a status below
500 as an answer, whatever then happens to the body. The sleep before
retry N is `min(backoffMs * 2^N, 60_000)` plus jitter of up to
`min(backoffMs, 5000)`, where N counts from **zero** (`index.ts`) — so the
first retry waits `backoffMs` itself, 100 ms by default, not double it; the
cap keeps a misconfigured retry count from driving the delay past `setTimeout`'s
range.

```mermaid
stateDiagram-v2
    [*] --> closed
    closed --> open: failed requests in a row reach threshold
    open --> open: request rejected immediately, cooldown not elapsed
    open --> halfOpen: cooldown elapsed
    halfOpen --> closed: probe succeeded
    halfOpen --> open: probe failed
    halfOpen --> halfOpen: concurrent caller rejected, probe in flight
```

A request counts as failed once, after its retries, whatever made it fail: a
`headers()` that throws counts too, and so does a read whose body was cut off
after the status on its last attempt. An answer counts as a success: a 2xx or
4xx, the error a body turns out to be, and the status below 500 of a write. When the
caller's own signal (`readOpts.signal`, the engine's `adapterTimeoutMs`) has
aborted, `_fetchWithRetry` stops without a retry, since every later attempt
would fail on the same signal. It then counts a failure if no status had come
back and a success if one had, which is how calls the caller gave up on were
counted before the body was part of the attempt. While the circuit is open every call rejects
with `IAM_HTTP_CIRCUIT_OPEN` (`{ state: 'open' }`). In half-open, exactly one probe
is allowed through, and concurrent callers reject with the same code and
`{ state: 'half-open-busy' }`. A probe that still has no answer one cooldown
after it went out counts as failed when the next call comes, and the circuit
opens again, so a request that hangs, as a write may with `timeoutMs: 0`,
cannot hold the probe's place. The cooldown and the probe are timed on a steady
clock (`iamSteadyNow`); up to 6.0.0 the wall clock was used, so a clock stepped
back kept the circuit open. A success resets the failure count and clears the
open timestamp.

`IReadOptions.signal` is honoured here and nowhere else: it is combined with the
timeout signal, so whichever aborts first wins. `_fetchOnce` races the fetch and
each read of the body against that signal (`untilAborted`) and cancels the body
once it aborts, rather than relying on `fetch` to end the request: Node's own
`fetch`, given `redirect: 'error'` as 6.0.0 sent it, dropped the signal of a
request whose body was being read once a garbage collection ran, and the read
then outlived both timeouts. The race stays, whatever `fetch` does. A response that arrives after the abort has its body cancelled too.
The timer and the signal are set up before `headers()` is awaited, and that wait
is raced against them as well, so a token source that never answers ends at
`timeoutMs`, and a call whose signal ends first sends nothing. Up to 6.0.0 they came after it, and a hung token
source held the probe's slot, so every check was refused as `half-open-busy`.

---

## 6. `IamRedisAdapter`

`@gentleduck/iam/adapters/redis` — `src/adapters/redis/index.ts`.

Hashes for the catalog, one set per subject for grants, one string per subject
for attributes.

```ts
import { Redis } from 'ioredis'
import { IamRedisAdapter } from '@gentleduck/iam/adapters/redis'

const adapter = new IamRedisAdapter({
  client: new Redis(process.env.REDIS_URL!),
  keyPrefix: 'iam:',
  onPolicyError: (err, ctx) => log.error({ rowId: ctx.rowId }, err.message),
})
```

`IamRedis.IConfig` (`src/adapters/redis/index.ts`): `client` (required),
`keyPrefix`, `onPolicyError`, `migrateLegacyAssignments`. `IamRedis.ILike`
is the minimal client surface — `get set del hset hget hdel hkeys hvals
hgetall sadd srem smembers`, plus optional `eval` and optional `keys`, so the
package takes no hard dependency on a client. ioredis satisfies it, its `Cluster`
too. node-redis v4+ needs a small wrapper, because it spells the commands `hSet`,
`hGetAll`, `sAdd`.

### 6.1 Key layout

With `p` = `keyPrefix ?? ''`:

| Key | Type | Contents |
| --- | --- | --- |
| `${p}policies` | hash | field = policy id, value = JSON policy |
| `${p}policy-order` | hash | field = policy id, value = its place in the order saved, from `1` (since 6.1.0) |
| `${p}roles` | hash | field = role id, value = JSON role |
| `${p}assignments:${subjectId}` | set | members are `roleId` + `NUL` + `scope` |
| `${p}attrs:${subjectId}` | string | JSON attribute bag |

**Policy order.** A hash keeps no order: ioredis builds the `HGETALL` reply as
an object, whole-number fields first, and a server answers a hash too large for
a listpack in hash-table order. So each policy has a place in
`${p}policy-order`, and `listPolicies` reads both hashes together and sorts by
it, policies without one after, in `HGETALL`'s order; a place that is not a
whole number from 1 throws `IAM_UNREADABLE_POLICY`.

With `eval`, `savePolicy` is one script over both hashes (`_SAVE_POLICY`): a
policy not stored loses any place a delete left for its id, every stored policy
without a place gets the next one in the order an object lists the fields
(whole-number ids ascending, then the rest as `HKEYS` answers, which is how
6.0.0 listed them), then the row is written and a new policy takes the next
place. Redis does not undo a script that fails part way, so the older policies
are placed before the row is written. `deletePolicy` is one script too. On an
ioredis `Cluster` the adapter sends them only when both keys, with the client's
`keyPrefix` in front, hash the same text, which takes a hash tag in the prefix
such as `{iam}:`; a server that answers `CROSSSLOT`, `NOPERM` or an unknown
command has run nothing, and the adapter takes the slow way.

The slow way, without `eval`, runs the same steps as separate commands,
serialised in this process on the order key, reads from the master: it places
the older policies, then writes the row, and places it last when `HSET` created
it, or when it reports the row there and finds no place for it. A failure part
way leaves at most the new policy unplaced, listed last. Another process can
land between the commands, so two processes saving at once can share a place;
under `first-applicable` with several writers, give the client `eval`. A delete
the slow way removes the row first, so a failure leaves a place that
`listPolicies` passes over, where the other order would list a deny last.

**No key is ever given a TTL.** The adapter issues no `EXPIRE`, `PEXPIRE` or
`SETEX`; everything it writes is permanent until revoked or deleted. Cache
expiry in this package belongs to the engine's own `cacheTTL` and to the Redis
*invalidator* — a separate module, documented in
[`operations.md`](./operations.md).

**Member encoding.** `_encodeAssignment` joins role and scope with
`\0`. A NUL in either half is refused outright, because it is the separator: a
space-separated encoding once let `'admin user'` round-trip as
`('admin', 'user ')`. An empty scope is refused at the encoder as well as at the
shared boundary, since the empty string is exactly how this encoding spells "no
scope" — a literal empty scope would decode as a global grant. `_decodeAssignment`
splits on the first NUL; an empty tail (`role\0`) and no separator at
all both decode as global. Role ids validate against control characters
(`src/core/validate/validate.ts`), so `saveRole` refuses a NUL id rather
than storing a role that `assignRole` would then refuse to grant.

**Prefix rules.** The prefix is free text and appears literally in every key.
The one place it meets a *pattern* is the `deleteRole` sweep, and there it is
escaped: `globLiteral` backslash-escapes `\ * ? [ ]`, the metacharacters
Redis's `SCAN` and `KEYS` matchers understand. On ioredis the client's own
`keyPrefix` goes in front of it in that pattern, escaped the same way, because
ioredis adds it to every key a command takes but not to a pattern.

```ts
function globLiteral(text: string): string {
  return text.replace(/[\\*?[\]]/g, (ch) => `\\${ch}`)
}
```

Commit `11f6057a` is why. A prefix of `app[1]:` interpolated raw turns `[1]`
into a character class: the sweep then misses every key it owns — cascading
nothing, silently — and matches `app1:assignments:*`, a **different tenant's
namespace**, where it removes that tenant's grants of the same role id. Two
failures at once, neither of which raises anything. One prefix pair is left that
escaping cannot help, since the overlap is literal: with `keyPrefix: 'iam:'` the
sweep is `iam:assignments:*`, whose trailing `*` matches any suffix, so an
adapter at `keyPrefix: 'iam:assignments:'` had all of its keys inside the first
adapter's sweep, and a root at `iam:` took that tenant's bans. A prefix that
holds `assignments:` is therefore refused at construction with
`IAM_ENGINE_INVALID_CONFIG` (`field: 'keyPrefix'`). Up to 6.0.0 it was taken.

### 6.2 `deleteRole` and the sweep

```ts
async deleteRole(id: string): Promise<void> {
  await this._client.hdel(this._rolesKey(), id)
  let rewrite: { error: unknown } | undefined
  try {
    await this._disinheritEverywhere(id)
  } catch (error) {
    rewrite = { error }
  }
  await this._revokeEverywhere(id)
  if (rewrite !== undefined) throw rewrite.error
}
```

`_disinheritEverywhere` rewrites every role that inherits the deleted one, also
when the client has no `keys`. `_revokeEverywhere` then lists every key matching
`${globLiteral(prefix)}assignments:*` and, for each key, reads the members,
filters those whose decoded role matches, and `SREM`s them — each key's rewrite
going through `_runSerialised` so a concurrent `assignRole` on that subject
cannot land between the read and the removal. It is a whole-keyspace sweep,
which is acceptable because deleting a role is an admin-rate operation and never
on a request path. A reverse index was rejected as the alternative: it would
cascade only for grants written after the index existed and silently miss every
older one.

The edges go first because the sweep takes a while. A role saved again under the
id meanwhile goes to every holder the sweep has not reached yet, and with the
edges still in place it also went to everyone holding a role that inherited the
old one. The sweep runs whatever the rewrite did: up to 6.0.0 the rewrite threw
at the first role row it could not read, and that throw kept every grant of a
role that was already gone. When both fail, the sweep's error is thrown, since
it is the one about grants that may remain. Drizzle and Prisma remove the grants
first, but there each removal is one statement, not a walk over the keyspace.

Neither step stops at the first thing it cannot do. `_disinheritEverywhere`
reports a role row it cannot read, rewrites the others, and throws the first
error at the end. `_revokeEverywhere` goes on past a node whose listing fails, a
`SCAN` that fails part way (`scanAll` answers the keys its earlier pages found,
with the error), and a set it cannot read or write, such as another app's string
key that answers `WRONGTYPE`. It reports every doubt, and up to ten of the sets
it could not sweep, in a `finally`, and then throws the first error. Up to 6.0.0
the first such failure ended the sweep, and the reports with it.

`_disinherit` writes a role back only over the row that was read, through
`_setFieldIfHeld`. With `eval` that is `_SET_IF_HELD_LUA`, an `HGET`, a compare
and an `HSET` in one script, which answers `1` when it wrote and otherwise what
the field holds. It does not answer what the field held, because a row that is
not UTF-8, written by another client, never equals what was read in the script
but reads back the same, so that answer would look like a write. `_disinherit`
reports such a row and throws at once. Without `eval`, or when the server
refuses the script (`isEvalRefused`: `NOPERM`, or `ERR unknown command`), it is
`_setFieldIfReadAgain`, `_latestField` just before the `HSET`, which leaves a
`saveRole` that lands between those two commands lost. A `deleteRole` of that
role that lands there is undone by the `HSET`, which creates the field again and
answers 1, so the outcome says `created`. `_removeStoredAgain` then reads the
row again, `HDEL`s it while it holds what was written, and reports it either
way, which leaves a `saveRole` that lands between that read and the `HDEL`
removed with it. Up to 6.0.0 `deleteRole` sent no `EVAL` here, so a refusal does
not make it reject: once that write has run, `_warnEvalRefused` warns once per
adapter, and the script is tried again on each later write, so granting `+eval`
closes these races. Any other error of the script is thrown,
`ERR ACL failure in script` among them, which is how Valkey 9 answers a command
inside it that the ACL forbids. A `NOPERM` for a key is taken for a refusal, and
the write without `eval` then throws with the same `NOPERM`. `_disinherit`
reports every write it could not make before it throws, as it reports its other
failures. A row that changed since it was read is rewritten from what it holds
now, `REWRITE_TRIES` (5) writes at most, and then the row is reported and the
rewrite throws. A row that is gone when it is read again stays gone. Up to 6.0.0
the rewrite wrote the copies it read at the start back, so a `saveRole` that
landed meanwhile was undone, a permission it took away included, and a role
deleted meanwhile was stored again.

How it lists the keys depends on the client (`_assignmentListers`). The adapter
tells ioredis from a wrapper by its `isCluster` and `options` members.

- ioredis `Redis`: `SCAN` with `MATCH` and `COUNT 1000`, following the cursor
  back to `0`, so the server serves other clients during the walk. The client's
  own `keyPrefix` goes in the pattern and comes off each name found, because
  ioredis adds it to every key a command takes but not to a pattern.
- ioredis `Cluster`: the same `SCAN` on every master in `cluster.nodes('master')`,
  through that master's own client, because a command without a key goes to one
  master. `clusterMasters` first checks that the client's `slots` map gives every
  slot to one of those masters.
- Anything else: the client's `keys`, with the pattern above as it is. A
  wrapper's `keys` must answer every matching key on every node, named as its
  other methods take them.

Before 6.1.0 the sweep sent `KEYS` through the client. Behind an ioredis
`keyPrefix` it found no set at all, and on a `Cluster` only one master's, and
the grants it missed came back with the role id.

So on ioredis the Redis user needs `+scan` now. Without it `deleteRole` rejects
with `NOPERM` after the role is gone: grant it and call `deleteRole` again. The
`inherits` rewrite sends `_SET_IF_HELD_LUA` on every client that has `eval`, and
`+eval` closes its race; a server that refuses the script gets the write without
`eval`, and `deleteRole` does not reject for that. The Redis adapter page shows
how to find the former holders of a role that was deleted on 6.0.0 and saved
again since.

The sweep cannot see a grant that is not there yet. `assignRole` checks the role,
then `SADD`s, and a `deleteRole` from another process can run its `HDEL` and its
whole sweep in between. That grant outlived the role, and whoever created the id
again handed it back. So `assignRole` reads the role again after the `SADD`, in
the same `_runSerialised` task, and when it is gone `SREM`s the member it added
and throws `IAM_ROLE_NOT_FOUND`. Because `deleteRole` removes the role before it
sweeps, every grant falls on one side: added before the second read finds the
role gone, so the sweep runs after it and removes it, or added after, so the
second read takes it back. Not one Lua script over both keys, which on Redis
Cluster fails unless they share a hash slot.

Drizzle and Prisma do the same with their own statements where no foreign key
refuses the grant. Their `deleteRole` deletes the grants first, so a failed role
delete leaves the role without holders, then the role, then the grants again. A
grant stored before that last delete goes with it, and one stored after finds
the role gone when `assignRole` or `assignRoleMany` reads it again
(`_refuseIfRoleGone` in drizzle), which drops it and throws
`IAM_ROLE_NOT_FOUND`. A batch refused there keeps the rows of its other roles,
as any batch that fails part way may; the engine invalidates every row it was
asked for. Each statement commits on its own, so this holds across connections.
Inside a transaction of the caller's, the role delete is not seen until it
commits, and without the key a grant can then outlive the role.

`keys` is optional on `ILike`. When a client that is not ioredis does not expose
it, the role is deleted and the grants are **not**, and the adapter says so through
`onPolicyError` with `rowId: 'roles:<id>'` rather than leaving orphans
unmentioned:

```
the role was deleted but its grants were not: this client exposes no `keys`, so the assignment
sets cannot be enumerated. Revoke them explicitly, or pass a client (ioredis, node-redis v4+)
that implements it.
```

`SCAN` is not part of `ILike`, because its cursor and options differ between
ioredis and node-redis, while `keys(pattern)` is spelled identically on both. The
adapter calls `scan` only on a client it knows as ioredis.

When the sweep cannot be sure it saw every set, it reports through
`onPolicyError` with `rowId: 'roles:<id>'` too. It does so after sweeping what it
can reach, so a throwing handler cannot cut the sweep short:

```
the role was deleted but some of its grants may not have been: <cause>. Revoke them
explicitly, or call deleteRole again once that is fixed.
```

The causes are: ioredis's own `keyPrefix` is not a string, and nothing is swept;
a `Cluster` client does not list its masters, and nothing is swept; some slot
belongs to no master the client can scan, which is the state after a master's
connection ended; `SCAN` answers in a shape the adapter does not read; listing
the sets fails or stops part way; a set cannot be read or written. A master
whose `SCAN` rejects does not stop the others, and `deleteRole` rejects with its
error once they are swept. node-redis's cluster client is not supported: the
adapter cannot see the masters behind its wrapper.

With no `onPolicyError`, both reports go to `console.warn` as
`[@gentleduck/iam:redis] unfinished sweep "roles:<id>": <message>`. They pass
the `'sweep'` kind to `iamRowErrorReporter` (`src/shared/row-error-reporter.ts`),
which changes only that line: the hook gets the same `(err, { adapter, rowId })`
as for a bad row, and every other report still reads `malformed row "<id>"`.
6.0.0 logged the report for a client without `keys` as a malformed row.

### 6.3 Serialisation and the legacy migration

`_runSerialised` chains async tasks per assignments key, so
read-modify-write sequences against one subject cannot interleave in-process.
The lock is deleted only when the stored promise is still the one that settled —
inverting that identity check drops a *concurrent* writer's lock and lets a
later write run straight into an in-flight one, which 33 tests did not notice.
Cross-process races remain: operators running multiple writer processes should
prefer a client exposing `eval`, which the migration path uses for an atomic
rewrite.

`migrateLegacyAssignments` defaults to **off**, and should usually stay off. The
legacy shape (exactly one space, no NUL) is a heuristic, not a format: a global
grant of a role whose id contains a space is indistinguishable from a scoped
grant of the prefix before that space. With migration on, `admin org1` is
rewritten to `admin\0org1` — the original destroyed, a role the subject never
held now granted in a scope that never existed. Turn it on only when every
member of every assignments set was written by an older version of this adapter.
With it on, the migration touches only members that look legacy. With `eval` a
script rewrites them in one step, and only those still in the set, so a grant
revoked in the meantime stays revoked. Without `eval` the adapter reads the set
again under its lock first. Neither issues a zero-member `SADD`/`SREM`, which real
Redis answers with an error rather than a no-op.

### 6.4 Reads and corruption

Connection failures surface on every read and on every write: they reject with
the driver's error rather than degrading to `[]`, `null` or a reported success.

A corrupt attribute blob throws `IAM_ATTRIBUTES_CORRUPT`, and `meta.reason` names
the two failure modes separately: `'parse-failed'` and `'not-object'`. `null`,
`[]`, `42` and `true` are all corruption, not emptiness — `{}` would silently
strip every ABAC condition that reads an attribute. The error is matched by its
code rather than by `instanceof`, so a duplicated copy of the package still
answers correctly.

`setSubjectAttributes` reads the existing bag so it can shallow-merge onto it,
and it distinguishes the ways that read can go wrong:

| The read | `setSubjectAttributes` |
| --- | --- |
| answers a readable bag | merges the patch onto it |
| answers an object that parses, with no key twice, but holds entries that do not read, such as a nested value 6.0.0 stored | reports through `onPolicyError`; merges when the patch names every such key, keeping the entries that read; otherwise throws `IAM_ATTRIBUTES_CORRUPT` and writes nothing |
| answers bytes that will not parse, a key given twice, or a value that is no object | reports, then throws `IAM_ATTRIBUTES_CORRUPT` and writes nothing; repair the row by hand |
| fails (driver error, dropped connection) | **rethrows**; nothing is written |

Up to 6.0.0 a corrupt blob was merged onto `{}`, so a write of any key dropped
a `suspended` that sat beside a key that did not read, and the subject was let
in. A repair now has to name each key that does not read, and the rest of the
bag is kept. A read that did not *happen* is not tolerated either, because
merging onto `{}` with no bag in hand is a full replace — every key the patch
does not name would be destroyed.

With `eval`, the merge is a compare-and-set: one script (`_SET_VALUE_IF_HELD_LUA`)
writes it only over the blob it was built on, and the merge is built again from
the new blob when another write landed between, up to five times, after which
it throws and writes nothing. Up to 6.0.0 the merge was a `GET` and a `SET`, so
a suspension another writer set in between was overwritten. Without `eval`, or
when the server refuses `EVAL`, which is warned about once, the merge is still
a `GET` and a `SET`, with that race. Measured on the current
code: with `{suspended: true, tier: 'gold'}` stored and `GET` throwing,
`setSubjectAttributes('u1', {tier: 'silver'})` rejects with the driver's error
and the stored bag is still `{suspended: true, tier: 'gold'}`. The guard is
`hasIamErrorCode(err, 'IAM_ATTRIBUTES_CORRUPT')` in the `catch`; anything else is
rethrown.

A `__proto__` key inside a stored bag is refused rather than read past, and
`listRoles`/`listPolicies` (both `HGETALL`) return a row stored under the id
`__proto__` rather than dropping it — verified against a real server, because
that is where a client's own `out[field] = value` materialisation would invoke
the inherited setter.

`listPolicies`, `getPolicy`, `listRoles` and `getRole` read a row by its hash
field, and refuse one whose `id` is another (`_policyAt`, `_roleAt`): reported
through `onPolicyError`, then thrown as `IAM_UNREADABLE_POLICY` or
`IAM_UNREADABLE_ROLE` with the field as the id. The engine holds one role per
id, so a role copied with `HSET` under a new field that kept the old id stood in
for the original, and a copied policy outlived `deletePolicy`. The `deleteRole`
sweep reads with `_safeParseRole` alone, so a row refused this way still loses
its edge to the deleted role, rather than stopping the sweep after the role is
already gone.

Redis keeps keys, fields and set members as UTF-8, where a lone surrogate
becomes U+FFFD, and the row's JSON keeps it as a `\u` escape. So a grant of a
role whose id has one reads back with U+FFFD: the role is held by nobody, and a
deny that names it, in `targets.roles` or a condition, reaches none of its
holders while their other roles still allow. 6.0.0 has that wrong allow. A row
that names such a role needs no row for the role itself, so `_policyAt` and
`_roleAt` refuse a row with such text where Redis compares it
(`storedRowProblem`), the same way as a row under another field: reported, then
thrown as `IAM_UNREADABLE_POLICY` or `IAM_UNREADABLE_ROLE`. What is compared is
the id, `targets` and the `conditions` of each rule of a policy, and the id,
`scope`, `inherits`, and the `scope` and `conditions` of each permission of a
role: `illFormedComparedTextIn` in `src/shared/well-formed.ts`, the set the
engine checks on a load too. A name, a description or metadata is compared
with nothing, so a 6.0.0 row with such text only there, a name cut inside an
emoji say, stays readable. The `detail` names the text and
what to do. For a role whose id is not well-formed it says to save the role
again under a well-formed id, grant that id to every holder of this one and
point the policies at it, and only then delete this one, since deleting it
takes its grants; for a policy, to save the row again under a well-formed id
and delete this one. The field must still be the id exactly. A
regex finds a lone surrogate in the raw JSON, and the walk runs
only when the row's JSON may hold one, a literal or a `\uD800` to `\uDFFF`
escape, so a load costs one regex test per row and a check costs nothing.

The writes refuse more than the read: `saveRole` and `savePolicy` refuse such
text anywhere in the row, keys included, with `IAM_VALIDATION_FAILED`,
`INVALID_TYPE` at the path of the text, as every adapter does through
`iamAssertSavablePolicy` and `iamAssertSavableRole` (`assertStorableRow`). A
snapshot taken from Redis could hold such text in a description, which a SQL
store refuses. `assignRole` refuses such a role or scope with
`IAM_REDIS_ASSIGNMENT_ENCODING_INVALID`. The engine's `import` checks every row
the same way before it writes any. A grant can still be taken
away: `revokeRole` with such an id looks for the member as Redis keeps it
(`asKeptAsUtf8`, the same as `Buffer.from(id, 'utf8').toString('utf8')`), and
`deleteRole` sweeps the grants in that form. It strips an `inherits` edge when
the edge and the deleted id are the same as Redis keeps them, so a delete by
`r\uFFFD`, the form a UI shows, takes out an edge written `r\uD800`.
`getRole` and `getPolicy` with such an id answer `null` when the field it
reaches holds the well-formed row of its U+FFFD form, which the id does not
name, rather than blame that row. A 6.0.0 store with such a row denies every check
after the upgrade until the row is saved again; the Redis page has a scan that
finds them.

A subject id is refused the same way where its keys are built: `_assignmentsKey`
and `_attrsKey` throw `IAM_VALIDATION_FAILED` (`assertKeepableSubjectId`), and
the engine refuses it before it asks the adapter. So for data written after the
upgrade, `x\uD800`, `x\uDBFF` and `x\uFFFD` cannot read each other's grants
and attributes, and a check for such an id denies. For data 6.0.0 wrote,
`x\uFFFD` still reads what was written for `x\uD800`, since it went to the same
key. `revokeRole` builds its key with `_assignmentsKeyToRemoveFrom`, in the form
Redis keeps it, so it still takes such a grant away, and
`revokeRole('x\uD800', ...)` also changes what `x\uFFFD` holds. Scopes are kept
the same way: a ban 6.0.0 granted in `org\uD800` is kept as `org\uFFFD`, and
misses a request in `org\uD800` on both versions. The Redis page shows how to
list grants whose subject, role or scope holds U+FFFD.

### 6.5 Reading from replicas

An ioredis `Cluster` sends a read-only command where its `scaleReads` option
says: to the master by default, to a replica with `'slave'`, to any node with
`'all'`, or to the node a function picks. A replica can be behind its master.
`readsFromReplicas` is true for an ioredis `Cluster` whose `scaleReads` is set
and is not `'master'`.

On such a client the reads a write depends on go through `_latestMembers`,
`_latestField`, `_latestHashEntries` and `_latestValue`, which send a one-line
Lua script from `_LATEST` through `eval`. ioredis never sends `EVAL` to a
replica, because the command is not read-only. It follows `MOVED` for it, and
adds its `keyPrefix` to the script's key as it does for any other command.

| Call | What it reads on the master |
| --- | --- |
| `assignRole` | the role, before and after the `SADD` (`_roleStored`) |
| `revokeRole` without a scope | the subject's set |
| `deleteRole` | the roles hash for the `inherits` rewrite, and each set the sweep rewrites |
| `setSubjectAttributes` | the bag the patch merges onto |

On 6.0.0 these reads followed `scaleReads`. Read on a replica that was behind,
the sweep missed the newest grants with no report, `assignRole` accepted a role
deleted a moment before and the grant stayed, the `inherits` rewrite saved an
older version of a role, the attribute merge dropped the patch before it, and
`revokeRole` left a grant given just before it.

A client that reads from replicas and has no `eval` is refused with a plain
`Error`, and so is a script reply in a shape no Redis answers with. A Redis user
without `+eval` gets `NOPERM` from the same calls. `assignRole`, `revokeRole` and
`setSubjectAttributes` have written nothing by then. `deleteRole` has removed the
role, as with any failure after its `HDEL`, and completes when it is called
again. With `scaleReads` at `'master'` or unset nothing changes: the adapter
sends the plain commands, and no `EVAL`.

The reads behind a check still follow `scaleReads`, and so do the engine's admin
reads: the row counts before `savePolicy` and `saveRole`, and the rows `import`
replaces. On a replica that is behind, a check can find a grant revoked a moment
ago, and the engine caches that answer until `cacheTTL`. The adapter cannot tell
those reads from a check's, so keep `scaleReads` at `'master'`.

`updateAssignmentScope` (since 6.1.0) sends one Lua script with `eval`: when one
of the members the adapter reads as the grant is there (the NUL form and the
older forms it still decodes), `SADD` of the moved one, then `SREM` of the others;
a grant already at the target is left alone. `EVAL` goes to the master, so a
replica that is behind plays no part, and the script is atomic across processes.
The add comes first so that an error inside the script, which keeps what it
wrote, cannot leave neither grant. Without `eval`, or when the server refuses it,
the move throws `IAM_ENGINE_SCOPE_MOVE_FAILED` with `'no-eval'` before writing,
and a reply other than 0 or 1 throws it with `'unread'`. Separate commands are
not safe in any order: removed first, a failed `SADD` lifts a ban; added first,
taking the add back when the old grant went meanwhile can remove the same grant
another process just made, and leaving it widens an allow. A per-subject
lock would need `SET NX PX` and a compare-and-delete, which `IamRedis.ILike` does
not have without `eval`, and every grant write would have to take it. The role is
checked before and after, as in `assignRole` (`a-scope-move-without-eval.test.ts`). Before, the engine moved the grant itself, after reads that followed
`scaleReads`, and with no scope its revoke took the role's scoped grants too, one a
replica had not seen included.

---

## 7. Writing your own adapter

The minimum viable implementation is the thirteen required methods from §1.1.
Skeleton, with the guards that are not optional:

The type namespaces come from `@gentleduck/iam/core`. The `iamAssert*` guards
below live in `src/shared/` and are **not** in the exports map, so the paths
shown are the in-repo ones; an adapter outside this repo has to reimplement
them, throwing the codes the suite asserts on: `IAM_ASSIGN_OPTIONS_UNSUPPORTED`,
`IAM_ROLE_NOT_FOUND`, `IAM_SCOPE_INVALID`, `IAM_ATTRIBUTES_INVALID` and
`IAM_VALIDATION_FAILED`.

```ts
import type { AccessControl, IamAdapter, IamPrimitives, IamRequest } from '@gentleduck/iam/core'
import { iamAssertNoAssignOptions } from '../../shared/assign-options'
import { iamAssertRoleExists } from '../../shared/assignment-target'
import { iamAssertAttributesParam } from '../../shared/attributes'
import { iamSavablePolicyCopy, iamSavableRoleCopy } from '../../shared/rows'
import { iamAssertAssignableScope } from '../../shared/scope'

class MyAdapter implements IamAdapter.IAdapter {
  // Store the copy that was checked, never the object you were given: see the note below.
  async savePolicy(p: AccessControl.IPolicy): Promise<void> {
    const row = iamSavablePolicyCopy('mine', p)
    await this.store.put('policies', row.id, row)
  }

  async saveRole(r: AccessControl.IRole): Promise<void> {
    const row = iamSavableRoleCopy('mine', r)
    await this.store.put('roles', row.id, row)
  }

  async deleteRole(id: string): Promise<void> {
    await this.store.delete('roles', id)
    // Both are contract, not garnish: whatever is recreated under the id would be held again.
    await this.store.deleteGrantsNaming(id)
    await this.store.removeFromInherits(id)
  }

  async assignRole(subjectId: string, roleId: string, scope?: string, opts?: IamAdapter.IAssignOptions) {
    iamAssertAssignableScope('mine', scope)          // '' and '*' refused on a grant
    // A scope stored here must come back from getSubjectScopedRoles below, or no check sees it.
    iamAssertNoAssignOptions('mine', opts)           // refuse what you cannot store
    iamAssertRoleExists('mine', await this.store.has('roles', roleId))
    await this.store.addGrant(subjectId, roleId, scope)
    // A deleteRole that swept between the check and the write left this grant behind, and saving the id
    // again would hand it back. Read the role again, and when it is gone take the grant out and refuse.
    if (!(await this.store.has('roles', roleId))) {
      await this.store.removeGrant(subjectId, roleId, scope) // this one row, not every scope
      iamAssertRoleExists('mine', false)
    }
  }

  async revokeRole(subjectId: string, roleId: string, scope?: string) {
    iamAssertAssignableScope('mine', scope, 'lookup') // '*' is legal on a lookup
    await this.store.removeGrants(subjectId, roleId, scope) // no scope: every scope
  }

  async setSubjectAttributes(subjectId: string, attrs: IamPrimitives.Attributes) {
    iamAssertAttributesParam('mine', subjectId, attrs)
    await this.store.mergeAttributes(subjectId, attrs)
  }

  // Optional in the interface, but not for an adapter that stores a scope: without it a scoped grant, a suspension
  // among them, never reaches a check. Only the grants that have a scope, each `{ role, scope }` with both text.
  async getSubjectScopedRoles(subjectId: string): Promise<IamRequest.IScopedRole[]> {
    return this.store.scopedGrantsOf(subjectId)
  }

  // listPolicies, getPolicy, deletePolicy, listRoles, getRole,
  // getSubjectRoles (the grants with no scope), getSubjectAttributes — reads, no guards beyond
  // "a miss is null/[]/{} and corruption is a throw".
}
```

Reusing the `iamAssert*` helpers is the practical way to pass §1.3, because the
compliance suite asserts the exact code of several refusals and those functions
are where they are thrown.

Check the copy you store, not the object you were given. A `structuredClone`,
and `JSON.stringify` too, keeps only an object's own enumerable data, so a
condition written with getters passes a check of the object and is stored as
`{}`, which reads as no condition. `iamSavablePolicyCopy` and
`iamSavableRoleCopy` check the row, copy it, refuse the copy when it lost a key
the row shows, check the copy again and return it. Up to 6.0.0 the adapters
checked the row and stored the copy. A row no copy can be made of, such as a
`Proxy` or one holding a function, is refused with `IAM_VALIDATION_FAILED` and
`INVALID_TYPE` at that value, not the runtime's `DataCloneError`. So is a copy
JSON cannot write, such as one with a `bigint` or an object that holds itself,
which `JSON.stringify` would throw a bare `TypeError` for.

Then wire both suites, as in §2.3, and run them. The five things most likely to
fail first:

1. `getSubjectRoles` returning scoped grants as well as global ones. They are
   two disjoint readers, not a superset and a filter.
2. `revokeRole` without a scope removing only the unscoped row. It removes every
   row for that role.
3. `deleteRole` leaving grants or `inherits` edges behind.
4. `assignRole` accepting `{ expiresAt }` and dropping it. Throw, naming the
   option.
5. A grant that races `deleteRole`: written after the sweep, it outlives the
   role, and whoever saves the id again hands it back. `deleteRole` deletes the
   role before it sweeps, and `assignRole` reads the role again after its write,
   as above. The suite cannot force that race through a factory, so it does not
   test it.

If a clause cannot be met for a structural reason, `IComplianceOptions` is not a
general escape hatch — `delegatesRoleExistence` is the only waiver
(`failingStore` adds clauses and waives none), it names a
property of the backend that no implementation choice can change, and it waives
the *code* of a refusal, never the refusal.

---

## See also

- [`adapters-sql.md`](./adapters-sql.md) — the drizzle and prisma adapters, the
  only ones with `withClient`. Drizzle alone has `starts_at`/`expires_at` and batch
  writes.
- [`operations.md`](./operations.md) — the Redis **invalidator**, `src/shared`,
  observability. Not the Redis adapter.
- [`core-engine.md`](./core-engine.md) — the caching and fallback layer that sits
  over every adapter, including the assign-then-revoke fallback for
  `updateAssignmentScope`.
- [`core-schema.md`](./core-schema.md) — `parsePolicyRow`, `parseRoleRow`,
  `validatePolicy`, `validateRole`, the narrowing every adapter's read path uses.
