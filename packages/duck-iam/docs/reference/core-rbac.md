# RBAC, subject resolution, pending effects and batch writes

Four small modules that together decide *which roles a subject holds for this
request* and *how a write of that fact is applied*. `src/core/rbac` turns role
definitions into an ABAC policy and closes `inherits` chains;
`src/core/resolve` resolves condition field paths and answers the four
pattern-match questions (action, resource, hierarchical resource, scope);
`src/core/pending` buffers cache invalidations and mutation events for a
transaction-bound engine; `src/core/batch` shapes the per-row results of the
admin's set writes. About 600 lines of source, and most of the surprises in
this package live in the scope rules documented below.

Adapter internals are out of scope here — see [`adapters-sql.md`](./adapters-sql.md)
and [`adapters-runtime.md`](./adapters-runtime.md). How the compiled table
consumes any of this is [`core-engine.md`](./core-engine.md) and
[`compiled-engine-explained.md`](../compiled-engine-explained.md).

| Module | Public exports | Reached from |
| --- | --- | --- |
| `rbac/rbac.ts` | `rolesToPolicy`, `resolveEffectiveRoles`, `MAX_INHERITANCE_DEPTH`, `IAM_RBAC_POLICY_ID`, `IAM_RBAC_CONDITION_DEPTH` | `loadRbacPolicy`, `resolveSubject`, `compileTable` |
| `rbac/rbac.libs.ts` | `effectiveScopeOf`, `namedScope`, `conditionsOf`, `textCondition` (all internal) | `rolesToPolicy`, `compileTable`, `resolveSubject` |
| `resolve/resolve.ts` | `resolve`, `matchesAction`, `matchesResource`, `matchesResourceHierarchical`, `matchesScope`, `clearPathCache`, `PATH_CACHE_MAX` | `evaluate`, `evaluatePolicyFast`, `scopeCovers` |
| `pending/pending.ts` | `createPending` (internal), `Pending` (type, public) | `buildBoundEngine` |
| `batch/batch.ts` | `batchResult`, `loopFallback`, `creditWrites`, `appliedRows` (internal), `Batch` (type, public) | `createAdmin`, drizzle adapter |

`createPending` and the `batch` helpers are **not** re-exported from the package
root — `src/core/index.ts` exports only their types. Consumers get `Pending`
through `engine.withTransaction(tx).pending` and `Batch.Result` as the return
value of `admin.assignRoles`. Don't import them from a deep path expecting a
stable API.

---

## 1. Roles and assignments

### The data model

Two independent records, and confusing them is the origin of most of §2.

A **role definition** is catalog data — one row per role, the same for every
subject (`src/core/types/access-control.ts`):

```typescript
interface IRole<TAction, TResource, TId, TScope> {
  readonly id: TId
  readonly name: string
  readonly description?: string
  readonly permissions: readonly IPermission<TAction, TResource, TScope>[]
  /** Parent role IDs to inherit permissions from (resolved recursively). */
  readonly inherits?: readonly string[]
  /** Default scope applied to all permissions in this role. */
  readonly scope?: TScope
  readonly metadata?: Readonly<IamPrimitives.Attributes>
}

interface IPermission<TAction, TResource, TScope> {
  readonly action: TAction | '*'
  readonly resource: TResource | '*'
  readonly scope?: TScope | '*'
  readonly conditions?: IConditionGroup
}
```

An **assignment** is subject data — one row per `(subjectId, roleId, scope?)`
triple, written through `admin.assignRole` / `admin.assignRoles`. The adapter
surfaces it in two halves, and the split is contractual
(`src/core/types/adapter.ts`):

- `getSubjectRoles(subjectId)` returns **only global (unscoped)** role ids.
  Scoped assignments must not be collapsed into this list.
- `getSubjectScopedRoles(subjectId)` (optional) returns
  `IScopedRole[]` — `{ role, scope?, attributes? }`.

An adapter that folds scoped grants into `getSubjectRoles` makes every scoped
grant global. The compliance suite pins the split; see
[`adapters-runtime.md`](./adapters-runtime.md).

### How a subject acquires roles

```
assignment rows ──> resolveSubject ──> ISubject { roles, scopedRoles, attributes }
                          │                              │
                          │                              └─> enrichSubjectWithScopedRoles(scope)
                          └─> resolveEffectiveRoles(assigned, allRoles)
```

`subject.roles` is the closure of the *global* assignments over `inherits`.
`subject.scopedRoles` is the closure of each *scoped* assignment, retagged (§3.4).
Only at request time does `enrichSubjectWithScopedRoles` merge the scoped half
into `roles` for the scope being asked about, and set `subject.grants` to the
grants it merged (§3.2). Full sequence in §4.

A subject handed to `authorize()` is closed the same way before anything reads
it (`closedSubject` in `engine.loaders.ts`): its `roles`, and with a scope each
of its `scopedRoles`, retagged by the same rule. The roles given keep their
places and the inherited ones are appended, as `resolveSubject` lays out a
loaded subject's, so a condition on `subject.roles.1` reads the same role in
both. Up to 6.0.0 `resolveSubject` put each role's inherited roles right after
it. Up to 6.0.0 it was not, so a
`targets.roles` or `subject.roles` condition saw only the ids the caller listed.

### Inheritance

`resolveEffectiveRoles(assignedRoles, allRoles)` (`src/core/rbac/rbac.ts`)
walks `inherits` from each assigned id and returns the closed set. Three rules
that are not obvious:

**First how far, then which.** `roleOutOfReach` (`rbac.libs.ts`) goes up level by
level from the assigned ids, so it meets each role by its shortest way first and
can tell whether one is too far up. When none is, the list is a plain walk: depth
first, each role once, in the order `inherits` names them. So two set-equal
`inherits` arrays in different orders give the same roles, and a cycle ends by
itself: `a inherits b inherits a` gives `['a','b']`.
`inheritance-order-independence.test.ts` pins the order on a hub that reaches a
hinge both at depth 1 and at depth 31.

**A dangling inherited id is dropped; a dangling *assigned* id is kept.**
The walk follows only the parents that a role defines, so an `inherits` entry no
role defines never reaches `subject.roles`. That matters because a role
id in `subject.roles` is not only a permission carrier — a hand-written ABAC rule
`subject.roles contains 'ghost'` fires on it. `validateRoles` calls this catalog
state `DANGLING_INHERIT` with `type: 'error'`. Depth 0 — the subject's own
assignment — is exempt: that is a row an operator wrote, and dropping it would
narrow `getEffectiveRoles` wherever the catalog is not the sole authority on
which ids exist.

**The drop is a backstop, not the fix.** It reads in one direction only. A role
id in `subject.roles` is also a *selector*: `policy.targets.roles` matches it,
and a hand-written condition can test it in a **deny** as easily as in an allow.
So cutting the id removes the deny that was watching for it — measured, a
subject reaching `banned` through `staff inherits banned` is denied while
`banned` is defined and **allowed** once its row is not. A direct grant of
`banned` still denies, because depth 0 is kept. Both directions escalate, which
is why the state must not arise: `deleteRole` now sweeps the `inherits` edges
that named the role, the same way it sweeps the grants (`compliance.ts`,
*deleting a role drops the inherits edges that named it*). What is left for the
drop to catch is a hand-edited catalog, which `validateRoles` reports as
`DANGLING_INHERIT`. A role row the adapter cannot read is never dropped: the read
throws `IAM_UNREADABLE_ROLE` and every check is denied.

**A chain of more than `MAX_INHERITANCE_DEPTH = 32` levels is refused, not cut**
(`rbac.libs.ts`). Not configurable, deliberately: one hard limit keeps every
adapter and validator in agreement. `resolveEffectiveRoles` throws
`IAM_INHERITANCE_TOO_DEEP` with the assigned role and the one that
`roleOutOfReach` found, so `can`, `check` and `permissions` deny that subject and
`getEffectiveRoles` and `explain` reject. `validateRoles` asks `roleOutOfReach`
about each role. Other subjects are not affected.

It used to stop at 32 and return what it had. That list looks complete, and the
two halves of a decision then read different lists. The table gives a role the
permissions of everything within 32 levels of *it*, so in a 34-role linear chain
assigned at `r0` the permission of `r33` was still granted, through `r1`. A deny
on `r33` reads `subject.roles`, which did not have it, and was skipped.
`role-chain-too-deep.test.ts` and `e2e-scope-inheritance.e2e.test.ts`
(`describe('inheritance depth')`) pin the refusal.

`collectPermissions` (`rbac.ts`) is the permission-side walk. It stops at the same
limit and refuses nothing, so it keeps a **shallowest-depth memo, not a visited
set**: a re-reach at the same-or-greater depth short-circuits, and a shallower one
expands the role's ancestors again. A plain `visited` set pins a role to whatever
depth it was *first* reached at, so a role reached near the depth cut down a long
chain blocks a later, shallower path from expanding its ancestors — and then two
set-equal `inherits` arrays in different orders resolve to different permissions.
It returns `{ owner, perm }` pairs — **the role that declared each permission
travels with it**. That attribution is load-bearing for scope (§3.4).

### How many roles

As many as you like. Depth is bounded, the number of roles is not: the compiled
table holds any number of them, and a check reads only the grants of the roles
the subject holds. [`compiled-engine-explained.md`](../compiled-engine-explained.md#5-deep-dive-role-grants)
shows how. `e2e-scope-prod-parity.e2e.test.ts` adds 40 roles nobody holds to a
live catalog and asserts that every scoped answer stays the same.

Two limits are there to catch a runaway read, not to size a catalog:

| Limit | Value | What happens past it |
| --- | --- | --- |
| `maxRoles` (`IConfig`) | 10,000 unless you set it | the role load throws `IAM_ENGINE_ROW_CAP_EXCEEDED`, so every check is denied |
| the HTTP adapter's response size | 4 MiB, fixed; a body of exactly 4 MiB is read | the read is refused, so every check is denied |

### `rolesToPolicy`: roles as one synthetic ABAC policy

```typescript
function rolesToPolicy(
  roles: AccessControl.IRole[],
  scopeMode: 'flat' | 'hierarchical' = 'flat',
): AccessControl.IPolicy
```

`src/core/rbac/rbac.ts`. One rule per `(role, permission)` pair — including
inherited permissions, flattened — inside a single policy:

| Field | Value |
| --- | --- |
| `policy.id` | `'__rbac__'` (`IAM_RBAC_POLICY_ID`) |
| `policy.algorithm` | `'allow-overrides'` |
| `rule.id` | `` `__rbac__#${n}` `` — a monotonic counter |
| `rule.effect` | always `'allow'` |
| `rule.priority` | `10` |
| `rule.description` | `` `${role.name}: ${action} on ${resource}` ``, plus `` ` (via ${owner.name})` `` when inherited |
| `rule.conditions` | `{ all: [ …base ] }`, or `{ all: [{ all: […base] }, perm.conditions] }` |

`IAM_RBAC_POLICY_ID` is exported because it is not a label: the evaluator has to
tell this policy apart from an operator-authored one. It is a union of
independent allow-only grants evaluated first-match-wins, not a single authored
unit whose rules read together — which decides what happens when one of its rules
throws.

Rule ids are a pinned contract (`rbac.test.ts` → `describe('rule id stability')`):
adapter ETags and external caches key on `rule.id`. The earlier
`rbac.${role}.${action}.${resource}.${i}` format produced ambiguous ids whenever
any segment contained a `.`.

Four details in the condition construction that each fixed a silent bug:

1. **The author's group is passed through whole**, never enumerated. Reading
   `any`/`none` by hand and falling through to `[]` for anything else dropped an
   unrecognised group — a typo'd key, a hand-edited row — and a conditional grant
   silently became unconditional. The shared `evalConditionGroup` refuses an unknown
   group, so that one grant is skipped instead. `rbac-scope-attribution.test.ts`
   pins `{"nome":[]}` surviving into the rule. Only a missing or `null` value means
   there are no conditions: `''`, `0` and `false` are conditions nobody can read,
   and until 6.0.0 they granted to everyone with the role.
2. **The base conditions get their own `all` wrapper** (`rbac.ts`), so the
   author's group always sits one level down whatever its key is. Splicing an
   `all` body in-line was depth-neutral while `any`/`none` had to be nested, so
   the identical tree crossed `MAX_CONDITION_DEPTH` in one shape and not the
   other — and the deeper shape then failed closed with no validation error,
   which for allow-only role permissions is a silent denial.
   `permission-condition-depth-parity.test.ts` checks every nesting level from 1
   to `MAX_CONDITION_DEPTH + 1` for `all` vs `any` parity, against both the
   evaluator and `validateRole`.
3. **`IAM_RBAC_CONDITION_DEPTH = 1`** (`rbac.ts`) is the depth at which a
   permission's own condition group starts, because of that wrapper. Anything
   evaluating or checking a permission's conditions *outside* the generated
   policy must start there, not at `0`. The compiled table starting at `0` handed
   authors ten usable nesting levels in production and nine in development: at
   exactly `MAX_CONDITION_DEPTH` the table allowed and the interpreter denied.
4. **One condition on its own is that condition.** The types ask for a group, but
   a stored row can hold a bare `{ field, operator, value }`, and the interpreter
   reads that as it reads any item of a group. `conditionsOf` (`rbac.libs.ts`)
   gives the table the same reading. As a group it would be judged by its other
   keys, so a stray `all: []` beside it granted without asking. A condition that
   also carries `all`, `any` or `none` is neither: both engines refuse it with
   `IAM_CONDITION_GROUP_INVALID` and `reason: 'leaf-and-group'`, as `validateRole`
   refuses it. That permission grants nothing, in either mode, and the role's
   other permissions still do. `role-rows-read-alike.test.ts` checks both.

---

## 2. Scope, mechanism one: the declared scope

A role or a permission **declares** a scope. This is catalog data and it
restricts *where the permission applies*. Both engines read it with
`effectiveScopeOf` (`src/core/rbac/rbac.libs.ts`):

```typescript
return namedScope(perm.scope ?? owner.scope) // `'*'` and null become undefined
```

Permission-level wins over role-level. The declaring role's scope is used, not
the inheriting role's (§3.4). So a role's scope confines the permissions it
grants itself; the ones it inherits keep the scope of the role that grants
them, and a scoped role held globally still grants those in every tenant and on
an unscoped request. A scoped assignment confines both (§3).

**Only no scope and `'*'` are global.** No scope means `undefined`, or the `null`
a nullable column gives back. Every other string — `''` included — is an ordinary
scope value. Testing truthiness here let `scope: ''` grant everywhere.

**A scope is plain text**, and so is a role's `id`. The compiled table compares
them as they are written. The interpreter gets them as conditions, where a value
that starts with `$` is looked up in the request, so `rolesToPolicy` writes such a
text as a list of one (`in`), whose items never are. What is below such a scope it
writes as a `starts_with` that `literalCondition` (`conditions.libs.ts`) marks with
a symbol made by `Symbol.for`, which every copy of the package reads, and `operandOf` reads the value of a marked condition as it is written.
A pattern (`matches`) did this before, and stopped at `MAX_REGEX_LENGTH` and at
`MAX_REGEX_INPUT_LENGTH`, where the table's `scopeCovers` compares any length. A
JSON or `structuredClone` copy drops the mark and reads the text as a path. It
ends with `.`, and `resolveValue` resolves a `$` path with an empty segment to
nothing, so the copy's test is Indeterminate and denies below the scope, also
where the request holds a key `''` there. To
grant in the person's own org, put the reference in the permission's `conditions`:
`{ field: 'scope', operator: 'eq', value: '$subject.attributes.org' }`.
`role-rows-read-alike.test.ts` checks both engines.

`matchesScope` (`src/core/resolve/resolve.ts`) is the module that owns the contract:

| pattern | scope | `matchesScope` |
| --- | --- | --- |
| `undefined` / `null` | anything | `true` |
| `'*'` | anything, including `undefined` | `true` |
| `'org-1'` | `'org-1'` | `true` |
| `'org-1'` | `'org-2'`, `undefined`, `''` | `false` |
| `''` | `''` | `true` |
| `''` | `'org-1'`, `undefined` | `false` |

`validateRole` rejects `''` and `null` at both the role and the permission level,
and the shipped Postgres schema has `ch_iam_roles_scope_not_blank` /
`ch_iam_assignments_scope_not_blank` CHECK constraints. They do not reach inside
the `jsonb` column that holds the permissions, so either shape can still be stored
there, and the role parser then refuses the row.
`e2e-scope-tenant-isolation.e2e.test.ts` (`describe('what the store will and will
not hold')`) pins that neither grants anything at `undefined`, `''`, the
assignment scope, another tenant or `'*'`. A permission-level `scope: '*'` is
global, and only for the role that declares it.

Under `scopeMode: 'hierarchical'`, `rolesToPolicy` widens the emitted condition
so a declared scope covers its descendants:

```typescript
const exact = textCondition('scope', 'eq', scope)
scopeMode === 'hierarchical' && scope !== ''
  ? { any: [exact, textCondition('scope', 'starts_with', `${scope}.`)] }
  : exact
```

A declared `''` gets the exact condition alone. It has no descendants, as
`scopeAncestors` stops before an empty level, so `''` covers `''` and not `.x`.

Without that arm one config flag meant two different things: an *assignment* at
`org-1` reached `org-1.team-a` and an identical role-declared `scope: 'org-1'`
did not, so a hierarchical deployment silently lost every role-declared grant
below the exact level — and the obvious workaround is to widen the role to `'*'`.
`role-declared-scope-hierarchy.test.ts` covers both modes in both engines.

**Write your own scope conditions the same way.** That two-arm shape is not an
implementation detail of `rolesToPolicy`; it is the only correct spelling of
"this scope and everything under it", and a rule you author gets no help
producing it. There is no `scope_under` operator — `scope` is an ordinary field
and `eq` / `starts_with` are ordinary string operators — so each of the three
obvious attempts is wrong in a different direction, and two of them fail *open*:

| condition on `scope` | `org-1` | `org-1.team-a` | `org-10` |
| --- | --- | --- | --- |
| `eq 'org-1'` | matches | **misses** | — |
| `starts_with 'org-1'` | matches | matches | **also matches** |
| `starts_with 'org-1.'` | **misses** | matches | — |
| `any: [eq 'org-1', starts_with 'org-1.']` | matches | matches | — |

For a deny this matters more than for an allow, because the grant it is meant to
override *is* hierarchical: a subject granted at `org-1` reaches `org-1.team-a`,
so a deny written `eq 'org-1'` refuses the parent and permits the whole subtree
below it. The bare prefix errs the other way and reaches `org-10`, which is a
different organisation. `scope-deny-follows-no-hierarchy.test.ts` pins all four
spellings under `'hierarchical'`, and `eq` under `'flat'`. In `'flat'` mode none
of this applies: a grant does not
descend either, so `eq` is the whole contract.

---

## 3. Scope, mechanism two: the assignment scope

An **assignment** carries a scope. This is subject data and it restricts *where
the subject holds the role*.

The two mechanisms compose by intersection for the role you assign. A role
declaring `org-a`, assigned at `org-b`, grants in neither: at `org-b` the role is
held but its permission is declared for `org-a`; at `org-a` the permission
applies but the role is not held there. A role it inherits that declares a scope
of its own is held at that scope instead, so a grant in one tenant can reach
another through it (§3.4).

| | declared scope (`IRole.scope` / `IPermission.scope`) | assignment scope (the `(subject, role, scope)` row) |
| --- | --- | --- |
| lives in | the role catalog | the assignments table |
| answers | "where does this permission apply?" | "where does this subject hold this role?" |
| `'*'` means | global — no scope condition emitted | **refused on write** (see below); a stored one is the literal tenant `"*"` |
| `''` means | an ordinary scope; `validateRole` rejects it | refused on write by `iamAssertAssignableScope`; a stored one is held nowhere |
| `undefined` means | global | global |
| matched by | the `scope` condition in `__rbac__`, or `RbacGrant.scope` in the table | `enrichSubjectWithScopedRoles`, literal comparison |
| `scopeMode` | widens the emitted condition to `scope.*` | widens the match to every ancestor of the request scope |

### 3.1 `'*'` is refused as an assignment scope (breaking, commit 555fa090)

```typescript
await engine.admin.assignRole('u1', 'admin', '*')
// IamError: IAM_SCOPE_INVALID, with { adapter: 'engine', reason: 'wildcard-on-grant' }
```

**Write it as `assignRole('u1', 'admin')` instead.** Omitting the scope is how
the contract spells global.

The reason it is refused rather than reinterpreted: `'*'` genuinely means "every
scope" on the *declared* axis — `IPermission.scope` is typed `TScope | '*'`, and
`matchesScope` / `scopeCovers` / `effectiveScopeOf` all read it as global — so
writing `assignRole(u, r, '*')` beside a role declared `scope: '*'` is the
obvious move. On an assignment it means nothing of the kind.
`enrichSubjectWithScopedRoles` compares the stored scope literally, so before the
guard the row landed, `assignRole` resolved, `admin.assignRoles` reported
`ok: true, applied: 1`, and `getEffectiveRoles` returned `[]` for every real
scope *and* for the unscoped request. The one request it answered was one whose
own scope is the string `"*"` — a string-comparison coincidence, not a use for
the grant. That is the same silent success `iamAssertNoAssignOptions` refuses for
a dropped `expiresAt` and `iamAssertRoleExists` refuses for an unknown role id.

The guard is `iamAssertAssignableScope(adapter, scope, intent)`
(`src/shared/scope.ts`). It also refuses `''`, which five of the six adapters
accepted with five different outcomes.

**Lookups are exempt.** `intent: 'lookup'` allows `'*'`, because a revoke
addresses a row that already exists and an operator holding pre-guard `'*'` rows
has to be able to delete them:

```typescript
await engine.admin.revokeRole('u2', 'admin', '*')   // still works
```

The engine wraps it as `assertAssignableScope` (`engine.libs.ts`) and calls it
from `assertTriple`, whose `intent` parameter defaults to
`'grant'`. Where each intent applies:

| Call | `scope` argument intent |
| --- | --- |
| `assignRole`, `assignRoles` rows | `grant` |
| `revokeRole`, `revokeRoles` rows | `lookup` |
| `updateAssignmentScope` / `moveRoleScopes` `fromScope` | `lookup` |
| `updateAssignmentScope` / `moveRoleScopes` `toScope` | `grant` |

A move reads one scope and writes the other, so `'*'` may be moved *off*, never
*to* (`engine.libs.ts`, for one move and for a batch of them).

The check runs in `createAdmin` as a **pre-pass over the whole batch** before any
row is written, not per row. The adapters guard their own `assignRole`, which for
a batch is inside the write loop — a batch carrying one `'*'` row would write
every row before it and then throw, which is exactly the half-applied batch the
pre-pass exists to prevent. The adapter-level guard stays as the backstop for a
caller who reaches the adapter directly (all six adapters have it).

### 3.2 `scopeMode` and `scopeCombine`

`enrichSubjectWithScopedRoles` (`src/core/engine/engine.libs.ts`) merges the
scoped assignments that match this request's scope into `subject.roles`:

```typescript
function enrichSubjectWithScopedRoles<TScope extends string = string>(
  subject: IamRequest.ISubject,
  scope: TScope | undefined,
  scopeMode: 'flat' | 'hierarchical' = 'flat',
  scopeCombine: 'union' | 'override' = 'union',
): IamRequest.ISubject
```

- **No request scope** (`scope == null`) or no `scopedRoles`: the subject is
  returned unchanged. A scoped grant never answers an unscoped request.
- **`flat`** (default): `sr.scope === scope`, exact string equality.
- **`hierarchical` + `union`** (default combine): every ancestor level matches.
  `scopeAncestors('org-1.team-2.repo-3')` is
  `['org-1.team-2.repo-3', 'org-1.team-2', 'org-1']`, specific first.
- **`hierarchical` + `override`**: walks ancestors specific-first and stops at the
  **first level that has any grant at all**, discarding every ancestor level above
  it.

It sets `subject.grants` to the grants it matched (`grantsAt`, same file), in
their order in `scopedRoles`, so a condition reads a grant's attributes by its
place among the grants held at the request's scope, as
`subject.grants.0.attributes.risk`. `subject.scopedRoles` keeps every grant the
subject holds, in every tenant, in store order, so `subject.scopedRoles.N` reads
a grant by its place among all tenants and may read another tenant's grant. With
no scope, or no grant held there, the engine sets `subject.grants` to an empty
list. It sets the field on every check, after `beforeEvaluate` too, from the
`scopedRoles` the check reads, so a `grants` a caller, a subject handed to
`authorize` or a hook gives is replaced, never read. Since 6.1.0.

`scopeCombine` is inert under `flat` — pinned in
`e2e-scope-modes-and-order.e2e.test.ts`. The prefix is a path segment, not a
string prefix: `org-10` is not under `org-1`, and `org-a` is not under `org`.
`enrichSubjectWithScopedRoles` gets that by matching against
`scopeAncestors(scope)`, which cuts at each `.`; `scopeCovers` and the
hierarchical `rolesToPolicy` condition get it by requiring `scope + '.'`.

When nothing reads the role list, `override` never grants anything `union` would
not (also pinned), but it can deny what `union` allows. With a policy, or a
role's own condition, that reads the role list it can also grant what `union`
denies, as the level it drops takes its roles with it: a deny that targets one
of them no longer applies, and an allow that needs one of them to be absent, as
with `not_contains`, no longer finds it.
The shape that surprises people is inheritance-driven:

> **Override shadowing.** `mgr` is assigned at `org-a` and inherits `team-tools`,
> which *declares* `org-a.team-1`. The retag (§3.4) files a scoped role at
> `org-a.team-1` that nobody assigned there, so `org-a.team-1` is now "a level
> that has a grant" — and under `override` it wins, discarding `mgr` itself.
> At `org-a.team-1` the subject holds `['team-tools']` and `can(write)` is
> `false`; at `org-a` it is `true`. Pinned in
> `e2e-scope-modes-and-order.e2e.test.ts`.
>
> **What to do about it.** `override` is only meaningful under
> `scopeMode: 'hierarchical'`, and it takes its input from the *retagged* scoped
> roles, not from the assignment rows. If your catalog has roles that declare
> scopes below the level you assign at, use `scopeCombine: 'union'` (the
> default), or keep declared scopes off the inherited roles and let the
> assignment scope carry the confinement.
>
> **A deny on the displaced role.** The same displacement drops a deny that
> targets the displaced role, through `targets.roles` or a condition on
> `subject.roles`. `admin` is assigned at `org-a`, a policy denies `delete` to
> `admin`, and the person also holds `team-writer`, which grants `delete`, at
> `org-a.team-1`: by an assignment there, or because `admin` inherits it and it
> declares that scope. Under `override` the subject holds only `team-writer` at
> `org-a.team-1`, the deny does not apply, and there `can(delete)` is `true`
> where `union` answers `false`. `authorize()` answers the same, as it holds an
> inherited role at its declared scope (pinned in
> `engine-cross-scope-inheritance.test.ts`). Under `override`, write such a deny
> against the action, the resource or attributes, which every level reads, or
> stay on `union`.
>
> **An allow that needs a role to be absent.** `suspended` is assigned at
> `org-a`, `member` at `org-a.team-1`, and a policy lets members read when
> `subject.roles` does not contain `suspended`, by `not_contains` or a `none`
> group. At `org-a.team-1` the subject holds both under `union`, and the read is
> denied. Under `override` it holds only `member`, and the read is allowed, in
> `can()` and `authorize()` alike (pinned in the same test). Under `override`,
> keep a state such as a suspension off the role list, as an attribute that
> every level reads, or stay on `union`.

The engine's own scope walk is public, so callers doing scope-aware rank or reach
calculations use the same relation rather than reimplementing it:

```typescript
import { iamScopeAncestors, iamScopeCovers } from '@gentleduck/iam'

iamScopeAncestors('org-1.team-2')             // ['org-1.team-2', 'org-1']
iamScopeCovers('org-1', 'org-1.team-2', 'hierarchical')  // true
iamScopeCovers('org-1', 'org-1.team-2', 'flat')          // false
```

`scopeCovers` (`engine.libs.ts`) routes its exact-match arm through
`matchesScope` rather than re-implementing `===`. The scope contract was
documented in `resolve.ts` and enforced by three unrelated expressions elsewhere,
which is how the truth tables came to disagree.

### 3.3 Tenant isolation, measured

`e2e-scope-tenant-isolation.e2e.test.ts` runs a subject holding `admin` at
`org-a` and nothing else against eighteen spellings of "somewhere that is not
org-a" on real Postgres — `'org-b'`, `undefined`, `''`, `'*'`, `'org-ab'`,
`'org'`, `'org-a.team-1'`, `'org-a.'`, `'.org-a'`, `'org-a..team-1'`, `'ORG-A'`,
`' org-a'`, `'org-a '`, `'org-а'` (Cyrillic а), `'org-a\x00'`, `'org－a'`
(full-width hyphen), `"org-a' OR '1'='1"`, `'org-a%2Eteam-1'`. All deny, and
`getEffectiveRoles` and the `permissions()` batch agree with `can()` on every one.

### 3.4 The retag: how the two mechanisms interact

This is the part that produces answers people do not expect, so it is worth
stating precisely. Inside `resolveSubject`
(`src/core/engine/engine.loaders.ts`):

```typescript
// resolveSubject and closedSubject (authorize()) both lay the rows out this way.
const scopedRoles = grants && (closedScopedRows(deps, allRoles, byId, grants) ?? grants)
```

A scoped assignment is closed over `inherits` too, so a check at the
inherited-into scope can see it. The **direct** assignment keeps the row's scope —
that is the scope it was actually assigned at. Every **inherited** role is
retagged with *its own* `IRole.scope`, falling back to the row's scope when it
declares none. `namedScope` reads `'*'` as none, since both mean every scope. That
matches how `rolesToPolicy` gates each role's rules, so the interpreter and the
compiled table agree.

An inherited role is also held wherever a permission it passes on reaches
through a role above it (`placesOf`). For each role `Q` in the row's closure,
held at `t`, and each role `O` below it, each permission of `O` or of a role
below `O` is gated at `g = namedScope(perm.scope ?? owner.scope)`, as
`rolesToPolicy` gates it in the rules of every role above its owner. When `g` is
none or covers `t`, `O` is held at `t`. In hierarchical mode, when `g` lies below
`t` and `O`'s own scope does not cover it, `O` is held at `g`, or at `t` under
`scopeCombine: 'override'`, where a level at `g` would take `Q` and the rest away
from every request below it. Under override `O`'s own scope counts only when it
lies at or below `t`, since the roles held at `t` take the ones held above it
from every request below `t`. So a deny that targets `O` applies wherever what
`O` grants or passes on answers. Here `t` and `g` are compared as literal
scopes: a grant stored at `'*'` is the scope `'*'` alone, as
`enrichSubjectWithScopedRoles` holds it, so nothing reaches another scope
through it, where `scopeCovers` would read a declared `'*'` as every scope. In
a cycle that leads back to the assigned role, its own permissions count through
every role above but itself, whose own rules grant them at its own scope. Up
to 6.0.0 `O` was held at its own scope only, and such a deny missed in the scope
a middle role declares, or in the scope a permission scoped `'*'` or granted at
a scope of its own carried it to. Each place is listed once per row, and the
places are kept per role list, mode, role and scope, at most 256 scopes a role.

A role that declares its own scope is held there alone. The roles above it, the
assigned one among them, are not held there, as holding one there would fire
its own permissions. A deny aimed at the granted role, or at a role between it
and the role that declares the scope, still counts there (`deniedAlong`): a
check that allows is evaluated a second time with those roles added, at the
scope that role is held at, and a deny from the second run stands, while an
allow from it is never taken, so those roles grant nothing there. This holds
for `can`, `check`, `permissions`, `explain` and `authorize`, on the table and
`first-applicable` paths, with `cacheTTL: 0` and after `beforeEvaluate`. Up to
6.0.0 such a deny missed at that scope, and the permission of the role below
was granted. Under `override`, a deny aimed at the granted role now also holds
at the narrower scope a role it inherits declares, where that role displaces
it. `getEffectiveRoles` is unchanged: it does not list the roles between there,
so `iamEvaluate` handed its answer does not see them, and a deny on them misses.
Use the engine.

The rows stay in their places, and the roles each row inherits follow them,
row by row, in both paths. So `can()` and `authorize()` give a condition that
reads a grant by its place, as `subject.scopedRoles.1.role` or
`subject.grants.0.role`, the same grant. Up
to 6.0.0 `can()` put each row's inherited roles right after it.

The consequences, each pinned in `e2e-scope-inheritance.e2e.test.ts`:

- **Cross-tenant reach.** `lead` (no declared scope) inherits `b-admin`
  (declares `org-b`), assigned to `u1` at `org-a`. Then
  `getEffectiveRoles('u1', 'org-a') === ['lead']` and
  `getEffectiveRoles('u1', 'org-b') === ['b-admin']`. A grant made only in org-a
  produces an allow in org-b. Consistent with the catalog; also the shape an
  operator is most likely to get wrong.
- **Upward escalation.** A grant made only at `org-a.team-1`, of a role that
  inherits one declaring `org-a`, answers at `org-a`. This happens in **flat**
  mode too — it is not a hierarchy walk, it is the retag.
- **Subtree widening.** An inherited role declaring a root scope (`org`) widens
  one grant at `org-a` to `org` and everything under `org.*` in hierarchical
  mode — including other operators' tenants there. `org-a` itself stays denied:
  it is not under `org`, because the separator is `.`, not `-`.
- **Diamonds carry per-path scope.** An unscoped inner role reached through an
  `org-a` parent and an `org-b` parent grants in `org-a`, `org-b` *and* the
  assignment scope, and is held in all three, so a deny on it applies in all
  three. Each parent passes it on at the assignment scope, so each parent is
  held there as well as at its own scope. This is why the flattening in `collectPermissions` cannot be
  removed: one rule keyed on the declaring role could not say it.
- **A declared scope confines only the permissions the role declares itself.**
  `a-lead` declares `scope: 'org-a'`, carries `write doc`, and inherits the
  unscoped `base`, which carries `read doc`. Assigned *at `org-a`*, both are
  confined to `org-a` — the assignment scope does the confining. Assigned
  *unscoped*, `write doc` is still confined to `org-a` by `a-lead.scope`, while
  `read doc` is evaluated with `base`'s absent scope and answers in every tenant
  and for the unscoped request. Pinned in `e2e-scope-inheritance.e2e.test.ts`
  (`describe('a role DECLARING org-a that inherits an unscoped role')`).

  **What to do about it.** `IRole.scope` is a default applied to *that role's
  own* permissions, not a ceiling on everything the role reaches. To confine an
  inherited permission, declare the scope on the role that declares the
  permission, put it on the permission itself, or scope the assignment rather
  than the role.

---

## 4. `resolveSubject` and scoped-role enrichment

`resolveSubject(deps, subjectId)` (`src/core/engine/engine.loaders.ts`) is
the full authorization picture for one subject. It is not a plain cached read.

```mermaid
flowchart TD
    A["resolveSubject(deps, subjectId)"] --> B{"subjectCache hit?"}
    B -->|yes| Z["return cached ISubject"]
    B -->|no| C{"inFlight.subjects has key?"}
    C -->|yes| Y["join that promise"]
    C -->|no| D{"inFlight.size >= maxConcurrentSubjectLoads?"}
    D -->|yes| E["throw IAM_ENGINE_SUBJECT_LOAD_SHED"]
    D -->|no| F["Promise.all"]
    F --> G["getSubjectRoles(id)"]
    F --> H["getSubjectAttributes(id)"]
    F --> I["loadRoles() — whole catalog, own cache"]
    F --> J["getSubjectGrantBoundary(id)?"]
    J -->|throws| J2["boundary = 0, console.warn"]
    G --> K["resolveEffectiveRoles(assigned, allRoles)"]
    I --> K
    K --> L["getSubjectScopedRoles(id)? — awaited separately"]
    L --> M["retag inherited roles with their own IRole.scope"]
    M --> N["ISubject { id, roles, scopedRoles, attributes }"]
    J2 --> O
    N --> O["notAfter = the earlier of the boundary and the moment the role list lapses"]
    O --> P["subjectCache.set(id, subject, notAfter) — a moment already past stores nothing"]
```

### What is read

Up to five adapter reads, four of them in one `Promise.all`:

| Read | Optional | Notes |
| --- | --- | --- |
| `getSubjectRoles(subjectId)` | no | global assignments only |
| `getSubjectAttributes(subjectId)` | no | the subject's attribute bag |
| `loadRoles()` → `adapter.listRoles()` | no | the **whole** catalog, via its own cache + single-flight |
| `getSubjectGrantBoundary(subjectId)` | yes | advisory; see below |
| `getSubjectScopedRoles(subjectId)` | yes | awaited *after* the `Promise.all`, not inside it |

Every read goes through `deps.withTimeout`, so an adapter that hangs aborts
rather than pinning the single-flight slot.

Roles are loaded whole rather than per-subject because inheritance closure needs
the full graph: `resolveSubject` cannot expand `inherits` from a subject's
directly assigned ids alone.

### What is cached

- **The `ISubject`**, keyed by `subjectId`, in `deps.subjectCache`.
- **The role catalog**, under one key in `deps.roleCache`, shared by every
  subject.
- The generated `__rbac__` policy in `rbacPolicyCache`, for `explain()` and
  `'first-applicable'`, so not in production. It is deep-frozen before caching so a
  caller mutating a rule in place cannot silently rewrite the authorization model
  for everyone. `deepFreezePolicy` walks each condition tree with a list of its
  own rather than by recursion, down to `MAX_CONDITION_DEPTH`, and walks an
  object shared by many parents once. A stored role nested deeper fails its own
  grant and nothing else. Up to 6.0.0 the freeze recursed without a bound, so a
  role about 2,500 groups deep overflowed the stack and every check in
  development mode denied. A condition's `value` list is not frozen, as it was
  not in 6.0.0, so a write into one is not caught. Each rule holds a copy of its
  permission's conditions (`detachedConditions`), so the freeze lands on the
  engine's own objects. Up to 6.0.0 it froze the adapter's, and a custom adapter
  that answers `listRoles()` with the rows it keeps could no longer edit them.

Two mechanisms guard the subject cache:

**Single-flight.** A burst of concurrent checks for the same subject issues one
set of adapter reads; the rest join the in-flight promise.

**Load shedding.** `maxConcurrentSubjectLoads` (default `512`; `0` means unbounded) caps the
number of *distinct* subject loads in flight. Past it, `resolveSubject` **throws**
`IAM_ENGINE_SUBJECT_LOAD_SHED`, with the count and the cap in its `meta`. Cache
hits and joins onto an existing load never count against the cap. Without it, a
cold cache hit by many distinct subjects opens one adapter call each with no
back-pressure.

**The grant boundary.** When the adapter can say when this subject's grants next
change (a time-boxed assignment about to expire, or one about to start), the
entry is cached until the earliest of `cacheTTL`, that moment, and the moment the
role list it was resolved from lapses. The read is advisory: if it *throws*, the
subject is resolved but not cached at all. A `null` boundary means "nothing
changes for a while" and leaves only the other two bounds — which is precisely
the stale allow the boundary exists to prevent, so "the store could not answer"
must not be spelled the same way.

### What an unresolvable subject produces

Three distinct outcomes, and they are not the same:

| Situation | `resolveSubject` | `can` | `check` (development) | `getEffectiveRoles` |
| --- | --- | --- | --- | --- |
| Subject id that exists nowhere | an **empty subject**: `{ id, roles: [], scopedRoles, attributes: {} }`, where `scopedRoles` is `[]` or `undefined` depending on the adapter | `false` unless a policy allows without roles | an ordinary deny decision | `[]` |
| `subjectId` not a string, empty, or > 1024 chars | never called | `false` | `failure: 'input'`, `reason: 'invalid subjectId'` | `[]` |
| Adapter down, timeout, `maxRoles` exceeded, load shed, an answer that is not a list of role ids, a role with a chain of more than 32 levels | **throws** | caught → `false`, `onError` fired | `failure: 'resolution'`, `reason: 'Subject resolution error'` | **throws to the caller** |

An unresolvable subject is never a throw to the caller of `can`/`check` and never
an implicit allow: it is an empty subject, or a fail-closed deny.

`can` and `check` (`src/core/engine/engine.ts`) each wrap
`_resolveSubject` in their own try/catch, because those errors escape
`authorize()`'s catch. In development the decision carries `failure`, so a caller
can answer 503 for `'resolution'` and 403 for an ordinary deny; production
returns a bare boolean, and the distinction reaches only the hooks: `onError`, and
`failure` on the decision `afterEvaluate` and `onDeny` get.

`getEffectiveRoles` does **not** catch. It returns `[]` for an invalid
`subjectId`, but a subject that cannot be resolved rejects. So does a store that
every check refuses, such as two roles with one id, a role whose `permissions`
is not a list, or rows past `IAM_MAX_TABLE_PAIRS` or `maxPolicies`, whoever
holds them: it runs the checks' own load after the subject. Wrap it if you call
it on a request path.

### Enrichment at request time

`enrichSubjectWithScopedRoles` runs per request, not per resolve — the cached
`ISubject` carries `roles` and `scopedRoles` separately, and the merge is a
function of *this* request's scope (§3.2). It runs in `authorize` (only when
`req.scope` is set and `scopedRoles` is not an empty list), in `getEffectiveRoles`, in
`explain`, and once per distinct scope in the `permissions()` batch, memoized in
`enrichedByScope`. It sets `subject.grants` with the roles; with no scope, or no
grant held there, the engine sets it to the frozen empty `NO_GRANTS`, so
`subject.grants` is a list on every check and `exists` reads it alike on every
path. The cached subject holds `NO_GRANTS` too; a check at a scope sets the
grants held there on a subject of its own. `can` and `check` do not call it
themselves — they reach it through `authorize`. It returns the
original subject object unchanged when nothing matches, and the callers compare
by identity to avoid a needless request clone. A role assigned at `''` matches no
request scope, `''` included, and is no ancestor of `.x` in `'hierarchical'` mode.

It throws `IAM_VALIDATION_FAILED` when an assignment's `role` or `scope` is not text.
Passed over, such a row would lose the denies on its role along with its grants.

`authorize` refuses a `subject.roles` that is not a list of text before it merges
anything: merged, the text `admin` would become five roles of one letter. One that is
left out, or `null`, is no roles.

---

## 5. `src/core/resolve`: field paths and pattern matching

`resolve(request, path, caches?)` (`src/core/resolve/resolve.ts`) is the field
resolver every condition goes through.

```typescript
function resolve(
  request: IamRequest.IAccessRequest,
  path: string,
  caches?: { path?: Map<string, string[] | null> },
): IamPrimitives.AttributeValue
```

Two shorthands are handled before anything else: `'action'` and `'scope'` (the
latter returns `null`, never `undefined`, when absent). Otherwise the path is
split and validated once, then memoized:

- The root must be in `ALLOWED_ROOTS` — `subject`, `resource`, `environment`.
- No segment may be in `BLOCKED_SEGMENTS` — `__proto__`, `constructor`,
  `prototype`.
- Rejections are **negative-cached** (`null` stored under the path), so a blocked
  path is rejected once at parse time rather than walked per request.

`BLOCKED_SEGMENTS` is exported for exactly one consumer: `isResolvablePath` in
`src/core/validate/validate.libs.ts`, which must refuse what the resolver
refuses. It shared only `ALLOWED_ROOTS`, so `subject.__proto__.x` passed
validation with no issue and then resolved to `null` — the inert condition the
validator exists to catch. On a `deny` rule that is a rule that can never fire.

**Own fields, and the getters of a class.** `readField` (`resolve.ts`) reads a
field the object holds itself, and a getter that its class defines, as the models
of an ORM have them. `Reflect.get` alone resolves through the prototype chain, so
`toString`, `valueOf`, `hasOwnProperty`, `__defineGetter__` and every other
`Object.prototype` member resolved to a *function* on any object — and an
`exists`-gated allow fired against a subject with no attributes at all. Those and
a method are no fields, so they are missing. A subject attribute literally named
`toString` still resolves; the rule is about where the field is, not its name.
Any other inherited value throws `IAM_VALIDATION_FAILED`: a request body with a
`__proto__` key can plant one, so it must not grant, and the app reads it, so it
must not be missing from a deny.

**The return type is established, not asserted.** `iamIsAttributeValue`
narrows the resolved node: scalars, arrays of scalars, and
plain (or null-prototype) objects whose values are all scalars. A list may mix
scalar types, as `['a', 1]` does, and is read as a list. A `Date`, a `Map`, a
class instance, a function, a doubly-nested object or a list that holds an
object is outside that contract, and only the exported `resolve()` returns
`null` for such a value. A condition still sees it as there: `exists` is
`true`, `not_exists` and `eq null` are `false`, and every comparison on it
throws `IAM_CONDITION_OPERAND_TYPE`, so its policy denies if it holds a deny
rule. Adapters deserialize JSON and hand the result straight through, so
these genuinely arrive; asserting the type left each operator's own `typeof`
guard as the only thing between a non-conforming value and a wrong comparison,
and a `false` from a deny rule's condition is a silent grant. The walk still
*descends* through a nested object even though the object itself is not a value —
`subject.attributes.nested.deep` resolves.

### The path cache

`pathCache` is process-wide, capped at `PATH_CACHE_MAX = 10_000` entries with
FIFO eviction (~2 MB worst case). Pass a per-Engine map to keep tenants from
evicting each other:

```typescript
resolve(request, 'subject.attributes.tier', { path: myEngineCache })
```

`pathCache` and `ALLOWED_ROOTS` are deliberately **not** re-exported from
`src/core/resolve/index.ts`. Handing out the mutable `Map` lets a consumer seat
a bogus segment list under a path a deny rule resolves; `ALLOWED_ROOTS` is typed
`ReadonlySet` but erases to a live `Set`, so `.delete('subject')` makes every
`subject.*` path unresolvable — and `pathCache` memoizes that, so it sticks.
`clearPathCache()` covers the one legitimate operator need (multi-tenant
operators flushing periodically) and empties only the process-wide map.

### Pattern matching

| Function | `'*'` | Exact | Recursive |
| --- | --- | --- | --- |
| `matchesAction(pattern, action)` | all | yes | `'posts:*'` matches `posts:read` |
| `matchesResource(pattern, type)` | all | yes | both `':*'` and `'.*'` suffixes |
| `matchesResourceHierarchical(pattern, type)` | all | yes | only `'.*'` — **exported, not used by the engine** |
| `matchesScope(pattern, scope)` | all (also `undefined`/`null`) | yes | none — see `scopeCovers` |

`matchesResource` is the one the engine calls, at every level: rule targets,
policy targets and `explain()`. `matchesResourceHierarchical` is the strict
dot-only variant, a subset of it, kept exported for callers who want dot
semantics with no `':*'` support.

A bare pattern is a literal: `matchesResource('org', 'org:project')` is `false`,
and `matchesResourceHierarchical('dashboard', 'dashboard.users')` is `false`.
Authors opt into recursion with `'org:*'` / `'dashboard.*'`. The separator comes
from the pattern, so `'a.b.*'` does not match `'a:b:c'` and vice versa. `'.*'`
does not match the bare parent: `matchesResourceHierarchical('dashboard.*', 'dashboard')`
is `false`.

---

## 6. `src/core/pending`: buffered effects for a transaction

"Pending" here has nothing to do with a pending *decision* or a pending
*assignment*. Nothing in this module affects an authorization verdict. It is the
buffer for the two side effects an admin write normally performs immediately —
**cache invalidation** (including the fleet-wide broadcast through
`config.invalidator`) and **mutation events** (`hooks.onMutation`) — held until
the caller's database transaction commits.

A write is "pending" exactly when it was made through
`engine.withTransaction(tx).admin`. The row itself is written immediately, inside
the caller's transaction, by the transaction-bound adapter. What is deferred is
telling anyone about it.

```typescript
try {
  const pending = await db.transaction(async (tx) => {
    const perms = engine.withTransaction(tx)
    await perms.admin.assignRole(userId, 'admin', orgId)
    await tx.insert(members).values({ userId, orgId })
    return perms.pending
  })
  await pending.flush()   // invalidate, broadcast and emit only after the commit
} catch (err) {
  engine.cache.invalidate()   // the COMMIT may have landed: clear every cache, here and on the peers
  throw err
}
```

A failed `COMMIT` is an unknown outcome, not a rollback, and the callback never
hands back `pending`, so the `catch` clears every cache and publishes
`{ kind: 'all' }`. better-sqlite3 and `bun:sqlite` cannot hold this async
callback: better-sqlite3 throws `Transaction function cannot return a promise`
and the writes go on outside the transaction, and `bun:sqlite` commits each
write at once. On those drivers write through `engine.admin` without a
transaction.

Why: a rollback must not evict every node's cache for a write that did not
happen, and must not emit `role.assigned` for a grant the database threw away.
`pending.discard()` is the explicit rollback path. It also clears, on the shared
engine alone and with no broadcast, what the buffered entries name, for a shared
engine that read on the transaction's connection, as on one SQLite connection,
and cached a row the rollback undid. Call it on rollback in that setup. It cannot
mend the rest of that setup: on one connection shared by the process an open
transaction takes in every statement the process sends, from other requests
too, so its rollback undoes their writes, a ban that already resolved included,
and their reads see its middle state. Give each transaction a connection of its
own, make other statements wait while one is open, or do not use
`withTransaction` there.

A nested transaction, `perms.engine.withTransaction(sp)`, has a `pending` of its
own. Its invalidations also reach the outer `pending` at each write. Only the
outermost flush, after the real commit, clears the shared caches, publishes and
emits. Flushing the nested `pending` once its savepoint is released hands its
events to the outer one; discarding it after a rollback to the savepoint drops
them and takes back what an earlier flush handed up. The outer flush sends no
event of a nested `pending` neither flushed nor discarded, and logs that it
found one.

Reads on the bound view still see the transaction's own uncommitted writes,
because `buildBoundEngine` gives the local engine *fresh, empty* caches
(`src/core/engine/engine.bound.ts`). The first read goes to the transaction-bound
adapter, later ones come from those caches, and every write through `perms.admin`
clears them. A row written with `tx` itself after a read is not seen. Each admin write hits two sinks: the
local caches drop the entry immediately with `broadcast: false`, and the pending
buffer records it for the shared caches.

### The API

```typescript
function createPending<TRole extends string = string, TScope extends string = string>(
  target: IFlushTarget<TRole>,
  onMutation?: (event: IamEngineTypes.IMutationEvent<TRole, TScope>) => void | Promise<void>,
  forget?: Pending.ICacheSink<TRole>,
  on: { readonly discard?: () => void; readonly flush?: () => void } = {},
): {
  cache: Pending.ICacheSink<TRole>
  mutations: Pending.IMutationSink<TRole, TScope>
  pending: Pending.Effects<TRole, TScope>
}
```

`ICacheSink` and `IMutationSink` are exactly the structural shapes `createAdmin`
expects for its second argument, which is what lets a buffering sink stand in for
a real engine with no change to `createAdmin`. `target` is where `flush()` sends
each entry; a call may return the broadcast, and a rejection keeps the entry.
`forget` gets each entry `discard()` drops, and `on.discard` and `on.flush` run at
each `discard()` and at the start of each `flush()`, as a nested transaction uses
them.

`Pending.Effects` is what a consumer holds (`src/core/pending/pending.types.ts`):

| Member | Contract |
| --- | --- |
| `size` | distinct buffered invalidations |
| `mutationSize` | buffered mutation events |
| `flush(): Promise<void>` | applies in record order; idempotent; see below |
| `discard(): void` | drops both buffers, and clears on the shared engine alone what they named |
| `peek()` | a **copy** of each buffered invalidation |
| `peekMutations()` | a **copy** of each buffered mutation event |

`peek` returns a fresh array of fresh entries each read. The declared `readonly`
erases at runtime, and the live array is about to be flushed — a caller could
otherwise inject or reorder entries in it, or, before 6.1.0, edit an entry in
place, so the flush cleared the wrong cache and left a revoked role cached.

### De-duplication is asymmetric

Invalidations de-duplicate by cache key, so a long transaction touching one
subject a thousand times flushes one invalidation. `sameEntry`
(`src/core/pending/pending.ts`) treats `{kind:'roles', roleId:'admin'}`,
`{kind:'roles', roleId:'editor'}` and a bare `{kind:'roles'}` as three distinct
entries.

Mutation events do **not** de-duplicate: each write is a distinct entry in the
consumer's history, and collapsing two grants into one would misreport what
happened.

### `flush()` semantics

1. The invalidation buffer is **taken before applying**, so an invalidation
   triggered *during* the drain lands in the next batch rather than appending to
   this one — otherwise a re-entrant target either loses the entry or loops
   forever.
2. Each entry is applied to `target` in record order, which clears this engine at
   once, and only then does the flush wait for the broadcasts, together, each
   bounded by `adapterTimeoutMs`. Waiting on one broadcast before sending the next
   entry left a later revoke still allowed here while it hung. An entry whose
   broadcast throws, rejects or times out is collected, not abandoned. Before 6.1.0 the engine swallowed a failed
   broadcast, so the flush resolved and kept nothing to retry. The target fans out
   to the fleet invalidator, so a failure is a network failure, and the entries
   belong to a
   transaction that has **already committed** — dropping one leaves every node's
   cache answering from pre-commit state, which is a stale allow after a revoke.
3. Mutation events drain **after** the invalidations, so a consumer reacting to
   an event already reads post-invalidation caches of this engine, and of
   engines in the same process that share its invalidator. An engine on another
   node drops its cache when the bus delivers the message, or at `cacheTTL` if
   the bus is down, so a consumer that needs the new answer asks the engine that
   wrote. They drain even when an
   invalidation failed: the transaction committed, so the history is true
   whatever the cache fan-out did.
4. A throwing `onMutation` is logged and **swallowed**, never re-buffered. The
   hook is an observer; a retry of `flush()` exists to re-apply invalidations,
   and dragging a buggy handler through every retry would block them.
5. If anything failed, the failed entries are put back at the **front** of the
   buffer (ahead of anything recorded during the drain, and de-duplicated against
   it) and an `AggregateError` is thrown:
   `N of M invalidations could not be applied and remain buffered - retry flush()`.
   Its `.errors` carries every failure, not only the first.

A retry re-applies exactly the failed entries; the ones that already succeeded
are not re-broadcast. A flush with nothing buffered is a no-op.

---

## 7. Batch writes

### The API

`engine.admin` exposes four list-taking methods
(`src/core/engine/engine.types.ts`):

```typescript
assignRoles(rows: readonly IAssignRow[]): Promise<Batch.Result<IAssignRow, Batch.Change>>
revokeRoles(rows: readonly IRevokeRow[]): Promise<Batch.Result<IRevokeRow, Batch.Change>>
moveRoleScopes(rows: readonly IMoveRow[]): Promise<Batch.Result<IMoveRow>>
invalidateSubjects(subjectIds: readonly string[]): void
```

`invalidateSubjects` is the odd one out: it is synchronous, returns `void`, and
produces no outcomes. It only collapses duplicate ids and drops cache entries.

Row shapes: `ITripleRow` is `{ subjectId, roleId, scope? }`; `IAssignRow` adds
`opts?: IAssignOptions` (`startsAt`, `expiresAt`, `attributes`, `actor`);
`IRevokeRow` adds `opts?: IRevokeOptions`; `IMoveRow` is
`{ subjectId, roleId, fromScope?, toScope?, actor? }`.

```typescript
const result = await engine.admin.assignRoles([
  { subjectId: 'u1', roleId: 'admin' },
  { subjectId: 'u2', roleId: 'editor', scope: 'org-1' },
])
result.applied            // 2 — always outcomes.length
result.outcomes[0].row    // the very object you passed in
result.outcomes[0].value  // { changed: true } | { changed: false } | {}
```

### Every outcome is `ok`

```typescript
type Outcome<TRow, T = void> = { row: TRow; ok: true; value: T }
```

`src/core/batch/batch.types.ts`. This is **not** a discriminated union. There
is no `ok: false` arm and no `FailureReason`. Both role writes are idempotent, so
a row the statement did not move is still applied — the postcondition ("the
subject does / does not hold this role here") holds either way — and reporting it
as a miss would contradict the single-row `assignRole`, which calls the same case
success. An earlier version *did* carry an `ok: false` arm; nothing in the
package could produce one, both producers hard-coded `ok: true`, and the `failed`
counter derived from it was structurally always zero. `if (!outcome.ok)` was dead
code against a documented contract.

The outcome carries the **row**, not an id. A role assignment is a
`(subject, role, scope)` triple of free-form strings, and every encoding of three
of those into one key is ambiguous or unreadable — an earlier version joined them
with a space, so `('a b', 'c')` and `('a', 'b c')` collided, and nothing rejects
a space in a subject id. Outcomes are in input order, so index matching stays
exact, and two structurally identical rows stay two addressable entries.

### `changed`, and how a write is credited

```typescript
type Change = { readonly changed?: boolean }
```

| `changed` | Meaning |
| --- | --- |
| `true` | this row accounts for a write the statement made |
| `false` | the row was already in the requested state, **or** an earlier row of the same batch already accounts for that write |
| absent | the driver could not say, and did not guess |

Absent on MySQL (no `RETURNING`) and on every adapter that loops the single-row
methods, which return `void`. Neither pays an extra read to find out.

`creditWrites(requested, written, accountsFor)` (`src/core/batch/batch.ts`)
implements the rule: requested rows are walked in order and each claims **one**
write not already claimed. So:

- Listing the same triple twice reports `true` then `false` — the database made
  one write.
- Revoking `{u1, admin}` alongside `{u1, admin, scope: 'org-1'}` credits the
  wildcard row, which already covers the narrower one. Neither is rejected; both
  are answered honestly.
- A wildcard revoke that removed three rows claims **one** write, not three —
  claiming all three would starve two later rows that each genuinely accounted
  for one.
- Three identical requests against two writes credit indices `[0, 1]`, never all
  three.

The answer does not depend on the order the driver returned its rows in.

### Atomicity

**A batch is whole to a check only in one statement or one transaction.** What
it is:

| Guarantee | Holds? |
| --- | --- |
| every row validated before any is written | yes — a pre-pass, which on the per-row path also asks `getRole` once per distinct role, where `storesGrantWindows` is `false` refuses a window, and asks the adapter's `assertWritableGrant` of every row; a row with a field the engine does not read is refused with `UNKNOWN_FIELD` |
| all rows land or none, standalone | through the adapter's `assignRoleMany` or `revokeRoleMany`, which the contract makes all or nothing to a reader; **no** on the per-row path |
| one subject's rows seen together, standalone | on the per-row path a batch that gives one subject more than one role is refused before any write with `IAM_ENGINE_BATCH_NOT_ATOMIC` (`meta: { subjectId, constraint }`); rows for different subjects, or one role at several scopes, are written row by row |
| all rows land or none, inside your transaction | yes — a throw aborts your transaction |
| the subject caches cleared once | yes: every cached subject, once a batch, however many rows it has |

Every failure is **hard**: a constraint violation or driver error throws. iam has
no optimistic-lock miss to soften, so an error means the write genuinely failed
and the caller's transaction should abort rather than the batch reporting a
per-row failure and carrying on. `loopFallback`
(`src/core/batch/batch.ts`) awaits serially and rejects on the first throw —
row three is never attempted after row two fails.

The pre-pass in `engine.libs.ts` (`assertTriple` per row for `assignRoles` and
`revokeRoles`, the same checks on both scopes in `moveRoleScopes`) validates
`subjectId`, `roleId`, `actor`, `scope` and the `'*'`/`''` scope rules *before*
the write loop. It is a pre-pass and not a per-row check because a caller who fixes a
malformed row and retries would otherwise double-apply every row that had already
landed.

### Partial-batch failure semantics

When the write loop throws part-way, `settlePartialBatch`
(`engine.libs.ts`) runs before the error propagates:

- **Every cached subject is dropped**, not just the landed ones. On the
  set-based path the adapter cannot say how far it got, and dropping a cache
  entry that did not need it costs one reload where keeping one costs a wrong
  answer. Letting the throw skip invalidation left the engine answering from a
  cache the store had moved past — for a revoke, a grant that outlives its own
  deletion, until the TTL expires. Measured: a three-row `revokeRoles` failing on
  row two left row one revoked in the store while `can()` still answered `true`.
- **Only rows known to have landed are announced.** On the loop path that is the
  rows before the failure; on the set-based path it is *none*, because emitting a
  grant that may not exist is the same defect pointed the other way.
- The events emitted on this path carry no `changed` (they go through
  `appliedRows(landed, null)`).
- The original error is then rethrown.

### Per-adapter differences

| Adapter | `assignRoleMany` / `revokeRoleMany` | `changed` |
| --- | --- | --- |
| drizzle (pg/sqlite) | one lookup per row (an elapsed duplicate is deleted), then one multi-row `INSERT … ON CONFLICT DO NOTHING … RETURNING`; one `DELETE` with an `OR`ed `WHERE … RETURNING` | reported |
| drizzle (mysql) | same statements, the insert an `ON DUPLICATE KEY UPDATE` that changes nothing | **absent** — no `RETURNING` |
| drizzle without `ops.or` | `revokeRoleMany` degrades to one `DELETE` per row | reported |
| prisma | `assignRoleMany` in one interactive `$transaction`, rows read and created one by one; no `revokeRoleMany`, so `createAdmin` loops `revokeRole` | **absent** |
| memory, file, redis, http | not implemented — `createAdmin` loops the single-row methods | **absent** |

Drizzle runs both methods in one transaction of its own on Postgres and MySQL,
a savepoint inside yours, and reads each role with `FOR SHARE` (Postgres) or
`FOR UPDATE` (MySQL) inside it. Where no transaction opens, on SQLite and on a
driver such as neon-http, it refuses a batch in more than one statement that
gives one subject more than one role, and on MySQL any batch of more than one
row, with `IAM_ENGINE_BATCH_NOT_ATOMIC`. Prisma refuses such a batch the same
way where `$transaction` runs no interactive transaction.

`assignRoleMany` returns *indices into `rows`* rather than a subset of `rows`, so
two rows asking for the same write stay distinguishable and an implementation is
not silently required to return the very objects it was handed. `null` means
"written, but I cannot say which rows moved" — an honest answer that costs no
extra round trip. See `src/core/types/adapter.ts` for the full contract and
[`adapters-sql.md`](./adapters-sql.md) for the SQL.

`moveRoleScopes` has no set-based form to fall back *from*. Where the adapter
has `updateAssignmentScope`, as every shipped one does, it calls that per row.
Otherwise the engine moves the grants itself, in two stages. `prepareMove` reads
and checks every move before the first write: it checks the grant actually
exists (`heldGrant`), since falling through on a `false` return created the
grant for a subject who held nothing; reads the role list as a list of ids,
matched exactly, and refuses one answered as text; carries the grant's
attributes from `getSubjectScopedRoles`; and refuses with
`IAM_ENGINE_SCOPE_MOVE_FAILED` before writing: `'time-boxed'` while
`getSubjectGrantBoundary`, read before the grant, reports a window ahead, since
no read answers which grant has it; `'window-unknown'` with no such method
unless the adapter declares `storesGrantWindows: false`; `'unscoped'` for any
unscoped grant, as the revoke with no scope would take the role at every scope,
and no read can show there is no scoped grant to lose; and `'not-atomic'`
outside a transaction for a move between two spellings of one scope
(`scopesAlike`), or a batch that moves more than one role of one subject. It
asks the adapter's `assertWritableGrant`, where it has one, of both ends, and
throws that refusal with nothing written.

`runMoves` then writes every grant at its new scope, then takes every old one,
then reads each moved grant at its new scope and writes it again where it is
missing (`confirmNew`), so a subject holds the role at one scope or both all
along. A failed add takes back the adds before it (`undoAdd`): `'restored'`
when the store refused it before writing (`refusedWrite`, a list of codes and
of HTTP statuses) and every earlier add was taken back, else `'unsettled'`.
After a failure past the adds nothing more is written, since writing a missing
grant again could land it before the ban beside it: `settledAfterFailure` only
reads, and the error's `meta.unsettled` lists every move not done, with
`heldAtNeither: true` on one read as held at neither scope. `emitProgress` sends
an event for each write that landed, a `role.scope-changed` for a move done.
`'lost'` is no longer thrown (`a-scope-move-without-an-update.test.ts`). Each
write drops every cached subject, as a store whose id column ignores case may
hold the grant under another spelling of the id, and a check between the
writes caches the subject anew.

### Events

One `role.assigned` / `role.revoked` per row, with no de-duplication — two grants
of the same role are two entries in the consumer's history even though they are
one cache job. `changed` on the event is read off the outcomes rather than
recomputed, so what a consumer sees on the event and on the returned
`Batch.Result` cannot disagree. Every emit is placed after the adapter write has
resolved *and* after the cache invalidation, and is awaited: a consumer writing
the event to its own history table wants that write to have happened before
`assignRoles` resolves.

---

## Behaviour worth knowing before you design a role graph

Each of these is current, pinned behaviour. The section exists because each one
answers differently from what a first reading of the API suggests, not because
any of them is unsettled.

1. **`IRole.scope` confines only that role's own permissions**, not what it
   inherits — §3.4. **Do:** declare the scope where the permission is declared,
   or scope the assignment.
2. **`scopeCombine: 'override'` reads the retagged scoped roles**, so an
   inherited role that declares a child scope shadows the parent assignment at
   that child — §3.2, "Override shadowing". A deny that targets the shadowed
   role stops applying there with it, and an allow that needs a role held at a
   broader level to be absent no longer finds it there. **Do:** stay on the
   default `union` unless every declared scope in the catalog sits at or above
   the level you assign at, and under `override` write a deny against the
   action, the resource or attributes, not a role, and keep a state such as a
   suspension off the role list.
3. **A role-level `scope: '*'` is honoured as global at runtime, but the field
   is typed `TScope`.** `IPermission.scope` is `TScope | '*'`
   (`src/core/types/access-control.ts`); `IRole.scope` is `TScope`.
   `effectiveScopeOf`, which both engines use, reads `'*'` at either
   level as global, and `rbac.test.ts` pins that a role-level `'*'` emits no
   scope condition. The
   consequence is only for the type checker: under a narrowed `TScope` union,
   `scope: '*'` type-checks on a permission and does not on a role. **Do:**
   declare the global marker on the permission, or leave `IRole.scope` off
   entirely — omitting it is the same thing at runtime.

