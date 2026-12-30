# Builder and explain

`src/core/builder` is the authoring surface: four fluent builders that emit the
plain `IRole`, `IRule` and `IPolicy` objects the engine enforces.
`src/core/explain` is the reading surface: one function that re-runs a request
against every policy and returns the full decision trace instead of a boolean.
Both are published entry points — `@gentleduck/iam/core/builder` and
`@gentleduck/iam/core/explain`, and both are re-exported from the package root.
This document covers every chainable method, the inputs the builder now refuses
outright, and how to read a trace back to the condition that denied a request.

The policy *types* the builder emits are documented in
[`core-schema.md`](./core-schema.md); the semantics of each condition operator
are in [`core-evaluate.md`](./core-evaluate.md). Neither is restated here.

---

## 1. Exports

| Entry point | Value exports | Type exports |
| --- | --- | --- |
| `@gentleduck/iam/core/builder` | `definePolicy`, `PolicyBuilder`, `defineRole`, `RoleBuilder`, `IAM_CRUD_ACTIONS`, `defineRule`, `RuleBuilder`, `when`, `When`, `iamChosenWhen` | `IamCrudAction`, `WhenGroupFn` |
| `@gentleduck/iam/core/explain` | `explainEvaluation`, `iamEscapeHtml` | `Explain` (namespace) |

`src/core/builder/index.ts` is four `export *` lines over `policy.ts`,
`role.ts`, `rule.ts` and `when.ts`. `src/core/explain/index.ts` is three named
exports; `tracePolicy` in `explain.libs.ts` is exported from the module but
not from the entry point, so it is not public API.

`createIam()` (`src/core/config/config.ts`) returns the same four builders
pre-bound to your action / resource / role / scope unions. Prefer it — see §2.1.

## 2. The four builders

```mermaid
flowchart LR
    W["when() → When<br/>conditions"] -->|"buildAll / buildAny / buildNone"| RU
    W -->|"grantWhen callback"| RO
    RU["defineRule() → RuleBuilder<br/>one allow/deny statement"] -->|".build()"| IRULE["IRule"]
    IRULE -->|"PolicyBuilder.addRule"| P
    RU -.->|"inline via PolicyBuilder.rule(id, fn)"| P
    P["definePolicy() → PolicyBuilder<br/>rules + combining algorithm"] -->|".build()"| IPOLICY["IPolicy"]
    RO["defineRole() → RoleBuilder<br/>permissions + inheritance"] -->|".build()"| IROLE["IRole"]
    IROLE -.->|"rolesToPolicy() at request time"| IPOLICY
```

Roles and policies are not two systems. `rolesToPolicy()`
(`src/core/rbac/rbac.ts`) turns every role into a synthetic ABAC policy with
the id `__rbac__`, so a `RoleBuilder` grant and a `RuleBuilder` rule are
evaluated by the same code and appear side by side in an explain trace. See
[`core-rbac.md`](./core-rbac.md).

### 2.1 Generic slot order differs per factory

Each factory takes its type parameters in a different order. This is a real
trap — passing them positionally to the wrong factory type-checks and then
makes `.role()` demand a scope literal.

| Factory | Type parameter order |
| --- | --- |
| `definePolicy<TAction, TResource, TRole, TScope, TContext>` | action, resource, **role**, **scope** |
| `defineRole<TRole, TAction, TResource, TScope, TContext>` | **role first**, then action, resource, scope |
| `defineRule<TAction, TResource, TScope, TRole, TContext>` | action, resource, **scope**, **role** |
| `when<TAction, TResource, TRole, TScope, TContext, TActiveResource>` | action, resource, **role**, **scope** |

`when()`'s order was wrong until `ff6f1126` — it declared `TScope` third and
`TRole` fourth but handed them to `When` in the opposite slots, so `.role()`
accepted a scope and `.scope()` accepted a role. Nothing failed at runtime; the
typed surface simply lied, which is the only thing those generics exist for.
Fixed and pinned in `builder-authoring-hazards.test.ts`. It is a
breaking change only for callers who passed all four explicitly.

The way to not think about any of this:

```ts
import { createIam } from '@gentleduck/iam'

const iam = createIam({
  actions: ['read', 'update', 'delete', 'publish'] as const,
  resources: ['doc'] as const,
  roles: ['viewer', 'editor', 'admin'] as const,
  scopes: ['org-a', 'org-b'] as const,
  context: {} as unknown as AppContext,
})

iam.defineRole('editor')   // RoleBuilder, all four unions bound
iam.definePolicy('drafts') // PolicyBuilder
iam.defineRule('r1')       // RuleBuilder
iam.when()                 // When
```

### 2.2 `RoleBuilder` — `src/core/builder/role.ts`

| Method | Effect | Accumulates? |
| --- | --- | --- |
| `.name(n)` | Display name. Defaults to the role id. | replaces |
| `.desc(d)` | Description. Never consulted during evaluation. | replaces |
| `.inherits(...ids)` | Parent roles, resolved recursively, cycles skipped. | **replaces** |
| `.scope(s)` | Default scope for *every* permission in the role. | replaces |
| `.grant(action, resource, scope?)` | One permission. `'*'` allowed for either. | appends |
| `.grantScoped(scope, action, resource)` | One scoped permission. | appends |
| `.grantWhen(action, resource, fn)` | One conditional permission; `fn` gets a `When`. | appends |
| `.grantAll(resource)` | `grant('*', resource)`. | appends |
| `.grantRead(...resources)` | `grant('read', r)` per resource. | appends |
| `.grantCRUD(resource)` | Four grants: `create`, `read`, `update`, `delete`. | appends |
| `.meta(m)` | Arbitrary attributes. Never consulted during evaluation. | replaces |
| `.build()` | Validates, returns a plain `IRole`. | — |

`.inherits()` is the only `.grant`-adjacent method that replaces rather than
appends. `.inherits('a').inherits('b')` declares `['b']` alone, and a bare
`.inherits()` wipes the list — and because `build()` omits an empty list, the
wipe is indistinguishable from a role that never declared a parent. Dropping an
inheritance edge drops every permission that flowed through it, so the symptom
is a denial, not an error. Pinned in `inherits-replaces.test.ts`.

`.grantRead()` and `.grantCRUD()` are gated on the declared action union:

```ts
grantRead(...resources: ('read' extends TAction ? TResource | '*' : never)[]): this
grantCRUD(resource: IamCrudAction extends TAction ? TResource | '*' : never): this
```

The helpers used to cast straight past `TAction`, so a config declaring
`actions: ['view', 'edit']` still compiled a `read` grant that no request could
ever match — a permission that looks granted and denies. The conditional
parameter type turns that into a compile error at the call site. Export
`IAM_CRUD_ACTIONS` (`role.ts`) so a config can spell its action list as
`[...IAM_CRUD_ACTIONS, 'publish']` and keep `grantCRUD` callable.

`.scope(s)` and `.grantScoped(...)` are different tools. `.scope()` puts a scope
condition on every rule generated from the permissions the role grants itself;
under `IConfig.scopeMode: 'hierarchical'` it also covers everything beneath it,
so `'org-1'` fires for `'org-1.team-a'`. The permissions it inherits keep the
scope of the role that grants them, so a scoped role held globally still grants
those in every tenant and on an unscoped request. A scoped assignment confines
both.
`.grantScoped()` scopes a single permission, which is how you mix global and
scoped grants in one role.

Inherited permissions cannot be selectively removed. To restrict below what a
parent grants, write an ABAC deny policy.

### 2.3 `RuleBuilder` — `src/core/builder/rule.ts`

| Method | Effect | Counts as configuring the grant? |
| --- | --- | --- |
| `.allow()` | Effect `allow`. This is also the default. | yes |
| `.deny()` | Effect `deny`. | yes |
| `.on(...actions)` | Actions this rule covers. Replaces. | yes |
| `.of(...resources)` | Resources this rule covers. Replaces, and narrows `TActiveResource` so `.when(w => w.resourceAttr(...))` autocompletes that resource's attributes. | yes |
| `.forScope(...scopes)` | Prepends a `scope` condition at build time. `'*'` entries are dropped. | yes |
| `.when(fn)` | ANDs an `all` group on. | **only if the callback added a condition** |
| `.whenAny(fn)` | ANDs an `any` group on. | yes, always |
| `.priority(p)` | Ranking for `highest-priority` / `first-match`. Default `10`. | no |
| `.desc(d)` | Description. Surfaced in explain output. | no |
| `.meta(m)` | Arbitrary attributes. | no |
| `.build()` | Merges the scope condition, validates, returns a plain `IRule`. | — |

The rightmost column is the whole safety story — see §4.

`.when()` and `.whenAny()` **AND onto** whatever is already there
(`_addConditions`, `rule.ts`). Replacing would let a second call silently
drop the first restriction, turning a narrow rule into a broad one. Two
`.when()` calls nest:

```ts
defineRule('post.update')
  .allow().on('update').of('post')
  .when((w) => w.attr('department', 'eq', 'engineering'))
  .when((w) => w.attr('level', 'gte', 5))
  .build().conditions
// { all: [ { all: [ …department ] }, { all: [ …level ] } ] }
```

A single `.when()` stays flat — no wrapper is added. `.forScope()` composes
order-independently with `.when()`: the scope condition is prepended in
`build()`, not at call time, so `.forScope().when()` and `.when().forScope()`
emit identical objects (`builder.test.ts`).

### 2.4 `PolicyBuilder` — `src/core/builder/policy.ts`

| Method | Effect |
| --- | --- |
| `.name(n)` | Display name. Defaults to the policy id. |
| `.desc(d)` | Description. |
| `.version(v)` | Version number. **Omitted entirely when unset** — see §4.6. |
| `.algorithm(a)` | Intra-policy conflict resolution. Default `'deny-overrides'`. |
| `.target(t)` | `{ actions?, resources?, roles? }`. A request that misses any listed target skips the policy — its rules are never evaluated. |
| `.rule(id, fn)` | Inline `RuleBuilder` callback; the built rule is appended. |
| `.addRule(rule)` | Append a pre-built `IRule`. |
| `.build()` | Validates via `validatePolicy`, returns a plain `IPolicy`. |

| Algorithm | Behaviour | Use for |
| --- | --- | --- |
| `deny-overrides` | Any matched deny wins. Default. | restriction policies |
| `allow-overrides` | Any matched allow wins. | permissive / RBAC-shaped rules |
| `first-match` | Highest-priority matched rule wins, source order on a tie. | firewall-style ordered lists |
| `highest-priority` | Highest priority number wins. | emergency overrides |

`.algorithm()` decides conflicts *inside* one policy. Conflicts *across*
policies are the engine's `policyCombine` (`'and'` by default). The two are
independent; see [`core-engine.md`](./core-engine.md).

A deny-only policy is a trap under the default `policyCombine: 'and'`: it is
applicable to the action it names, finds no matching rule, and votes its
`defaultEffect` — which vetoes the very requests it meant to let through. Pair
every guard rule with an allow at low priority for the same actions and
resources, as the worked catalog below does. An allow on `'*'` and `'*'` would go
too far: on an action and resource no role grants, the roles cast no vote, so
that rule alone would allow everyone.

Once a policy has an allow rule, `.build()` refuses a target pair none of them
covers:

```
IamError: IAM_VALIDATION_FAILED
meta.issues: ['UNREACHABLE_TARGET at "targets": Target admits "write" but no allow rule covers
it, so this policy can never allow it. Add a rule that allows it, or narrow the target.']
```

A policy with no rules at all builds fine: `definePolicy('p').build()` returns
`{id:'p', name:'p', algorithm:'deny-overrides', rules:[]}`.

### 2.5 `When` — `src/core/builder/when.ts`

Every method appends one item and returns `this`. The terminal `buildAll()` /
`buildAny()` / `buildNone()` emit `{all:[…]}` / `{any:[…]}` / `{none:[…]}`.

| Method | Emits |
| --- | --- |
| `.check(field, op, value?)` | `{ field, operator: op, value }` — the raw form, typed against `TContext` |
| `.eq` / `.neq` / `.gt` / `.gte` / `.lt` / `.lte` | the named operator on `field` |
| `.in(field, values)` | `{ operator: 'in', value: values }` |
| `.contains(field, value)` | `{ operator: 'contains' }` |
| `.exists(field)` | `{ operator: 'exists' }` — no `value` key |
| `.matches(field, regex)` | `{ operator: 'matches', value: regex }` |
| `.role(id)` | `{ field: 'subject.roles', operator: 'contains', value: id }`, or `{ operator: 'in', value: [id] }` for an id that starts with `$` |
| `.roles(...ids)` | `{ field: 'subject.roles', operator: 'in', value: ids }` |
| `.scope(id)` | `{ field: 'scope', operator: 'eq', value: id }`, or `{ operator: 'in', value: [id] }` for an id that starts with `$` |
| `.scopes(...ids)` | `{ field: 'scope', operator: 'in', value: ids }` |
| `.resourceType(...types)` | `{ field: 'resource.type', operator: 'in', value: types }`; `'*'` throws `IAM_BUILDER_ARGUMENT_INVALID` with `reason: 'wildcard'` |
| `.isOwner(ownerField?)` | `{ field: ownerField ?? 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' }` |
| `.attr(path, op, value?)` | prefixes `subject.attributes.` |
| `.resourceAttr(path, op, value?)` | prefixes `resource.attributes.` |
| `.env(path, op, value?)` | prefixes `environment.` |
| `.and(fn)` / `.or(fn)` / `.not(fn)` | appends a nested `all` / `any` / `none` group as one item |

`.roles()`, `.scopes()` and `.resourceType()` throw when called with **zero**
arguments — see §4.4. `.resourceType('*')` throws too. A condition compares, so it
matched only the type named `*`, and a deny written with it never fired. Read as
"any type" it could only be dropped, which changes what an `or` or a `not` around
it means, so it is refused; leave the condition out to mean any type. Its
parameter is `TResource[]`, so with declared resources `'*'` does not compile. `.check`, `.eq`, `.neq`, `.contains`, `.attr`,
`.resourceAttr` and `.env` also accept a `$`-prefixed dollar path as the value
(`'$subject.id'`, `'$resource.attributes.ownerId'`), resolved against the request
at evaluation time. `.gt` / `.gte` / `.lt` / `.lte` take a number only, so use
`.check()` to compare with a path. A `$` path inside the list of `.in()` stays
plain text, and `matches` refuses one; see §4.7. So `.in()` types each element
as `DotPath.ListValue<TContext, P>`, the field's own type or a list field's
element type, with no `$` path: a field declared as a union of literals refuses
one at compile time. Up to 6.0.0 the list offered every `$` path.

`.role()`, `.scope()` and a one-scope `.forScope()` take an id, which is text.
They write it with `textCondition` (`rbac.libs.ts`), as `rolesToPolicy` does, so
an id that starts with `$` is written as `in [id]`, which is never resolved, and
stays text through JSON. Before 6.0.1, `.forScope('$scope')` and
`.scope('$scope')` compared the request's scope with itself and held in every
scope, and `.role('$scope')` held for a subject whose roles held the request's
scope.

`when()` is also usable standalone, to build a group once and hand it to
several rules. That idiom is the reason `iamChosenWhen` exists (§4.3).

---

## 3. A worked catalog

Everything below is the real output of running this code against this version
of the package. Nothing is hand-written.

### 3.1 Roles

```ts
const viewer = iam.defineRole('viewer')
  .name('Viewer')
  .desc('Reads published docs')
  .grant('read', 'doc')
  .build()

const editor = iam.defineRole('editor')
  .name('Editor')
  .inherits('viewer')
  .grantWhen('update', 'doc', (w) => w.attr('department', 'eq', 'engineering'))
  .grantScoped('org-a', 'publish', 'doc')
  .meta({ tier: 'staff' })
  .build()

const admin = iam.defineRole('admin')
  .name('Admin')
  .inherits('editor')
  .grant('delete', 'doc')
  .build()
```

```jsonc
// viewer — note the absent `inherits`, `scope` and `metadata` keys
{ "id": "viewer", "name": "Viewer", "description": "Reads published docs",
  "permissions": [{ "action": "read", "resource": "doc" }] }

// editor
{ "id": "editor", "name": "Editor",
  "permissions": [
    { "action": "update", "resource": "doc",
      "conditions": { "all": [
        { "field": "subject.attributes.department", "operator": "eq", "value": "engineering" }
      ] } },
    { "action": "publish", "resource": "doc", "scope": "org-a" }
  ],
  "inherits": ["viewer"],
  "metadata": { "tier": "staff" } }

// admin
{ "id": "admin", "name": "Admin",
  "permissions": [{ "action": "delete", "resource": "doc" }],
  "inherits": ["editor"] }
```

`editor` carries no `read` permission of its own — inheritance supplies it at
`rolesToPolicy()` time, which is why the trace in §5.5 shows a rule described
`Editor: read on doc (via Viewer)` that exists in no authored object.

### 3.2 A guard policy with a target and a catch-all

```ts
const drafts = iam.definePolicy('drafts')
  .name('Draft visibility')
  .desc('Only the owner may read an unpublished draft')
  .version(3)
  .algorithm('deny-overrides')
  .target({ actions: ['read'], resources: ['doc'] })
  .rule('deny-foreign-drafts', (r) => r
    .deny()
    .desc('A draft is private to its owner')
    .priority(100)
    .on('read')
    .of('doc')
    .when((w) => w.resourceAttr('status', 'eq', 'draft').not((n) => n.isOwner())))
  .rule('otherwise-defer', (r) => r.allow().on('read').of('doc').priority(1))
  .build()
```

```jsonc
{
  "id": "drafts",
  "name": "Draft visibility",
  "description": "Only the owner may read an unpublished draft",
  "version": 3,
  "algorithm": "deny-overrides",
  "rules": [
    {
      "id": "deny-foreign-drafts",
      "effect": "deny",
      "description": "A draft is private to its owner",
      "priority": 100,
      "actions": ["read"],
      "resources": ["doc"],
      "conditions": { "all": [
        { "field": "resource.attributes.status", "operator": "eq", "value": "draft" },
        { "none": [
          { "field": "resource.attributes.ownerId", "operator": "eq", "value": "$subject.id" }
        ] }
      ] }
    },
    {
      "id": "otherwise-defer",
      "effect": "allow",
      "priority": 1,
      "actions": ["read"],
      "resources": ["doc"],
      "conditions": { "all": [] }
    }
  ],
  "targets": { "actions": ["read"], "resources": ["doc"] }
}
```

Three things to read off that pairing. `.not(n => n.isOwner())` becomes a
nested `{none:[…]}` item *inside* the outer `all`, not a sibling group.
`.isOwner()` writes the literal string `'$subject.id'` — the engine resolves it
per request. And `otherwise-defer` emits `conditions: {all: []}`, which imposes
no condition on top of the `read` / `doc` pair it already named. That rule builds
without complaint: §4.1 refuses a builder that named *nothing*, not the empty
group on its own.

### 3.3 A scoped, disjunctive window

```ts
const changeWindow = iam.definePolicy('change-window')
  .name('Change window')
  .algorithm('deny-overrides')
  .rule('deny-out-of-hours', (r) => r
    .deny()
    .on('update', 'delete')
    .of('doc')
    .priority(100)
    .forScope('org-a', 'org-b')
    .whenAny((w) => w.env('hour', 'lt', 9).env('hour', 'gte', 18)))
  .rule('in-hours', (r) => r
    .allow()
    .on('update', 'delete')
    .of('doc')
    .priority(1)
    .when((w) => w.env('hour', 'gte', 9).env('hour', 'lt', 18)))
  .build()
```

```jsonc
{
  "id": "change-window",
  "name": "Change window",
  "algorithm": "deny-overrides",
  "rules": [
    {
      "id": "deny-out-of-hours",
      "effect": "deny",
      "priority": 100,
      "actions": ["update", "delete"],
      "resources": ["doc"],
      "conditions": { "all": [
        { "field": "scope", "operator": "in", "value": ["org-a", "org-b"] },
        { "any": [
          { "field": "environment.hour", "operator": "lt",  "value": 9 },
          { "field": "environment.hour", "operator": "gte", "value": 18 }
        ] }
      ] }
    },
    { "id": "in-hours", "effect": "allow", "priority": 1,
      "actions": ["update", "delete"], "resources": ["doc"],
      "conditions": { "all": [
        { "field": "environment.hour", "operator": "gte", "value": 9 },
        { "field": "environment.hour", "operator": "lt",  "value": 18 }
      ] } }
  ]
}
```

`.forScope()` with two scopes emits one `in` condition; with one scope it emits
`eq` (`rule.ts`). It is prepended to the `all` group, and the `whenAny`
group rides underneath as a single nested item — which is what makes "outside
the window" a disjunction rather than "neither bound holds".

The allow carries the window too. A condition on a field the request does not
carry is false, so the deny does not fire for a check with no `hour`, and an
allow with no condition would let that check through. With the window on the
allow, such a check matches neither rule and falls to `defaultEffect`, so it is
denied.

---

## 4. Builder safety rules

**A builder that silently emits a match-everything rule is the worst failure
this package can produce.** The rule below is the reason this section exists.

> `RuleBuilder`'s defaults are `effect: 'allow'`, `actions: ['*']`,
> `resources: ['*']`, `conditions: {all: []}`. `{all: []}` is `.every` over an
> empty array, which is `true`. So an *unconfigured* `RuleBuilder` is not an
> empty rule. It is **allow everything, unconditionally**.

`PolicyBuilder.rule()` carried a comment claiming `build()` refused that shape.
It did not — until `8a2f5146`. The validator does detect it (`BROAD_ALLOW`,
`validate.libs.ts`) but as `type: 'warning'`, and `build()` keeps only
`type: 'error'`, so the verdict was computed and dropped with no console output
and no return channel. Nobody ever saw it.

### 4.1 What `build()` now refuses

`RuleBuilder.build()` throws unless something that shapes *what is granted* was
said. `desc`, `priority` and `meta` do not count: they annotate a rule, they do
not narrow it.

| You wrote | You get | Write instead |
| --- | --- | --- |
| `defineRule('r').build()` | `IAM_BUILDER_RULE_UNCONFIGURED`, meta `{ ruleId: 'r' }` | `.allow()` if the broad grant is intended, otherwise `.on()` / `.of()` / `.when()` |
| `.desc('todo').priority(5).meta({…}).build()` | same error | as above |
| `.rule('r1', (r) => r)` on a policy | same, thrown by `.rule()` itself | configure the rule inside the callback |
| `.rule('r1', () => new RuleBuilder('other'))` | same | return the builder you were given, configured |
| `defineRule('r').when((w) => w).build()` | same — an empty `all` group is not evidence anything was configured | add at least one condition, or say `.on()` / `.of()` / `.allow()` |
| `.forScope()` | `IAM_BUILDER_RULE_SCOPE_EMPTY`, meta `{ ruleId: 'r' }` — a scope restriction that names nothing would leave the rule global, the opposite of the intent | `.forScope('*')` for a genuinely global rule |
| `.forScope(...tenantIds)` where `tenantIds` is empty at runtime | same error | guard the list, or pass `'*'` |
| `.forScope('org-1').forScope('org-2')` | `IAM_VALIDATION_FAILED`, `INVALID_RULE` at `forScope` — up to 6.0.0 the second call replaced the first list, so a deny no longer denied at `org-1`, and merging would widen an allow the same way | name every scope in one call |
| `.forScope(row.slug)` where `slug` is `undefined` or `null` | `IAM_BUILDER_ARGUMENT_INVALID`, meta `{ method: 'RuleBuilder.forScope', reason: 'not-text', got: 'undefined' }`. `RoleBuilder.scope`, `RoleBuilder.grantScoped`, `When.scope` and `When.scopes` refuse it too: the role was held in every scope, and `scope eq null` holds for every unscoped request | check the row first |

The `forScope` spread is the one that reaches production. The first cut of this
guard gated on *which methods were called*: `forScope` set the configured flag
and only then discovered it had no scope to apply, so a rule meant to be
tenant-restricted built global, unconditional, and passed the guard. The check
now gates on what the rule became. All of it is pinned in
`rule-untouched-refusal.test.ts`.

Deliberate breadth still builds. `defineRule('r').allow().build()` returns
`allow / ['*'] / ['*'] / {all: []}` — the opt-in is saying `.allow()` out loud.
`.forScope('*')` also builds: it narrows nothing, but it is an explicit
statement about scope, not silence.

The refusal is about *silence*, not about the empty group itself. An empty
`when` on a rule that said something else builds normally:
`defineRule('r').on('read').of('post').when(w => w).build()` returns
`allow / ['read'] / ['post'] / {all: []}`. Only the builder where nothing at all
shaped the grant is refused.

### 4.2 `when` versus `whenAny`: the asymmetry is deliberate

| Group | Empty behaviour | `_grantShapeSet`? |
| --- | --- | --- |
| `{all: []}` | `.every` over nothing → **true**, matches every request | only set when the callback added a condition |
| `{any: []}` | `.some` over nothing → **false**, matches nothing | set unconditionally |
| `{all: [{all: []}]}`, `{any: [{none: []}]}` | holds for every request, one level down or more | not set |
| `{all: [{field, operator: 'nin', value: []}]}`, `{none: [{field, operator: 'in', value: []}]}` | holds for every request: nothing is a member of the empty list | not set |

The asymmetry is reasoned out in both methods' source comments, and it is about
which empty group can stand in for "the author narrowed this rule". An empty
`all` group narrows nothing, so counting it would let `.when(w => w)` — a
builder that said nothing else — carry the allow-`*`-on-`*` defaults straight
past the §4.1 refusal. An empty `any` group fails closed: the rule can never
fire, so it cannot hide a broad grant, and building an `any` list from a
collection that came out empty is a legitimate way to say "nobody". So
`defineRule('r').whenAny(w => w).build()` builds and emits `{any: []}`, while
`defineRule('r').when(w => w).build()` throws. The test reads the whole group (`alwaysHolds` in
`rule.ts`), and reads a condition by `leafAlwaysHolds` and `leafNeverHolds`
(`conditions.ts`), the pair the engine's report of a rule no request can reach
uses, so `.when(w => w.and(a => a))` and `.when(w => w.check(f, 'nin', []))`
throw too: before 6.0.1 only the top
level was read, and an empty list one level down let allow `*` on `*` through.

### 4.3 A condition callback's return value is honoured

`when()` is documented for a reusable condition group shared across rules, and
every condition callback is typed
`(w: When) => When` — it is handed a builder and *returns* one. The returned
value used to be discarded, so the documented idiom authored `{all: []}`:

```ts
const ownerOrAdmin = () => when().or((o) => o.isOwner().role('admin'))

defineRule('post.update').allow().on('update').of('post')
  .when(() => ownerOrAdmin())   // before ff6f1126: conditions dropped, grant unconditional
  .build()
```

`iamChosenWhen(given, returned)` (`when.ts`) now resolves this: the returned
builder wins. A callback that both chains onto its argument **and** returns a
different builder is refused with `IAM_BUILDER_WHEN_GROUP_CONFLICT`, because no
reading keeps both. Chain onto the builder passed in, or return a group built
elsewhere, not both.

A `When` from another copy of the package counts as a builder too. An app can
load the ESM and the CJS build at once, or two versions, and each holds its own
`When` class, so `instanceof` misses the other one's. Each copy marks its `When`
with a brand made by `Symbol.for('@gentleduck/iam:when')`, and `iamChosenWhen`
reads a branded builder through its own `buildAll`/`buildAny`/`buildNone`.
Before 6.0.1 such a builder was taken for "nothing returned", and the rule or
role permission granted everyone. A callback that returns anything else throws
`IAM_BUILDER_WHEN_CALLBACK_INVALID` with `reason: 'not-a-builder'` and what it
got: a built group such as `when().isOwner().buildAll()`, a `RuleBuilder`,
`null`, or a `When` of a copy older than 6.0.1, which has no brand. Only
`undefined`, which plain JavaScript returns from a callback with no `return`,
still means the builder passed in.

While a nested `and`/`or`/`not` callback runs, the builder it is nested in is in
use, and so is every builder further out. A callback that returns one of them,
as in `w.not(() => w.isOwner())`, used to copy the outer conditions into the
group and build "A and not A", a deny that never fires. One that chains onto one
of them, as in `w.not((n) => (w.isOwner(), n))`, put the condition beside the
group instead of in it. Both now throw `IAM_BUILDER_WHEN_CALLBACK_INVALID` with
`reason: 'builder-in-use'`. Chain onto the builder the callback is handed.

`PolicyBuilder.rule()` (`policy.ts`) also uses a returned `RuleBuilder`, and
otherwise the one passed in, but it has no such conflict check: what the callback
chained onto its argument is dropped when it returns another builder. Return the
builder you were given.

### 4.4 Variadic condition helpers refuse a zero-argument call

`.roles()`, `.scopes()` and `.resourceType()` emit
`{operator: 'in', value: []}` when called with nothing — a condition no request
can satisfy. On an allow rule that is dead weight. On a **deny** rule the deny
can never fire, so the guard the author wrote is simply not there, and the
policy validates clean because the shape is legal.

```
IamError: IAM_BUILDER_WHEN_EMPTY_LIST
meta: { method: 'roles' }
```

Only the zero-argument *call* is refused. `w.in(field, list)` with a list that
came out empty at runtime still means what it says — nothing matches — and is
left alone. Nobody writes `w.roles()` on purpose.

### 4.5 Emitted groups are snapshots, not windows

`buildAll()` / `buildAny()` / `buildNone()` return `{ all: [...this._items] }`.
They used to hand out the builder's live array, so two rules built from one
reusable group shared a single array instance — and because the engine freezes
the policies it loads, one policy's freeze reached into another's rule.

```ts
const w = when().role('admin')
const group = w.buildAll()
w.role('root')
group.all.length // 1
```

`RoleBuilder.build()` and `PolicyBuilder.build()` copy their arrays for the same
reason: a builder kept alive after a build can no longer push into a role or
policy that has already been validated and registered.

### 4.6 Optional keys are absent, not `undefined`

A key holding `undefined` is not the same object as a key that is absent. Every
adapter now drops one from a stored policy (`iamNormalizePolicy`). A role still
keeps it in the memory adapter, and loses it anywhere that goes through
`JSON.stringify` or a `jsonb` column. Before that, the same authored policy read
back unequal from two adapters — `Object.keys` disagreed and `'description' in
policy` disagreed.

All three builders spread optional fields in conditionally
(`policy.ts`, `role.ts`, `rule.ts`):

```ts
const policy = definePolicy('minimal').name('Minimal').addRule(r).build()
Object.keys(policy).sort()  // ['algorithm', 'id', 'name', 'rules']
'version' in policy         // false
```

`version` is deliberately not defaulted to `1`. That default belongs to the
store's write path — every adapter applies `iamNormalizePolicy` — and
pre-empting it would make "never set a version" indistinguishable from "set it
to 1".

### 4.7 Validation happens at `build()`, not at save time

All three `build()` methods run the validator and throw on any `type: 'error'`
issue, so a caller wiring an adapter directly (bypassing
`engine.admin.savePolicy`) still fails where the bug was introduced. The error is
`IAM_VALIDATION_FAILED` with meta `{ kind, issues }`: the message is that code
alone, and `issues` carries the codes, the paths and the fix.

| Input | `kind` and `issues` |
| --- | --- |
| `defineRule('').allow().on('read').of('post')` | `rule`: `MISSING_FIELD at "rule.id"` |
| `.priority(Number.NaN)` | `rule`: `INVALID_TYPE at "rule.priority": Rule "priority" must be a finite number (NaN/Infinity break highest-priority ranking)` |
| `defineRole('r').grant('read', 'post', '')` | `role`: `INVALID_TYPE at "permissions[0].scope"` |
| `.when(w => w.matches('subject.attributes.name', '$subject.attributes.p'))` | `rule`: `ERR_REGEX_USER_SOURCED at "rule.conditions.all[0].value"` |
| `definePolicy('').build()` | `policy`: `MISSING_FIELD at "id"` and `MISSING_FIELD at "name"` — two issues, because `name` defaults to the id |

`ERR_REGEX_USER_SOURCED` is from `8a2f5146`. A `$`-sourced `matches` operand is
never compiled — a caller-supplied pattern is a ReDoS vector — so `evalCondition`
refuses it before it resolves anything, throwing `IamError` with code
`IAM_CONDITION_USER_SOURCED_PATTERN` (`conditions.libs.ts`). That is Indeterminate, not `false`: the policy denies
if it carries any deny rule and otherwise casts `defaultEffect`, and
`onPolicyError` fires. Answering `false` was the original behaviour and was the
bug — a deny-when-matches rule validated clean, stored clean, and never fired.
The validator refuses the shape at `build()` so it does not reach evaluation at
all; [`core-evaluate.md`](./core-evaluate.md) §9 has every refusal.

The empty-scope case is the sibling of the same class: `grant(a, r, '')` used to
take a falsy branch and produce a *global* permission while
`grantScoped('', a, r)` threw. `grant` now tests `scope !== undefined`
(`role.ts`), so an empty scope read from config fails instead of widening
the permission.

### 4.8 What `build()` does **not** catch

- `BROAD_ALLOW` is a warning, so `defineRule('r').allow().build()` — a real
  allow-everything rule — passes. That is the opt-in.
- **`RoleBuilder.grantWhen` has no empty-group refusal, unlike
  `RuleBuilder.when`, and the two cases are not the same.**
  `defineRole('editor').grantWhen('update', 'post', w => w)` emits
  `{action:'update', resource:'post', conditions:{all:[]}}`, where a plain
  `.grant('update', 'post')` emits `{action:'update', resource:'post'}`. The
  vacuous `all` group evaluates true, so the two are enforcement-identical: both
  allow `update` on `post` and nothing else. It is a redundant spelling of the
  grant the author already wrote on that line, not a widening of it —
  `grantWhen` always names its own action and resource, so a dropped condition
  cannot reach past the pair it was given.

  `RuleBuilder` refuses the analogous shape because its defaults differ. An
  unconfigured `RuleBuilder` is `allow` on `['*'] × ['*']` (§4), so a rule whose
  only call was `.when(w => w)` was never narrowed by anything and really does
  grant everything. A role permission has no such fallback to widen into. The
  residual property is named in `builder-authoring-hazards.test.ts`.
  `iamChosenWhen` covers `grantWhen` against the returned-builder hazard of §4.3
  (`role.ts`), which is the defect that class actually had.
- Nothing checks that a role's `inherits` target exists.
  `defineRole('a').inherits('nope').grant('read', 'doc').build()` returns
  `{id:'a', name:'a', permissions:[…], inherits:['nope']}`. A typo'd parent is a
  silent loss of every permission that flowed through it.
- `.meta()` and `.desc()` are never read during evaluation. Putting a
  restriction in metadata restricts nothing.
- `.priority()` only matters under `first-match` and `highest-priority`. Under
  `deny-overrides` / `allow-overrides` the effect decides and priority is
  ignored.

---

## 5. `explain()`

```ts
explainEvaluation(
  policies: AccessControl.IPolicy[],
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect,
  subjectInfo: Explain.ISubjectInfo,
  combine: AccessControl.PolicyCombine = 'and',
  allowFailOpen = false,
  caches?: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> },
): Explain.IResult
```

`allowFailOpen` is the opt-in to `defaultEffect: 'allow'`, the boolean `true`;
without it such a call throws `IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED`, as the engine
and `iamEvaluate` do. `caches` are the regex and path caches a trace compiles
its patterns into; left out, the process-wide ones. `engine.explain()` passes
the engine's own for both.

You normally reach it through the engine, which resolves the subject, applies
scoped-role enrichment, runs the `beforeEvaluate` hook, defaults the evaluation
clock and loads every policy (the synthetic `__rbac__` one included) for you:

```ts
const trace = await engine.explain(
  'alice',
  'update',
  { type: 'doc', id: 'doc-9', attributes: { ownerId: 'alice', status: 'published' } },
  { hour: 12 },   // environment
  'org-a',        // scope
)
```

Every policy is traced. There is no short-circuit — `explain()` exists to show
the full picture, and `policyCombine` then decides which trace produced the
verdict.

### 5.1 `Explain.IResult`

| Field | Meaning |
| --- | --- |
| `decision` | The `AccessControl.IDecision` this request produces: `allowed`, `effect`, `rule?`, `policy?`, `reason`, `duration`, `timestamp`, `failure?`. |
| `request.action` / `.resourceType` / `.resourceId?` / `.scope?` | The request as evaluated, *after* `beforeEvaluate`. |
| `subject.id` | The subject id passed in. |
| `subject.roles` | `originalRoles` — the roles the adapter resolved, inheritance already expanded, before scoped enrichment. |
| `subject.scopedRolesApplied` | Plain role ids a scoped grant *added*. Derived by the engine as enriched roles minus original roles; which scope added them is not encoded. |
| `subject.attributes` | `request.subject.attributes`. |
| `policies` | One `IPolicyTrace` per policy, in load order. |
| `summary` | Plain-text multi-line summary. See §5.6 on escaping. |

### 5.2 `Explain.IPolicyTrace`

| Field | Meaning |
| --- | --- |
| `policyId` / `policyName` / `algorithm` | Copied off the policy. |
| `targetMatch` | Whether `policy.targets` matched. **When `false`, `rules` is empty** — the rules were never evaluated. |
| `rules` | One `IRuleTrace` per rule, in source order. |
| `applicable?` | `false` when the policy has no say in the request, as on the decision: its targets missed, or no rule has both `actionMatch` and `resourceMatch`. The combine passes over it, and its `result` is no vote. |
| `result` | This policy's vote (`'allow'` \| `'deny'`), after its combining algorithm. On a policy with `applicable: false` it mirrors `defaultEffect` and is no verdict. |
| `reason` | Why, in words: `Allowed by rule "x"`, `Denied by rule "x"`, `First match: rule "x" (deny)`, `Highest priority: rule "x" (p=50)`, `No matching rules. Defaulted to deny` when rules are about the request but none matched, `Policy "p" targets do not match. Not applicable.`, `Policy "p" has no rule for this action/resource. Not applicable.`, `Policy evaluation error - denied (indeterminate)` when the policy carries a deny rule, or `Policy evaluation error - defaulted to deny (indeterminate)` when it does not. A policy the engine refuses as a whole says why after a colon: `unknown combining algorithm "x"`, `a rule priority is not a finite number` or `unknown effect on rule "r"`. |
| `decidingRuleId?` | Absent when the policy fell through to `defaultEffect`. |
| `decidingRule?` | The rule that decided, as a full `IRule`. |

### 5.3 `Explain.IRuleTrace`

| Field | Meaning |
| --- | --- |
| `ruleId` / `description?` / `effect` / `priority` | Copied off the rule. |
| `actionMatch` | The request's action matched one of `rule.actions`. |
| `resourceMatch` | The request's resource type matched one of `rule.resources`, by the engine's own `matchesResource`: `'*'`, the exact type, or a pattern that ends in `:*` or `.*`. |
| `conditionsMet` | The condition tree's root result. |
| `conditions` | The root `IGroupTrace`. |
| `matched` | `actionMatch && resourceMatch && conditionsMet`. |
| `conditionError?` | Present only when tracing the conditions threw. |

`conditionError` is the Indeterminate channel. `evalConditionGroup` throws on an
unknown operator, on a missing or wrongly typed operand, on a `$`-reference that
resolves to nothing, on a refused or `$`-sourced pattern, on an oversized regex
input, on a `conditions` field that is not a group, on a group key whose value is
not an array, and on nesting past `MAX_CONDITION_DEPTH` (10). The decision path
absorbs those as Indeterminate; `traceRule` records the message here, and when
the rule's `actionMatch` and `resourceMatch` are both true `tracePolicy` casts the
same vote — deny if the policy carries any deny rule, otherwise `defaultEffect`.
The rule then reads `matched: false` while the *policy* result reflects the
Indeterminate vote, so those two fields legitimately disagree. A rule for another
action or resource changes nothing, and in `__rbac__` the rule just abstains.

Only a condition the engine asked counts. It reads a group's items in order and
stops at the one that settles it. The trace shows the items after that one too,
but one that cannot be evaluated is left out of `children` and sets no
`conditionError`, because it changed nothing.

### 5.4 `Explain.IGroupTrace` and `Explain.ILeafTrace`

```ts
type Trace = ILeafTrace | IGroupTrace

interface IGroupTrace {
  readonly type: 'group'
  readonly logic: 'all' | 'any' | 'none'
  readonly result: boolean
  readonly children: ReadonlyArray<ILeafTrace | IGroupTrace>
}

interface ILeafTrace {
  readonly type: 'condition'
  readonly field: string
  readonly operator: AccessControl.Operator
  readonly expected: IamPrimitives.AttributeValue  // right-hand side, dollar paths resolved
  readonly actual: IamPrimitives.AttributeValue    // left-hand side, resolved from the request
  readonly actualKind?: string                     // set when actual is null over a value no condition compares
  readonly result: boolean
}
```

`actual` is `null` both when the path holds nothing and when it holds a value no
condition compares, such as a `Date`, a `bigint` or a record of records.
`actualKind` tells them apart: `'Date'`, `'bigint'`, `'an object'`, `'a list'`,
or the class of an object such as `'Decimal'`. Up to 6.0.0 such a value showed
as a bare `null`, which reads as "the path does not resolve".

`expected` and `actual` are display values, resolved separately from the
verdict. `result` comes from `evalCondition` — the function the engine decides
with — not from a second evaluation. That distinction is load-bearing: the
tracer used to call the raw operator table, which skips the refusal of `matches`
against a `$`-sourced operand, so a trace reported a leaf as satisfied that the
engine had refused outright.

A group's `result` is `evalConditionGroup`'s own answer for the same reason. That
includes the depth cap, `MAX_CONDITION_DEPTH` (10): a group nested too deep raises
rather than reading `false`, because `false` is only fail-closed for an *allow* rule.

### 5.5 Reading a trace

Work top down. The verdict is in `decision`; the *why* is one specific leaf.

1. **`decision.reason` and `decision.policy`** — which policy carried the day.
   If `reason` says "Defaulted to …", no rule fired in the policy that decided,
   and the answer is an absence, not a denial.
2. **Skip every trace with `applicable: false`** — `.target()` took it out
   before any rule ran (`targetMatch: false`), or no rule in it is about the
   action and resource. Its `result` mirrors `defaultEffect` and is no vote.
3. **In the remaining traces, find rules with `matched: false`** that you
   expected to match, and read the three booleans left to right:
   `actionMatch` → `resourceMatch` → `conditionsMet`. The first `false` is the
   reason.
4. **When `conditionsMet` is false, walk `conditions.children`** to the first
   leaf whose `result` is `false` (inside a `none` group, the first whose
   `result` is `true`) and compare its `expected` against `actual`. A `null`
   `actual` with an `actualKind` is a value the request holds that no condition
   compares, not a missing one.
5. **If `conditionError` is set** on a rule whose `actionMatch` and
   `resourceMatch` are both true, the policy could not be evaluated and its
   result is the Indeterminate fallback, not a decision about your request. Fix
   the policy row. On any other rule, and in `__rbac__`, it changed nothing.

A real trace. Alice holds `editor` (which inherits `viewer`), her `department`
is `sales`, and she asks to `update` a document she owns, at 12:00, in `org-a`:

```
DENIED: "alice" attempting update on doc [scope: org-a]
  Roles: [editor, viewer]
  __rbac__ [allow-overrides]: No matching rules. Defaulted to deny (0/8 rules matched)
  drafts: not applicable to this request
  change-window [deny-overrides]: Allowed by rule "in-hours" (1/2 rules matched)
  Result: No matching rules. Defaulted to deny
```

The summary names the policy but not the condition. The answer is one rule
down, in `policies[0].rules[2]`:

```jsonc
{
  "ruleId": "__rbac__#2",
  "description": "Editor: update on doc",   // ← synthesised by rolesToPolicy
  "effect": "allow",
  "priority": 10,
  "actionMatch": true,                       // ← update matched
  "resourceMatch": true,                     // ← doc matched
  "conditionsMet": false,                    // ← this is the answer
  "conditions": {
    "type": "group", "logic": "all", "result": false,
    "children": [
      { "type": "group", "logic": "all", "result": true, "children": [
        { "type": "condition", "field": "subject.roles", "operator": "contains",
          "expected": "editor", "actual": ["editor", "viewer"], "result": true }
      ] },
      { "type": "group", "logic": "all", "result": false, "children": [
        { "type": "condition", "field": "subject.attributes.department",
          "operator": "eq", "expected": "engineering", "actual": "sales",
          "result": false }                  // ← the failing leaf
      ] }
    ]
  },
  "matched": false
}
```

`expected: "engineering"` against `actual: "sales"`. The `grantWhen` condition
on the `editor` role is what denied the request — not the change window, not the
drafts policy. Three details worth naming:

- The RBAC policy synthesises a `subject.roles contains <role>` condition per
  rule and ANDs the authored condition under it, which is why the tree is two
  `all` groups deep for a grant that was written with a single `.attr()` call.
- `drafts` reports `targetMatch: false` and `rules: []` because its
  `.target({actions: ['read']})` excluded an `update` request.
- `change-window` *allowed*, via its `in-hours` rule. Under `policyCombine: 'and'`
  one applicable policy voting deny is enough, so an allow next to it changes
  nothing.

For the same request from an `engineering` editor, `__rbac__#2` matches and the
`change-window` deny arm becomes the interesting trace: its `scope in
[org-a, org-b]` leaf reads `true` while the nested `any` group over
`environment.hour` reads `false` at 12:00, so the deny does not fire.

### 5.6 The reserved-refusal gate

`IAM_RESERVED_REFUSAL` is the literal string `'unknown'`
(`src/shared/reserved.ts`). The framework adapters hand it to the engine when
an HTTP request cannot be mapped — an unmapped method, or a path the traversal
guard refused to resolve. A sentinel *string* cannot carry a denial, because
`'*'` matches every string: the ordinary `.on('*').of('*')` admin grant used to
turn both refusals back into allows. So the denial lives in the engine, and
`authorize()` and `permissions()` refuse the token before consulting any policy.

`explain()` did not, until `e15213c0`. It ran the combine over the traces and
reported whatever the policies said — so the one entry point an operator opens
to understand a decision disagreed with the decision. `explain.ts` now
forces the verdict:

```ts
const isReservedRefusal = iamIsReservedRefusal(request.action) || iamIsReservedRefusal(request.resource.type)
if (isReservedRefusal) {
  finalEffect = 'deny'
  finalReason = 'Denied: the request names the reserved refusal token, which no policy can grant'
  finalPolicy = undefined
  finalRule = undefined
}
```

**If you have used `explain()` to probe reserved names, what changed for you:**

| | Before | Now |
| --- | --- | --- |
| `decision.allowed` for `action: 'unknown'` | whatever the policies said — `true` under a wildcard grant | always `false` |
| `decision.failure` | absent | `'input'`, the same tag `authorize()` sets |
| `decision.policy` / `.rule` | the policy and rule that "decided" | both `undefined` — none decided it |
| `policies[]` | traced | **still traced, unchanged** |
| `summary` | `ALLOWED: …` | `DENIED: …` and names the reserved refusal token |

The traces are kept on purpose. Seeing which wildcard rule *would* have matched
is the whole reason to open `explain()` on a refused request; what must not
happen is the summary disagreeing with the engine. Note the practical
consequence: an action or resource type genuinely named `'unknown'` can never be
granted, and `explain()` will no longer tell you otherwise.

### 5.7 Parity with `can()`

`explainEvaluation` recomputes the cross-policy combine rather than calling
`evaluate`, so the two are only kept in agreement by test. They have drifted
four times, each time in the direction of showing an operator the opposite of
what the engine decided:

| Drift | Symptom | Pinned by |
| --- | --- | --- |
| `first-applicable` gated on a deciding rule | a policy voting its `defaultEffect` was skipped | `explain-evaluate-parity.test.ts` |
| applicability tested `targetMatch` alone | evaluate's second NotApplicable check was missing, so a policy about `write` cast a vote the engine never cast | same |
| `traceGroup` collapsed `{}` and an unrecognised key to one `false` | explain reported a denial for a rule `can()` allowed | `explain-group-parity.test.ts` |
| `traceLeaf` called the raw operator table | a `$`-sourced `matches` leaf read as satisfied that the engine had refused | `explain-leaf-parity.test.ts` |

Plus one where `explain()` did not disagree but *threw*: it had no `try` where
`evaluate` absorbs a throwing rule as Indeterminate, so an unknown operator or a
`conditions: {all: null}` row raised out of the caller — a diagnostic failing on
precisely the input it exists to explain (`explain-indeterminate-parity.test.ts`).

The fixes all take the same shape: source the verdict from the decision path
instead of re-reading it. `traceLeaf` calls `evalCondition`; `traceGroup` takes
every group's answer from `evalConditionGroup`; `tracePolicy` uses
`policyHasDenyRule`; `explainEvaluation` uses `iamIsReservedRefusal`. Three of
the four drifts were hand-copies that fell out of step.

`traceIsApplicable` (`explain.ts`) mirrors evaluate's two NotApplicable
tests: `targetMatch` **and** at least one rule whose `actionMatch &&
resourceMatch`. A trace's per-rule booleans are `ruleTargetsMatch` by
construction, so the second test reads off the trace and the rules stay in the
output either way.

### 5.8 Development mode only, and what it costs

`engine.explain()` refuses an engine typed `'production'` at compile time and
throws in production mode:

```
IamError: IAM_ENGINE_EXPLAIN_UNAVAILABLE
```

The import is lazy — `const { explainEvaluation } = await import('../explain')`
(`engine.ts`), after the mode check — so production builds pay zero bytes
for the explain chunk and bundlers split it out. That is the only reason the
throw comes first.

What it costs when you do call it, relative to `can()`:

- **Every policy is traced.** No short-circuit, no early exit on a deny.
- **Every rule inside an applicable policy is traced**, matched or not,
  including all `__rbac__` rules for every role in the catalog. The trace in
  §5.5 has 8 RBAC rule traces for a three-role catalog.
- **Every condition leaf is read again for the trace** — `resolve()` for
  `actual`, `operandOf()` for `expected` and `evalCondition()` for its
  `result`, on top of one `evalConditionGroup()` pass for every group around it.
  The duplicate resolve is deliberate: the trace has to show what an operand
  resolved *to*.
- **The compiled table is not used.** `explain()` always walks the interpreter
  path, so it is unaffected by, and tells you nothing about, the production
  lookup described in [`compiled-engine-explained.md`](../compiled-engine-explained.md).
  It refuses the same rows, though. When the table cannot be built because a stored
  policy or role cannot be read, every check is denied and `explain()` throws the
  error that names the row.

Hooks: `beforeEvaluate` **is** applied, because it changes the request being
evaluated. `afterEvaluate`, `onDeny`, `onError` and `onMetrics` are not:
`explain()` decides nothing. `onPolicyError` can fire while the policies load,
when a stored row is broken.

`decision.duration` measures the explain call itself, not what `can()` would
have taken. Do not read it as a performance number.

### 5.9 `iamEscapeHtml`

`summary` carries policy, rule, role and subject ids, `policies[].policyName` the
policy names, and the `actual` / `expected` values on every leaf the request's
attributes, all **verbatim**. Policy names are admin-supplied; subject ids arrive
from request paths. The
explain pipeline never escapes for any rendering target, by design — it does not
know what yours is.

```ts
import { iamEscapeHtml } from '@gentleduck/iam/core/explain'

panel.innerHTML = iamEscapeHtml(trace.summary)
```

It replaces `& < > " '` with their entities, `&` first, so the entities it writes
are not escaped again. Text that is already escaped is escaped twice. If you render a trace into a debug panel of your
own — anything that reaches `innerHTML`, a template string, or a non-escaping
templating layer — run every value-derived string through it. The bundled
devtools ([`devtools.md`](./devtools.md)) render through React, which escapes
text children on its own, so they do not call this helper; it exists for
consumers outside that guarantee, and it has no call site inside the package.
