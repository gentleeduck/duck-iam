# Schema, types, validation and config

The four modules that describe what a policy *is* (`src/core/types`), what a
valid one looks like to an external tool (`src/core/schema`), what the runtime
will actually accept (`src/core/validate`), and how a consumer declares their
own action/resource vocabulary (`src/core/config`). Two of them are published
subpath entry points — `@gentleduck/iam/core/validate` and
`@gentleduck/iam/core/schema` — so everything here is API a user calls, not
engine internals. Read this to know which fields are optional and what omitting
one means, every refusal reason the validator can emit and how to fix it, and —
the part that bites — exactly which code paths run a validator and which do not.

Sibling docs: [`core-engine.md`](./core-engine.md) for how a config reaches the
engine and what `IamEngineTypes.IConfig` accepts,
[`core-builder.md`](./core-builder.md) for the authoring DSL that produces these
shapes, [`core-evaluate.md`](./core-evaluate.md) for what the operators do at
request time.

---

## 1. What each module publishes

| Import | Exports | Runtime cost |
|---|---|---|
| `@gentleduck/iam` (root) | every type namespace, `POLICY_JSON_SCHEMA`, `createIam`, `iamCreateEvalCaches`, `iamIsScalar`, `iamIsAttributeValue` | types are erased; the schema is an `as const` object literal, ~8 KB once `JSON.stringify`d (it is not `Object.freeze`d) |
| `@gentleduck/iam/core/validate` | `validatePolicy`, `validateRole`, `validateRoles`, `parsePolicyRow`, `parseRoleRow`, `detectCatastrophicRegex`, `POLICY_LIMITS`, `MAX_FIELD_LENGTH`, `MAX_CONDITION_VALUE_LENGTH`, `MAX_UNBOUNDED_QUANTIFIERS`, `MAX_BOUNDED_QUANTIFIER`, `VALID_ALGORITHMS`, `VALID_EFFECTS`, `VALID_OPERATORS`, `type IamValidate` | ~15 KB gzipped |
| `@gentleduck/iam/core/schema` | `POLICY_JSON_SCHEMA` | data only |

The validator functions are **deliberately not re-exported from the root
barrel**. `src/core/index.ts` says so:

```ts
// PERF: validate is not re-exported; import `@gentleduck/iam/core/validate` to opt in to its 15 KB.
export type { IamValidate } from './validate'
```

The type namespace is re-exported (types cost nothing); the functions are not.
`import { validatePolicy } from '@gentleduck/iam'` will not resolve. The engine
itself reaches the module through a lazy `await import('../validate')`
memoised in `engine.libs.ts`. Every shipped adapter, the builders and
`createIam` import it up front, so an app that uses any of them loads it anyway.

---

## 2. The type model

Everything in `src/core/types` is type-only except `iamCreateEvalCaches`
(`src/core/types/caches.ts`), `iamIsScalar` and `iamIsAttributeValue`
(`src/core/types/primitives.ts`). Importing a namespace costs nothing in a
bundle. Every shape is generic over the caller's literal unions, which is what
turns a misspelled action into a compile error instead of a silent never-match.

### 2.1 Primitives

`src/core/types/primitives.ts` — the leaf types everything else is built from.

```ts
export namespace IamPrimitives {
  export type Scalar = string | number | boolean | null
  export type AttributeValue = Scalar | Scalar[] | Record<string, Scalar>
  export type Attributes = Record<string, AttributeValue>
}
```

Deliberately narrow: an attribute value has to be comparable by the condition
engine, serializable, and storable by every shipped adapter, so a value that
survives one backend cannot fail on another. `undefined` is not a member — a
missing attribute is an absent key, never a present-and-undefined one, which is
the same distinction `checkKnownKeys` makes (§7.2).

### 2.2 Conditions

`src/core/types/access-control.ts`.

```ts
export interface ICondition {
  readonly field: string                          // dot-path, e.g. 'subject.attributes.status'
  readonly operator: Operator
  readonly value?: IamPrimitives.AttributeValue   // omit ONLY for exists / not_exists
}

export interface IConditionAll  { readonly all:  ReadonlyArray<ICondition | IConditionGroup> }
export interface IConditionAny  { readonly any:  ReadonlyArray<ICondition | IConditionGroup> }
export interface IConditionNone { readonly none: ReadonlyArray<ICondition | IConditionGroup> }

export type IConditionGroup = IConditionAll | IConditionAny | IConditionNone
```

| Field | Optional | Omitting it means |
|---|---|---|
| `field` | no | — |
| `operator` | no | — |
| `value` | yes, in the type | For `exists` / `not_exists`, "unary operator, nothing to compare". For every other operator, `MISSING_VALUE`: the validator refuses it, and at evaluation it throws `IAM_CONDITION_OPERAND_TYPE`. Read as `null` it would equal a missing attribute, and the guard would pass for exactly the subjects it was written to exclude |

The three group arms are **named interfaces rather than anonymous object
literals**, and the reason is in the docblock in `access-control.ts`: a
schema generator that emits one schema per named type can reference this one and
stop, but given anonymous arms it inlines the tree into itself until the stack
goes — `nestia sdk` died with SIGSEGV and no message.

Exactly one key must be present. `{ all: [...], any: [...] }` is refused
(`INVALID_CONDITION`), and since 6.1.0 `evalConditionGroup` refuses it too,
with `IAM_CONDITION_GROUP_INVALID` (`reason: 'several-keys'`). Up to 6.0.0 the
evaluator read one key and ignored the rest, so the author's second restriction
was simply gone. The same goes for a group with another key beside its one
(`UNKNOWN_FIELD` here, `reason: 'unknown-keys'` there) and a leaf that also
carries a group key (`UNKNOWN_FIELD`, `reason: 'leaf-and-group'`), or any other
key (`UNKNOWN_FIELD`, `reason: 'unknown-keys'`). The test at
`src/core/validate/__tests__/validate-unknown-keys.test.ts` holds the validator
and the evaluator to the same answer for each of these shapes. The type refuses
two keys as well: each arm declares the other two keys as `?: never`.

Nesting is capped at `MAX_CONDITION_DEPTH` = 10 (`conditions.libs.ts`).
Deeper than that is `LIMIT_EXCEEDED`, and the comparison in the validator is
`depth >= MAX_CONDITION_DEPTH`, identical to the evaluator's. See §3.4.

### 2.3 Rules and policies

`src/core/types/access-control.ts`.

```ts
export interface IRule<TAction extends string = string, TResource extends string = string> {
  readonly id: string
  readonly effect: Effect                                 // 'allow' | 'deny'
  readonly description?: string
  readonly priority: number                               // must be finite
  readonly actions: readonly (TAction | '*')[]
  readonly resources: readonly (TResource | '*')[]
  readonly conditions: IConditionGroup                    // required; `{ all: [] }` is unconditional
  readonly metadata?: Readonly<IamPrimitives.Attributes>
}

export interface IPolicy<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
> {
  readonly id: string
  readonly name: string
  readonly description?: string
  readonly version?: number
  readonly algorithm: CombiningAlgorithm
  readonly rules: readonly IRule<TAction, TResource>[]
  readonly targets?: {
    readonly actions?: readonly (TAction | '*')[]
    readonly resources?: readonly (TResource | '*')[]
    readonly roles?: readonly TRole[]
  }
}
```

| Field | Optional | Omitting it means |
|---|---|---|
| `IRule.description` | yes | Nothing in audit logs or explain output names the rule's intent |
| `IRule.priority` | **no** | Not defaulted. A rule with no `priority` is refused (`INVALID_TYPE` at `rules[i].priority`). `NaN` and `±Infinity` are refused too — they break `highest-priority` ranking |
| `IRule.conditions` | **no** | Refused with `MISSING_FIELD`. Write `{ all: [] }` for an unconditional rule; the message says so |
| `IRule.metadata` | yes | No app bookkeeping attached |
| `IPolicy.description` | yes | — |
| `IPolicy.version` | yes | Adapters normalise an absent version to `1` on write (`shared/rows.ts`), so it comes back as `1` from every backend |
| `IPolicy.targets` | yes | The policy is applicable to every request. A target **narrows applicability** — see below for a target no rule covers |
| `targets.actions` / `.resources` / `.roles` | each yes | A dimension the target omits is one it does not constrain. It is *not* expanded to a literal `'*'`; that reading demanded every rule be a wildcard, and a target naming only `impersonate` was called unreachable because its rule allowed `.of('users')` |

**A target no rule covers decides nothing.** Where no rule of the policy has the
request's action and resource, the policy is NotApplicable, whatever its targets
say. It votes `defaultEffect`, which is `deny`, only where such a rule exists and
its conditions do not hold. So a target pair without an allow rule is one the
policy names and can never allow. `checkTargetIsReachable`
(`src/core/validate/validate.ts`) reports it as an **error** rather than a
warning: as an error it makes `PolicyBuilder.build()` throw where the policy is
written, while a denial at runtime reads as the permission system working.

The check only fires once the policy has at least one allow rule — a purely
restrictive policy denying everything it targets is the point of a restrictive
policy.

```ts
export type CombiningAlgorithm =
  | 'deny-overrides'    // any deny wins — the default choice
  | 'allow-overrides'   // any allow wins — best for RBAC / permissive rules
  | 'first-match'       // highest-priority match wins; ties by source order
  | 'highest-priority'  // identical to first-match

export type PolicyCombine =
  | 'and'               // every applicable policy must allow; any deny is final. Default
  | 'allow-overrides'   // any policy that allows wins
  | 'first-applicable'  // first non-NotApplicable policy wins, including one voting its default
```

A policy with no rule for the pair, the roles' policy included, does not vote
under `'and'`. So where no role grants a pair, a policy's allow decides alone:
deleting a role, or taking away its last grant of a pair a policy allows, makes
that allow a grant to everyone. In an incident, save a deny policy rather than
editing the role.

"Source order" is the order rules arrive in `policy.rules`, which for a stored
policy is the order they were saved in. Equal-priority rules of opposing effect
make the verdict depend on that order — give the rule you mean to win a higher
priority.

### 2.4 Roles and permissions

`src/core/types/access-control.ts`.

```ts
export interface IPermission<TAction, TResource, TScope> {
  readonly action: TAction | '*'
  readonly resource: TResource | '*'
  readonly scope?: TScope | '*'
  readonly conditions?: IConditionGroup
}

export interface IRole<TAction, TResource, TId, TScope> {
  readonly id: TId
  readonly name: string
  readonly description?: string
  readonly permissions: readonly IPermission<TAction, TResource, TScope>[]
  readonly inherits?: readonly string[]
  readonly scope?: TScope
  readonly metadata?: Readonly<IamPrimitives.Attributes>
}
```

| Field | Optional | Omitting it means |
|---|---|---|
| `IPermission.scope` | yes | The permission is **global**, not scoped to nowhere. `''` is refused explicitly, because the redis encoding spells "no scope" as the empty string and `matchesScope` used to read an empty pattern as global — one contract, omit the field |
| `IPermission.conditions` | yes | Unconditional grant. When present, the group is validated at depth `IAM_RBAC_CONDITION_DEPTH` = 1, not 0, because `rolesToPolicy` nests it one level down |
| `IRole.inherits` | yes | No parents. A role inherited from more than `MAX_INHERITANCE_DEPTH` = 32 levels up is an **error**, because the runtime denies every check of whoever holds the role below it |
| `IRole.scope` | yes | Unscoped role. `''` is refused for the same reason as the permission-level one; `validateRole` gained this check late — before it, `admin.saveRole({ scope: '' })` went through the *validated* write API and stored a role no request can satisfy |
| `IRole.metadata` | yes | — |
| `IRole.name` | **no in the type** | `validateRole` refuses a missing or blank name with `MISSING_FIELD`, `build()` a blank one (it names a role by its id when `.name()` is not called), and every save and `import` refuse it too, since the SQL stores do. The evaluator never reads it, so a stored row without one is still read (`isReadableWhenStored`). Up to 6.0.0 `validateRole` never read `name`, so `{ id: 'role1', permissions: [...] }` returned `valid: true` and only the save refused it |

`rolesToPolicy()` turns every role into a single synthetic ABAC policy whose id
is `IAM_RBAC_POLICY_ID` = `'__rbac__'`, so RBAC and ABAC compose through one
engine. That policy is allow-only, which is why a throwing rule inside it
abstains rather than poisoning the policy — a skipped allow can only cost a
subject a grant, never suppress a denial. See [`core-rbac.md`](./core-rbac.md).

### 2.5 Subject, request, environment

`src/core/types/request.ts`.

```ts
export interface IScopedRole<TRole, TScope> {
  readonly role: TRole
  readonly scope?: TScope
  readonly attributes?: IamPrimitives.Attributes
}

export interface ISubject<TRole, TScope> {
  readonly id: string
  readonly roles: readonly TRole[]              // effective roles, after inheritance resolution
  readonly scopedRoles?: readonly IScopedRole<TRole, TScope>[]
  readonly attributes: Readonly<IamPrimitives.Attributes>
}

export interface IResource<TResource> {
  readonly type: TResource
  readonly id?: string
  readonly attributes: Readonly<IamPrimitives.Attributes>
}

export interface IEnvironment {
  readonly ip?: string
  readonly userAgent?: string
  readonly timestamp?: number
  readonly now?: number
  readonly scope?: never
  readonly [key: string]: IamPrimitives.AttributeValue | undefined
}

export interface IAccessRequest<TAction, TResource, TScope> {
  readonly subject: ISubject
  readonly action: TAction
  readonly resource: IResource<TResource>
  readonly scope?: TScope
  readonly environment?: IEnvironment
}
```

| Field | Optional | Omitting it means |
|---|---|---|
| `ISubject.scopedRoles` | yes | No scoped assignments; only the flat `roles` list applies. An adapter that omits `getSubjectScopedRoles` leaves this undefined |
| `IScopedRole.scope` | yes | A grant held at no scope, so it grants nothing. A global grant belongs in `ISubject.roles`, or in `getSubjectRoles()` for an adapter. On a subject handed to `authorize()` such an entry is read and held nowhere, and holds nothing its role inherits, as a row at `''` does; from `getSubjectScopedRoles()` the engine refuses the answer, and the subject's checks deny |
| `IScopedRole.attributes` | yes | Per-*assignment* attributes, distinct from `ISubject.attributes` which describe the subject globally. Undefined when the store carries none |
| `IResource.id` | yes | The check is about the resource *type*, not one instance |
| `IEnvironment.now` | yes | **Auto-injected by the engine as `Date.now()` when absent** (`ensureEnvNow`, `engine.libs.ts`), so `before` / `after` and `$environment.now` always resolve. An explicit `now` is never overwritten — pin it in tests or a `beforeEvaluate` hook |
| `IEnvironment.scope` | — | Typed `never`, so `{ scope }` as an environment does not compile. The scope is `IAccessRequest.scope`, its own argument to `engine.can`; one put in the environment is read by no grant and no rule on `scope`. Every server integration also refuses one at run time; the engine does not, so a condition may still read `environment.scope` from an environment that reaches it past the type |
| `IAccessRequest.scope` | yes | An unscoped request. Only globally-scoped grants and role-declared-`'*'` grants answer it |
| `IAccessRequest.environment` | yes | Only `now` is injected; every other environment path resolves to `null` |

`IEnvironment` carries a string index signature, which is what makes
`DotPath.FlexibleDotPaths` widen to accept any string for a context that
contains one (`dot-path.ts`).

### 2.6 Decision

`src/core/types/access-control.ts`.

```ts
export interface IDecision {
  readonly allowed: boolean
  readonly effect: Effect
  readonly rule?: IRule
  readonly policy?: string
  readonly reason: string
  readonly duration: number
  readonly timestamp: number
  readonly applicable?: boolean
  readonly failure?: 'input' | 'resolution' | 'evaluation'
}
```

| Field | Present when |
|---|---|
| `rule` | A rule fired. Absent on a default-effect verdict |
| `policy` | The policy whose vote decided, also one that voted its default, and the policy that threw on a policy-error deny, as `explain()` names it. Absent when no policy applied and on a reserved-refusal denial |
| `applicable` | `false` when targets did not match or no rule has the request's action and resource — the policy is NotApplicable and contributes nothing to the cross-policy combine. Omitted or `true` otherwise |
| `failure` | Only when the deny came from the *engine failing*, never from a policy saying no. `'input'` = the request was rejected (a malformed `subjectId`, or the reserved refusal token); `'resolution'` = the subject could not be resolved, which is where an adapter outage lands; `'evaluation'` = evaluation threw |

`failure` exists so a caller can answer 403 for a legitimate deny and 503 for an
adapter outage. Production mode returns a bare boolean by design, so the result
cannot carry it there: `afterEvaluate` and `onDeny` get it, and a throw during
the evaluation reaches only `onError`.

```ts
export type Mode = 'development' | 'production'
export type ModeResult<M extends Mode> = M extends 'production' ? boolean : IDecision
```

`'production'` is the default since 5.8.1 and returns plain booleans: no timing,
no allocation, no reason strings.

### 2.7 Assignment and adapter types

`src/core/types/adapter.ts`. These are the shapes the storage contract
exchanges; the full method contract is in
[`adapters-runtime.md`](./adapters-runtime.md).

```ts
export interface ITripleRow<TRole, TScope> {
  readonly subjectId: string
  readonly roleId: TRole
  readonly scope?: TScope
}
export interface IAssignRow<TRole, TScope> extends ITripleRow<TRole, TScope> { readonly opts?: IAssignOptions }
export interface IRevokeRow<TRole, TScope> extends ITripleRow<TRole, TScope> { readonly opts?: IRevokeOptions }

export interface IWriteOptions { readonly signal?: AbortSignal }
export interface IAssignOptions extends IWriteOptions {
  readonly startsAt?: Date
  readonly expiresAt?: Date
  readonly attributes?: IamPrimitives.Attributes
  readonly actor?: string
}
export interface IActorOptions extends IWriteOptions { readonly actor?: string }
export interface IRevokeOptions extends IActorOptions {}
```

`signal` (since 6.1.0) is the one the engine hands a write: it aborts when the
engine gives up at `adapterTimeoutMs` or when the caller's own `opts.signal`
does. An adapter may send nothing once it has aborted, as the HTTP adapter
does, or ignore it, as the other shipped adapters do. `deletePolicy` and
`deleteRole` take an optional `opts?: IWriteOptions` for it.

The asymmetry in `IAssignOptions` is deliberate and load-bearing. An adapter
that cannot store `startsAt` / `expiresAt` / `attributes` **throws** rather than
dropping them — a time-boxed grant that silently became permanent is the exact
failure the contract exists to prevent. An adapter that cannot store `actor`
does **not** throw, because dropping `expiresAt` changes what the store answers
and dropping `actor` does not; the `role.assigned` mutation event carries the
actor regardless.

### 2.8 Client types

`src/core/types/client.ts`.

```ts
export type PermissionKey<TAction, TResource, TScope> =
  | `${TAction}:${TResource}`
  | `${TAction}:${TResource}:${string}`
  | `@${TScope}:${TAction}:${TResource}`
  | `@${TScope}:${TAction}:${TResource}:${string}`

export interface IPermissionCheck<TAction, TResource, TScope> {
  readonly action: TAction
  readonly resource: TResource
  readonly resourceId?: string
  readonly scope?: TScope
  readonly attributes?: IamPrimitives.Attributes
}
```

`attributes` is the named instance's own attributes, as `can()` would receive
them. It does not key the map: `resourceId` identifies the instance, and two
checks that differ only in `attributes` collide on one key.

The `@` marks the scope segment, so a three-segment key is never ambiguous
between a scoped check and an id-bearing one. The unmarked form `org:read:post`
is rejected by the type, and `types.test.ts` pins that as a compile-time
assertion. Inside a segment, `:` and a leading `@` are escaped — build keys with
`iamBuildPermissionKey` rather than by hand.

`engine.permissions()` is typed `Record<string, boolean>` in production and
`PermissionMap` in development, though it holds only the keys that were checked.
`PartialPermissionMap` says so in the type and is what the clients take: the full
map requires every combination, which no caller ever has. Lookups already default
a missing key to `false`, so the two behave identically at runtime.

### 2.9 Dot-path types

`src/core/types/dot-path.ts` is the type machinery that gives `.attr()`,
`.resourceAttr()`, `.env()` and `.check()` their autocomplete. It is consumed
almost entirely by the builder — see [`core-builder.md`](./core-builder.md).
Three rules are worth knowing here because they decide what your editor offers:

- Arrays are **leaves**. `DotPaths<{ roles: string[] }>` is `'roles'`, not
  `'roles.0'`. In `.attr()`, `.resourceAttr()` and `.env()`, `Date`, `Map`, `Set`
  and functions are leaves too.
- A type carrying a string index signature bails to `never` in `DotPaths`, and
  `FlexibleDotPaths` adds back a `(string & {})` arm so an open attribute bag
  accepts any string while a closed one stays narrow.
- `ResolvedResourceAttrPaths<Ctx, '*'>` merges every declared resource's
  attributes, so a wildcard rule can name any attribute defined on any resource.

---

## 3. The validators

### 3.1 Signatures

```ts
// @gentleduck/iam/core/validate
function validatePolicy(input: unknown, declared?: IamValidate.IDeclaredSurface): IamValidate.IResult
function validateRole(input: unknown): IamValidate.IResult
function validateRoles(
  roles: readonly AccessControl.IRole[],
  declared?: IamValidate.IDeclaredSurface,
): IamValidate.IResult

function parsePolicyRow<TAction, TResource, TRole>(raw: unknown): AccessControl.IPolicy<...> | null
function parseRoleRow<TAction, TResource, TRole, TScope>(raw: unknown): AccessControl.IRole<...> | null
```

| Function | Accepts | Returns | Throws |
|---|---|---|---|
| `validatePolicy` | `unknown` — a store row, an admin form payload, parsed JSON — plus an optional declared vocabulary | `IResult` | never; `validate-boundary-robustness.test.ts` pins that for malformed rule rows |
| `validateRole` | `unknown` | `IResult` | never — every path returns an `IResult`, including the `!isPlainObject` early return in `validate.ts` |
| `validateRoles` | `unknown` rows, plus an optional declared vocabulary | `IResult` | never — a row that is not an `IRole`, and a list that is none (text, `null`, `{ roles: [...] }`), is reported as an `INVALID_TYPE` issue (`validate.ts`), not thrown. Up to 6.0.0 a list that was none threw a `TypeError` |
| `parsePolicyRow` | `unknown` | the row itself (same reference) when `valid`, or when its only errors are ones `isReadableWhenStored` lets through, else `null` | never |
| `parseRoleRow` | `unknown` | ditto | never |

`parsePolicyRow` returns the *identical object* on success — it is a validated
narrowing, not a copy or a normaliser. Warning-level issues do not stop it: a
`BROAD_ALLOW` policy still parses (`validate-rows.test.ts`). Nor does an error
that names what 6.0.0 accepted and 6.1.0 refuses on a write, a `matches`
pattern with a modifier group that names `i` and holds a `|`. `validate.libs.ts`
marks such an issue in a `WeakSet` (`isReadableWhenStored`). The evaluator
refuses the pattern on its own, so the row is read and its policy denies where
it would have used it, and an adapter does not throw for the whole store.
`savePolicy`, `saveRole` and an import still refuse it.

Nothing here throws by design. The reason is stated at
`validate-boundary-robustness.test.ts`: these are the boundary functions for
untrusted JSON, and throwing means `admin.import` and every adapter row loader
propagate a raw `TypeError` with no issue naming the bad row. A `{ rules:
[null], targets: {…} }` policy used to do exactly that, from
`checkTargetIsReachable` reading `.effect` off a non-object.

### 3.2 The result shape

```ts
export interface IIssue {
  readonly type: 'error' | 'warning'
  readonly code: ValidationCode
  readonly message: string
  readonly roleId?: string   // set by role validation
  readonly path?: string     // dot-path into the offending field, set by policy validation
}

export interface IResult {
  readonly valid: boolean          // true when there are no error-level issues
  readonly issues: readonly IIssue[]
}
```

`valid` is computed as `issues.every(i => i.type !== 'error')`. **Warnings never
flip it.** The validators report rather than throw wherever a caller may want
every problem at once — an admin UI saving a policy should show all the issues,
not the first one.

Paths are array-indexed and stable: `rules[0].conditions.all[2].value`,
`permissions[1].resource`, `targets.actions`. Use them to drive field-level
error rendering.

### 3.3 Every refusal, and what to change

Errors block. Warnings do not.

| Code | Level | Emitted by | Means | Fix |
|---|---|---|---|---|
| `INVALID_TYPE` | error | policy, rule, role, roles | The value is the wrong JS type: non-object policy/role, non-string `description` (policy or rule), non-number `version`, non-object or `null` `targets`, non-array `targets.*`, non-object rule `metadata`, non-string entry in `targets.actions`/`.resources`/`.roles`, non-finite `priority`, non-string action/resource of a rule (a permission's is `MISSING_FIELD`), control chars (in a rule's `actions`/`resources`, an entry of `targets.*`, a role `id`, or a permission's `action`/`resource` — §3.7 lists what is not covered), non-string or empty `scope`, non-array `inherits` or a non-string entry in it, non-object `permissions[i]` or `permissions[i].conditions`, a malformed row in `validateRoles` | Fix the type. For `scope`, omit the field rather than passing `''` |
| `MISSING_FIELD` | error | policy, rule, role | A required field is absent or empty: policy `id` and `name`, policy `rules`; rule `id`, `actions`, `resources`, `conditions`; role `id`, `name`, `permissions`, `permissions[i].action`/`.resource`; condition `field`. A role's `name` must hold a character other than white space; a stored row without one is still read | Supply it. For `conditions`, `{ all: [] }` is the unconditional spelling |
| `RESERVED_ID` | error | policy | The policy `id` is `'__rbac__'` (`IAM_RBAC_POLICY_ID`), the id of the policy `rolesToPolicy` builds. The interpreter tells that policy by its id, putting it last under `first-applicable` and letting a throwing rule abstain in it, so an authored policy under it lost its deny there. The engine refuses one in the store too (`storedPolicyProblem`) | Pick another id |
| `INVALID_ALGORITHM` | error | policy | `algorithm` is not one of the four | Use `deny-overrides`, `allow-overrides`, `first-match` or `highest-priority` |
| `INVALID_EFFECT` | error | rule | `effect` is not `allow` or `deny` | — |
| `INVALID_RULE` | error | rule | The rule is not a plain object (`null`, a string, an array) | — |
| `INVALID_CONDITION` | error | condition | Not an object; no `all`/`any`/`none` key; **more than one** of them; the group key's value is not an array | Split a multi-key group into nested single-key groups. The evaluator refuses each of these shapes too, and its policy then votes as one it cannot evaluate, except a group with no keys at all (`{}`, `[]`, an empty item inside a group), which it reads as no conditions. For that shape `validatePolicy`, `savePolicy`, `preload({ validator: true })` and the five adapters' reads are the only check |
| `INVALID_OPERATOR` | error | condition | `operator` is absent or outside the 19 | See §3.5 |
| `MISSING_VALUE` | error | condition | An operator other than `exists`/`not_exists` has no `value`, or has `value: undefined` | Supply an operand. `JSON.stringify` drops `undefined`, so both spellings arrive at a store identically, and the evaluator throws `IAM_CONDITION_OPERAND_TYPE` on both |
| `OPERAND_TYPE_MISMATCH` | error | condition | The operand's type does not match what the operator compares, or it holds a number that is not finite or a list with a hole, which JSON writes as `null`. See the matrix in §3.5 | Fix the operand type. `nin: 'gold'` should be `nin: ['gold']` |
| `LIMIT_EXCEEDED` | error | policy, rule, condition | One of the caps in §3.4 | Split the policy/rule, shorten the field or value, or flatten the condition tree |
| `UNKNOWN_FIELD` | error | policy, targets, rule, leaf condition, condition group, role, permission | A key `POLICY_JSON_SCHEMA` forbids — it sets `additionalProperties: false` on the first five — or a key `IRole` or `IPermission` does not declare. A stored role row with one is not read, since `scopes` or `inherit` misspelt made a scoped role global and `effect: 'deny'` on a permission granted it. Up to 6.0.0 `checkKnownKeys` ran on the first five only | Fix the spelling. A key explicitly set to `undefined` is **not** reported — `JSON.stringify` drops it |
| `ERR_REGEX_CATASTROPHIC` | error | condition | A `matches` pattern that `detectCatastrophicRegex` screens out | Rewrite the pattern; see §3.6 |
| `ERR_REGEX_INVALID` | error | condition | A `matches` pattern that will not compile | Fix the syntax. An uncompilable pattern throws `IAM_CONDITION_PATTERN_REFUSED` at evaluation, which makes the policy Indeterminate |
| `ERR_REGEX_USER_SOURCED` | error | condition | A `matches` pattern read from the request (`value` starting with `$`) | Use a literal pattern. `evalCondition` refuses a caller-supplied pattern outright (a ReDoS vector), so it throws on every request and the policy is Indeterminate: a deny if it has any deny rule, else its `defaultEffect` |
| `UNREACHABLE_TARGET` | error | policy, roles | A `targets` pair no allow rule covers; or, via `createIam(...)`, a grant (`validateRoles`) or a rule / target entry (`validatePolicy`) naming an action, resource, scope or role the config never declared | Add a covering allow rule, narrow the target, or declare the vocabulary |
| `UNREACHABLE_TARGET` | **warning** | policy | The target's `(action, resource)` cartesian exceeds `cartesianPerRule`, so the check was skipped | Narrow the target to get it validated |
| `DUPLICATE_ROLE_ID` | error | roles | Two roles share an `id` | — |
| `DANGLING_INHERIT` | error | roles | A role inherits from an id no role is stored under | Add the parent, or drop the reference |
| `INHERITANCE_TOO_DEEP` | error | roles | A role inherited from more than `MAX_INHERITANCE_DEPTH` (32) levels up | Flatten the chain. The runtime denies every check of whoever holds the role below it, with `IAM_INHERITANCE_TOO_DEEP` |
| `DUPLICATE_RULE_ID` | warning | policy | Two rules share an `id` | Diagnostics only — traces and explain output become ambiguous |
| `CIRCULAR_INHERIT` | warning | roles | An inheritance cycle | Runtime-safe (the engine lists each role once), so it is a warning |
| `EMPTY_ROLE` | warning | roles | No permissions and no inheritance | Usually a half-finished role |
| `BROAD_ALLOW` | warning | rule | `allow` on `['*']` × `['*']` with no conditions | Intentional for a super-admin; a warning so it does not block, but confirm it |
| `UNRESOLVABLE_FIELD` | warning | condition | `field` has no known root, names a blocked segment, or has an empty segment | Use a `subject.` / `resource.` / `environment.` root or the `action` / `scope` shorthand, and no `__proto__` / `constructor` / `prototype` segment. Such a path resolves to `null` at evaluation, so the condition gives every request the same answer: never true with `eq` or `in`, always true with `neq`, `nin`, `not_contains` and `not_exists`, unless the operand is `null` or a list that holds `null`, which turns each answer round, so an allow lets everyone in. The message then says so. A path with an empty segment is the exception: its condition is Indeterminate on every request, for every operator, and the message says so |
| `UNRESOLVABLE_VALUE` | warning | condition | A `$`-prefixed operand referencing a path that will not resolve | Same fix |

`UNRESOLVABLE_FIELD` is only a warning because the policy remains storable and
the resolver answers `null` — `resolvable-path-parity.test.ts` pins that. It is
still the highest-value warning in the set: the whole job of `isResolvablePath`
is to flag a condition that gives everyone one answer, and until recently it shared
`ALLOWED_ROOTS` with the resolver but not `BLOCKED_SEGMENTS`, so a typo'd root
got a warning and `subject.__proto__.x` got silence.

### 3.4 Limits

Every constant below is exported from `@gentleduck/iam/core/validate` **except
`MAX_CONDITION_DEPTH` and `MAX_INHERITANCE_DEPTH`**, which that entry point uses
but does not re-export (`core/validate/index.ts`). Import those two from
the root barrel instead: `IAM_MAX_CONDITION_DEPTH` (renamed on the way out at
`core/conditions/index.ts`) and `MAX_INHERITANCE_DEPTH`
(`core/rbac/rbac.libs.ts`).

| Constant | Value | Where enforced | Why |
|---|---|---|---|
| `POLICY_LIMITS.rulesPerPolicy` | 1 000 | `validatePolicy` | Bounds the engine's LRU cache growth |
| `POLICY_LIMITS.actionsPerRule` | 100 | `validateRuleShape` | `indexPolicy` builds an actions × resources cartesian per rule |
| `POLICY_LIMITS.resourcesPerRule` | 100 | `validateRuleShape` | ditto |
| `POLICY_LIMITS.cartesianPerRule` | 1 000 | `validateRuleShape`, `checkTargetIsReachable` | Bounds the cartesian even when each list passes its own cap, so a 99 × 99 rule cannot slip through |
| `MAX_FIELD_LENGTH` | 256 | `validateConditionItem` | The resolver splits on dots per evaluation; an enormous field costs `O(length)` with no upside |
| `MAX_CONDITION_VALUE_LENGTH` | 1 024 | `validateConditionItem`, per string and per string element of an array | A 10 MiB operand is refused without inflating the diagnostic — the message names the length, never the value |
| `MAX_CONDITION_DEPTH` | 10 | `validateConditionGroup` (imported from `core/conditions`) | Matches the evaluator's own bound exactly |
| `MAX_INHERITANCE_DEPTH` | 32 | `validateRoles` (imported from `core/rbac`) | The runtime refuses a longer chain, judged by the same walk |
| `MAX_UNBOUNDED_QUANTIFIERS` | 4 | `detectCatastrophicRegex` | ReDoS screen |
| `MAX_BOUNDED_QUANTIFIER` | 1 000 | `detectCatastrophicRegex` | `{n,m}` upper bound |

An oversized array operand produces **one** `LIMIT_EXCEEDED` per condition, not
one per element — the loop `break`s after the first (`validate.libs.ts`), so
a hostile array cannot burn issue-array memory.

### 3.5 The operand-type matrix

The 19 operators, and the operand type each one is checked against. The table
lives in `conditions/conditions.libs.ts` (`OPERAND_TYPES`) and the validator
imports it — one table, so the check the author gets at write time and the check
the evaluator applies at read time cannot drift.

| Operator | Operand type | A wrongly-typed operand used to produce |
|---|---|---|
| `eq`, `neq` | `scalar` | Reference equality against a value resolved from the request — never the same object, so `eq` was permanently false and `neq` permanently true |
| `in`, `nin` | `array` (of scalars) | `nin` short-circuited to `true`: an "allow unless denylisted" rule admitted everyone |
| `contains`, `not_contains` | `scalar` | `not_contains` answered `true` for any array or object operand, whatever the field held |
| `subset_of`, `superset_of` | `array` (of scalars) | Same class |
| `gt`, `gte`, `lt`, `lte` | `number` | — |
| `starts_with`, `ends_with`, `matches` | `string` | — |
| `before`, `after` | `temporal` (finite number, or date text as `YYYY-MM-DD` or a date and time with `Z` or an offset) | A literal `Date.parse` could not read answered `false`, and one with no offset was read in the zone of the server |
| `exists`, `not_exists` | none | Any operand, or none, is fine |

Two exemptions, both deliberate:

- An operand that is a string starting with `$` resolves from the request, so its
  type is unknowable at validate time and the type check is skipped.
- For `array`, the **elements** are checked too, not just the container. The
  membership operators compare elements with `includes` / `iamIsScalar`, so an
  array of objects matched nothing by reference and quietly retired the rule
  holding it.
- An operand is checked as JSON writes it. A number must be finite, alone or in
  a list, and a list is read by index, so a hole is refused too. Every adapter
  but memory writes a row as JSON, which writes `NaN`, `Infinity`, `-Infinity`
  and a hole as `null`, and `eq null` and `in [null]` match a subject that lacks
  the attribute. 6.0.0 checked such an operand as written and stored a rule that
  let in more. `operandHasType` reads them so for the validator and the
  evaluator alike, so a row seeded past the validator is refused on read too.

The one place a type-satisfying operand is still refused is `matches` with a
`$`-prefixed value — `ERR_REGEX_USER_SOURCED`, a semantic refusal rather than a
type one.

`operand-type-matrix.test.ts` runs all 19 operators against 17 operand samples
and asserts the validator's verdict equals an independently-written model, with
`EXPECTED_OPERAND` spelled out rather than imported — a test that reads the
table it checks cannot catch an edit to it.

### 3.6 The regex screen

`detectCatastrophicRegex(pattern: string): { safe: boolean; reason?: string }`
is exported, so you can screen a pattern before offering it in a form.

| Reason | Example |
|---|---|
| `pattern length … exceeds MAX_REGEX_LENGTH` | anything over 128 chars — `MAX_REGEX_LENGTH` is 128 (`conditions.libs.ts`) |
| `backref-quantifier` | `(\w+)\1+`, `(?<name>\w+)\k<name>+` |
| a repeated part that reads no character | `(?:\b)+`, `()*` |
| `lookaround-with-quantified-group` | `(?=(a+)+)`, `(?<=(a*)*)` |
| nested quantifier | `(a+)+$`, `(a*)*`, `(a+)*` |
| alternation inside a quantified group | `(foo\|bar)+` |
| more than `MAX_UNBOUNDED_QUANTIFIERS` | `a+b+c+d+e+f+` |
| adjacent unbounded quantifiers over the same characters | `.*.*`, `a+a+` |
| three or more unbounded quantifiers competing for the same characters | `.*/.*/.*` |
| `bounded-large-quantifier` | `a{1,1000000}` (`a{1,1000}` is accepted, at the threshold) |
| `^` after a part that can read a character, which then matches only where that part reads nothing | `a?^b`, `x(?=y^)` |
| too many ways to split a value between its parts | `(\d+)(\d+)x`, `.*foo.*bar` |
| too many ways to read 8 characters in a row | 30 optional letters, `a?b?c?...` |
| a repeated group a round of which can read nothing, with many ways to split a value (weighted, as it is slow on Bun) | `(?:a?){6}[a-z]+[a-z]$`; write `a{0,6}[a-z]+[a-z]$` |
| a modifier group that names `i`, at any depth | `^(?i:admin)$`, `(?-i:a)`; write both cases out, as `^[Aa][Dd][Mm][Ii][Nn]$` |

The pattern is read the way `RegExp` reads it, so the literal `*` in a glob-shaped
`^([a-z0-9*-])+$` is no quantifier. `(\+)+` is accepted for the same reason.
[core-evaluate](./core-evaluate.md#regex-safety) says how the last rule counts.

The invariant that matters is one level up and is pinned by
`matches-pattern-agreement.test.ts`: **a `matches` pattern `validatePolicy`
accepts always compiles at evaluation time**, and the two failures are named
apart (`ERR_REGEX_CATASTROPHIC` vs `ERR_REGEX_INVALID`) so an operator can tell
a ReDoS from a typo.

### 3.7 What the validators do not check

Everything below is current behaviour, verified against the source. No validator
emits an issue for any of it, so every row validates clean and stores clean. Each
one names what to do instead.

| Not checked | Where | What happens | What to do |
|---|---|---|---|
| Control chars in a **policy** `id` or `name`, or a **rule** `id` | `validatePolicy` / `validateRuleShape` | Accepted. The check (`hasControlChar`) is applied to a rule's `actions` and `resources` (`validate.libs.ts`), every entry of `targets.actions` / `.resources` / `.roles`, a role `id` (`validate.ts`) and a permission's `action` / `resource` (`validate.ts`), and nowhere else. `POLICY_JSON_SCHEMA` agrees on the policy side: its `NO_CONTROL_CHARS` pattern (`schema.ts`) is on rule `actions` / `resources` items only, and the schema describes policies only — there is no published role schema | Screen ids in your admin form. A control char is invisible in a UI, so the id reads as a different id than it is |
| The reserved refusal token `'unknown'` | every validator | A rule with `actions: ['unknown']`, or a permission `{ action: 'unknown', resource: 'unknown' }`, validates clean and stores clean. The engine refuses any request naming it before consulting a policy, so nothing ever asks the question that grant answers — see §6.1 | Do not use `'unknown'` as an action or resource name. If your vocabulary needs the word, rename it (`unspecified`, `other`) |

---

## 4. Where validation actually runs

This is the section to read twice. Validation is **not** applied uniformly.
There is a write path that validates and a read path that mostly validates, and
between them sit several documented APIs that validate nothing at all.

### 4.1 The paths

```mermaid
flowchart TD
    subgraph AUTHORING["Authoring (throws)"]
        PB["PolicyBuilder.build()"] -->|validatePolicy| T1["throw"]
        RB["RoleBuilder.build()"] -->|validateRole| T1
        RUB["RuleBuilder.build()"] -->|validateRuleShape| T1
    end

    subgraph WRITE["Write path (throws)"]
        SP["engine.admin.savePolicy()"] -->|validatePolicy| T2["IamError (IAM_VALIDATION_FAILED)"]
        SR["engine.admin.saveRole()"] -->|validateRole| T2
        IMP["engine.admin.import()"] -->|both, whole snapshot first| T2
        ADW["adapter.savePolicy / saveRole<br/>(all six adapters)"] -->|iamAssertSavable*| T3["throw"]
    end

    subgraph READ["Read path (per adapter)"]
        RD["drizzle / prisma / redis / file / http<br/>listPolicies, getPolicy, listRoles, getRole"]
        RD -->|parsePolicyRow null| PX["report, then throw IAM_UNREADABLE_POLICY"]
        RD -->|parseRoleRow null| RX["report, then throw IAM_UNREADABLE_ROLE"]
    end

    subgraph NONE["No validation at all"]
        LP["engine loadPolicies() / loadRoles() - count guard only"]
        MEM["IamMemoryAdapter listPolicies / listRoles"]
        SEED["new IamMemoryAdapter({ policies, roles })"]
        CUSTOM["a custom adapter's listPolicies / listRoles"]
    end

    DIRECT["direct SQL / redis / hand-edited file"] --> RD

    NONE --> EVAL["evaluate / compiled lookup"]
    READ --> EVAL
```

### 4.2 Entry point by entry point

| Entry point | Runs | On failure |
|---|---|---|
| `PolicyBuilder.build()` (`builder/policy.ts`) | `validatePolicy` | throws `IAM_VALIDATION_FAILED` with `{ kind: 'policy', issues }`. Each issue reads `CODE at "path": message`. The id is not among them — read it off the object you passed |
| `RoleBuilder.build()` (`builder/role.ts`) | `validateRole` | throws the same with `kind: 'role'` |
| `RuleBuilder.build()` (`builder/rule.ts`) | `validateRuleShape` only — the rule in isolation, so no policy-level or target check | throws the same with `kind: 'rule'`; a rule that was never configured throws `IAM_BUILDER_RULE_UNCONFIGURED` |
| `engine.admin.savePolicy()` (`engine.libs.ts`) | `validatePolicy` on the row, then on its copy (`savableCopy`), which is what the adapter is handed | throws `IamError` with code `IAM_VALIDATION_FAILED`, `kind: 'policy'`, `issues: string[]`, `status`. A copy that lost a key the row shows, such as a getter of a class, is refused with `INVALID_TYPE` at that key (`iamLostInCopy`, `shared/row-copy.ts`), and so is a row no copy can be made of, such as a `Proxy`, at that value (`iamCopyRow`), and a copy JSON cannot write, such as one with a `bigint` in `metadata` (`iamUnwritableAsJson`) |
| `engine.admin.saveRole()` (`engine.libs.ts`) | `validateRole`, the same way | throws `IamError` with code `IAM_VALIDATION_FAILED`, `kind: 'role'` |
| `engine.admin.import()` (`engine.libs.ts`) | the same on **every** policy and role, then `assertStorableRow` and the adapter's `assertWritableId` and `assertWritableRow`, awaited, **before the first write**, naming a refused row by its place (`policies[37]`), and the copies are what it writes | throws before any write. Interleaving used to leave the store half-applied — in `replace` mode the deletions had already landed, so deny policies could be gone with nothing written back. A store that fails partway still keeps the rows before; core-engine.md §10 gives the write order, which allows no more than either side when at most one write can both allow and deny |
| `adapter.savePolicy()` / `adapter.saveRole()`, all six adapters | `iamSavablePolicyCopy` / `iamSavableRoleCopy` (`shared/rows.ts`): the row, then the copy they store or send | throws the same `IAM_VALIDATION_FAILED`. Up to 6.0.0 they checked the row and stored the copy, so a condition written with getters was stored as `{}`, which reads as no condition. They also refuse a copy JSON cannot write, such as one with a `bigint` in `metadata`, with `INVALID_TYPE` at that value (`iamUnwritableAsJson`). Five of the six write JSON, and memory refuses the same rows |
| `engine.preload({ validator: true })` | `validatePolicy` on every stored policy and `validateRole` on every stored role | throws `IAM_ENGINE_PRELOAD_VALIDATION_FAILED` with `{ count, problems }` |
| `createIam(...).validateRoles(roles)` | `validateRoles` **plus** the declared-vocabulary pass | returns `IResult` |
| `createIam(...).validatePolicy(policy)` | `validatePolicy` **plus** the declared-vocabulary pass | returns `IResult` |
| drizzle / prisma / redis / file / http **read** of a policy | `parsePolicyRow`, then `validatePolicy` for the messages | reports the row, then **throws** `IAM_UNREADABLE_POLICY` — one bad policy row denies every request until it is repaired. Reported through `onPolicyError` on drizzle / redis / file / http; prisma's constructor takes no options object, so it reports through `console.warn` (`prisma/index.ts`) |
| the same five, reading a role | `parseRoleRow`, then `validateRole` | the same with `IAM_UNREADABLE_ROLE` — one bad role row denies every request until it is repaired |
| `engine.can()` / `authorize()` / `permissions()` / `explain()` | **nothing** | — |
| `loadPolicies()` / `loadRoles()` (`engine.loaders.ts`) | **nothing** — the only gate is a `maxPolicies` / `maxRoles` count guard on the returned array | throws naming the count and the limit when the adapter returns more rows than the cap; otherwise the rows go to the cache exactly as the adapter handed them over |
| `IamMemoryAdapter` reads | **nothing** — it hands back what it holds | — |
| `new IamMemoryAdapter({ policies, roles })` | **no validator.** Seeded policies do go through `iamNormalizePolicy` (`memory/index.ts`), which defaults `version` to `1` and drops keys outside `IPolicy`; roles are stored as given. Seeded *assignments* are checked against the stored roles (`iamAssertRoleExists`) | — |

The read path refuses both kinds of row, and `shared/rows.ts` says why. A
malformed *policy* row may have been the rule saying NO, and under
`policyCombine: 'and'` even an allow-only policy votes deny when none of its
rules match — so there is no subset of policies an adapter can safely drop
without knowing the combine mode, which it does not. A malformed *role* row only
ever granted, but a deny can select on a role's *id*, through `targets.roles` or
a `subject.roles contains` condition, and without the row that id, or the ids it
inherits, can fall out of what the subject holds. Hence, for both: refuse, fail
the read, deny.

### 4.3 The read path that does not validate

**`loadPolicies` and `loadRoles` run no validator.** Each awaits the adapter,
compares the returned array's `length` against `maxPolicies` / `maxRoles`, and
caches the rows as they arrived — that count guard is the whole of it. The
adapter is what inspects a row's shape, and not every adapter does.

The consequences you can actually hit:

- `new IamMemoryAdapter({ policies: [...], roles: [...] })` stores what you hand
  it. Policies are normalised (`iamNormalizePolicy`) but not validated, and
  roles are stored verbatim, so both reach the engine as authored. Measured: a
  policy whose only rule carries `{ operator: 'nin', value: 'banned' }` —
  `OPERAND_TYPE_MISMATCH`, refused by `adapter.savePolicy` — is returned
  unchanged by `getPolicy` after a constructor seed. The memory adapter is what
  every test suite and every prototype runs on, so a fixture can reach a state
  `savePolicy` forbids and then certify behaviour the product cannot produce.
- A row written by a migration, a second service, direct SQL, or a hand-edited
  JSON file is read back by drizzle/prisma/redis/file/http through
  `parsePolicyRow` — but by the memory adapter with no check at all.
- A row stored *before* a validator rule existed is refused when one of those
  five adapters reads it, and every check is denied until it is repaired. The
  operand-type matrix and the condition-depth bound were both added after
  policies were already in stores. A memory seed or a custom adapter's row keeps
  evaluating.

What closes the gap is not more validation on the read path but **the evaluator
refusing to answer**. `evalCondition` applies the same `OPERAND_TYPES` table
itself and throws `IamError` with code `IAM_CONDITION_OPERAND_TYPE`; an
uncompilable `matches` pattern throws `IAM_CONDITION_PATTERN_REFUSED`, and a
`$`-sourced one throws `IAM_CONDITION_USER_SOURCED_PATTERN` before it is ever
compiled; a group past `MAX_CONDITION_DEPTH` throws `IAM_CONDITION_GROUP_INVALID`
instead of returning `false`. All of these become
Indeterminate, and the engine fails closed on Indeterminate. The validator's job
is to make that path rare, not to be the only line. One shape has no second
line: a group with no keys at all (`{}`, `[]`, an empty item inside a group) is
read by the evaluator as no conditions, so the validator alone refuses it.

**`explain()` runs no validator either**, and until commit `e15213c0` it did not
even apply the reserved-refusal gate — see §6.

---

## 5. Config: `createIam`

`src/core/config/config.ts`. One function; it takes your vocabulary and hands
back builders and a validator already parameterised by it.

```ts
import { createIam } from '@gentleduck/iam'

const access = createIam({
  actions: ['create', 'read', 'update', 'delete'] as const,
  resources: ['post', 'comment', 'user'] as const,
  roles: ['viewer', 'editor', 'admin'] as const,
  scopes: ['org-acme', 'org-globex'] as const,
  context: {} as unknown as AppContext,
})

access.defineRole('viewer').grant('read', 'post')   // OK
access.defineRole('viewer').grant('raed', 'post')   // compile error
```

### 5.1 Input options

`IamConfig.IAccessConfigInput`, `src/core/config/config.types.ts`.

| Option | Type | Required | Default | What it changes |
|---|---|---|---|---|
| `actions` | `readonly string[]`, `as const` | yes | — | The `TAction` union. Constrains `defineRole().grant()`, `defineRule().on()`, `engine.check`, `checks()`. Also the vocabulary `validateRoles` checks grants against, and `validatePolicy` checks rule patterns against |
| `resources` | `readonly string[]`, `as const` | yes | — | The `TResource` union, same surfaces |
| `roles` | `readonly string[]`, `as const` | no | `[]` | The `TRole` union. Constrains `defineRole(id)` and `targets.roles`. Left out means unconstrained |
| `scopes` | `readonly string[]`, `as const` | no | `[]` | The `TScope` union. Constrains scoped grants and checks; left out means every scope is accepted |
| `context` | `TContext extends object` | no | `DotPath.IDefaultContext` | Phantom field. Pass `{} as unknown as YourContext` to get typed dot-path autocomplete on `.attr()`, `.resourceAttr()`, `.env()`, `.check()`. **The runtime value is never used** — only the type flows through |

Drop the `as const` and every union widens to `string`, which silently disables
every compile-time guarantee the config exists to give.

### 5.2 What comes back

`IamConfig.IAccessConfig`, `config.types.ts`.

| Member | Type | Notes |
|---|---|---|
| `actions`, `resources` | `readonly T[]` | passed through |
| `roles`, `scopes` | `readonly T[]` | `[]` when not declared, independently of one another |
| `defineRole(id)` | `RoleBuilder` | `id` constrained to declared roles |
| `definePolicy(id)` | `PolicyBuilder` | `id` is a free string; rules are constrained |
| `defineRule(id)` | `RuleBuilder` | for composing rules across policies |
| `when()` | `When` | reusable condition groups |
| `createEngine(config)` | `IamEngine<…, TMode>` | `TMode` defaults to `'production'`. The engine config itself is documented in [`core-engine.md`](./core-engine.md) |
| `checks(array)` | the same array | a compile-time-typed pass-through for `engine.permissions()` |
| `validateRoles(roles)` | `IamValidate.IResult` | the bare validator **plus** the declared-vocabulary pass |
| `validatePolicy(input)` | `IamValidate.IResult` | the bare validator **plus** the declared-vocabulary pass |

### 5.3 `validateRoles` is two different functions

The one on the config passes your declared vocabulary in
(`config.ts`); the bare export takes none and skips that pass entirely.

```ts
validateRoles: (roles: readonly AccessControl.IRole[]) =>
  validateRoles(roles, { actions: input.actions, resources: input.resources, scopes: input.scopes }),
```

The extra pass emits `UNREACHABLE_TARGET` for a grant naming an action,
resource or scope the config never declared. That grant reads as access granted
and behaves as access denied — `engine.check` is constrained to the declared
unions, so nothing will ever ask the question the grant answers. Three things
are never reported (`validate.ts`):

- an axis the config left empty — it constrains nothing;
- a `'*'` grant — it is the wildcard, not a member;
- an absent `scope` — an unscoped permission is global, not scoped to nowhere.

Past those, each axis is cleared by the matcher the engine actually uses:
`matchesAction`, `matchesResource`, `matchesScope`. The parameter type is the
unconstrained `IRole`, so a stored grant can legitimately carry a prefix
pattern, and `isWildcardPermission` routes one to `rbacWildcard`, which finds
the patterns those same matchers would pick. Matching the declared list with `includes` reported
`{ action: 'post:*', resource: 'org.*' }` as unreachable twice while `can()`
granted exactly what it says. The three axes differ and one matcher will not
do: `'admin.*'` stays reported on the action axis even with `admin.reset`
declared, because `matchesAction` has no dot form, and `'org-1.*'` stays
reported as a scope even with `org-1.team` declared, because scopes match
exactly.

`validateRoles` is not given `scopeMode`, so under `'hierarchical'` a role scope
`'org-1'` is still reported when the config declares only `'org-1.team-a'`,
though `scopeCovers` would reach it.

`validatePolicy` on the config gets the same pass over `rule.actions`,
`rule.resources`, `targets.actions`, `targets.resources` and `targets.roles`.
The direction that matters is the deny: a rule spelled `actions: ['delet']`
reads as a restriction and is one no request can reach, so the allow beside it
is what answers. Measured on a policy that allows `'*'` on `post` and means to
deny `delete`: `can('delete', 'post')` is `true` with the typo and `false`
without it.

Patterns are cleared on what they would actually match at runtime, through the
engine's own `matchesAction` / `matchesResource` — so `'post:*'` is fine when
some declared action starts with `post:`, and `'post.*'` is reported on the
**action** axis, where `matchesAction` reads a dot form as a literal, and
accepted on the resource axis, where `matchesResource` honours it. Roles are
matched by equality: `policyApplies` tests `targets.roles.includes`, never a
pattern.

Note the parameter type: `readonly AccessControl.IRole[]`, the **unconstrained**
`IRole`, not one narrowed to the declared unions. That is deliberate
(`config.types.ts`): a runtime validator exists for data whose type you do
not trust — roles read from an adapter, a config file, an admin form — and a
signature narrowed to the declared unions could only be handed values already
proven correct. Authoring-time safety comes from `defineRole`, which is typed;
this is the other half.

The type is widened and the body now matches it. Each row is shape-checked
before anything dereferences it (`validate.ts`): a row that is not an object,
has no non-empty string `id`, has no `permissions` array, has an `inherits` that
is not an array of strings, or has a permission that is not an object or has no
text `action` or `resource` is reported as an `INVALID_TYPE` issue reading
`Role at index N <why>`, carrying `roleId` when the row had a usable one. The
question is `roleProblem` (`rbac.libs.ts`), the one the engine asks of every
stored role, so the validator reports exactly the rows the engine cannot read. Malformed rows are then skipped and the cross-role passes run over
the survivors, so one bad row no longer costs you the answer about the rest.

The `inherits` check is the one worth noticing: a string `inherits` would have
iterated its characters rather than throwing, which fails quieter than a
`TypeError` would have.

---

## 6. Reserved names and refusals

Two names are reserved. The validator refuses only the second, `'__rbac__'`.

### 6.1 `'unknown'` — the reserved refusal token

`src/shared/reserved.ts`.

```ts
export const IAM_RESERVED_REFUSAL = 'unknown'
export function iamIsReservedRefusal(value: unknown): boolean {
  return value === IAM_RESERVED_REFUSAL
}
```

`IAM_UNKNOWN_ACTION` and `IAM_UNKNOWN_RESOURCE` in `server/generic` are both
aliases of it. The framework adapters mint it for an HTTP method they cannot map
and for a path the traversal guard refused to resolve
(`/posts/../admin/secret`).

Both constants were documented as sentinels that "must match no permission and
be denied". Neither was true. `'*'` matches every string, sentinels included, so
a wildcard rule — `.on('*').of('*')`, the ordinary shape of an admin role —
turned both refusals back into allows, on exactly the paths built to refuse.

A string cannot carry a denial, so the denial moved into the engine. Every
entry point now forces the same verdict before any policy is consulted:

| Entry point | Where | Result |
|---|---|---|
| `authorize()` / `check()` / `can()` / `permissions()` | `_evaluateOnce` in `engine.ts`, which all of them go through | `allowed: false`, `effect: 'deny'`, `failure: 'input'`, reason `Denied: the request names the reserved refusal token, which no policy can grant`. `onDeny` / `afterEvaluate` / `onMetrics` see it like any other denial |
| `explain()` | `explain.ts` | forces `deny`, clears `finalPolicy` / `finalRule`, sets `failure: 'input'` — **but keeps the policy traces** |

`explain()` was the last to get it (commit `e15213c0`, 2026-09-06). Before that
it ran the combine over the traces and reported whatever the policies said, so a
subject holding the ordinary `.on('*').of('*')` grant was *explained* as ALLOWED
on a request the engine denies. The one entry point an operator opens to
understand a decision disagreed with the decision.

The traces are kept rather than dropped deliberately: seeing which wildcard rule
*would* have matched is the whole reason to open `explain()` on a refused
request. What must not happen is the summary disagreeing with the engine. Note
that both call `iamIsReservedRefusal` rather than comparing the string — the
fourth drift between these paths came from a hand-copy.

The cost of reserving it, stated in the docblock: a resource type or action
genuinely named `'unknown'` can no longer be granted.

**The validator does not know about this.** A policy rule with `actions:
['unknown']`, or a role permission `{ action: 'unknown', resource: 'unknown' }`,
returns `valid: true` and stores through `savePolicy` / `saveRole`, and then no
request can reach it: the engine's refusal runs before any policy is consulted,
so the grant is written, visible in the store, and unanswerable. Measured — the
decision comes back `{ allowed: false, effect: 'deny', failure: 'input' }` with
the reserved-refusal reason, not a policy verdict.

Practically: keep `'unknown'` out of your `actions` and `resources` arrays. If
the word belongs in your vocabulary, spell it `unspecified` or `other`. If you
inherited a catalogue that uses it, grep for it before deploy — a
`UNREACHABLE_TARGET` from `createIam(...).validateRoles` or
`createIam(...).validatePolicy` will not find it, because the token is a
*declared* value there, not an undeclared one.

### 6.2 `'__rbac__'` — the synthetic policy id

`src/core/rbac/rbac.ts`. `rolesToPolicy` folds every role permission into one
policy under this id, and the evaluator branches on it:

```ts
// evaluate.ts
const rulesAbstainOnThrow = policy.id === IAM_RBAC_POLICY_ID && !policyHasDenyRule(policy)
```

A rule that throws inside `__rbac__` abstains instead of poisoning the whole
policy. That is safe only there, because `rolesToPolicy` emits `effect: 'allow'`
and nothing else — in an allow-only union a skipped rule can only cost a subject
a grant, never suppress a denial. An authored policy still fails closed at
whole-policy scope.

The id is exported precisely because it is not just a label, so no authored
policy may take it. `validatePolicy({ id: '__rbac__', … })` answers
`RESERVED_ID`, an error, and `savePolicy` refuses the policy with
`IAM_VALIDATION_FAILED` (`meta.issues: ['RESERVED_ID at "id"']`). A row already
stored under the id, by a seed, a direct write or a release before 6.0.0, is
refused when the engine loads it (`storedPolicyProblem` in `evaluate.libs.ts`),
like any row it cannot read: `onError` gets `IAM_POLICY_COMPILE_FAILED` and
every check is denied, in both modes, until the row is deleted.

Only the `iamEvaluate` functions, which take their policies from the caller and
read no store, still evaluate a policy under this id. There it gets the branch
above: one with no `deny` rule skips a rule that throws, rather than failing the
whole policy closed. Give your own policies their own ids.

### 6.3 Other refusals that are not about names

| Value | Refused where | Why |
|---|---|---|
| control characters in a rule's `actions` / `resources` | `validateRuleShape` | Invisible in every UI that would show one, so a name reads as a different name than it is. Rejected rather than normalised: silently rewriting a name would change which rules a policy matches |
| a non-string or control-character entry in `targets.actions` / `.resources` / `.roles` | `validatePolicy` | No request names a non-string, so on the roles axis the policy would apply to nobody and the denies inside it would never run; on the other two the comparison itself throws. The compiled table refuses a policy with a non-string entry by name, and every request is denied until it is fixed. A control character is refused only by `validatePolicy` and the paths that run it (the builders, `savePolicy`, `import`, `preload({ validator: true })`) and by the five store reads: from a memory seed, a custom adapter or `iamEvaluate` such a policy loads, and its deny never runs. Reported per axis and per index |
| control characters in a role `id` or a permission's `action` / `resource` | `validateRole` | Same, plus a concrete failure: NUL is the redis assignment member separator, so `saveRole` stored a role that `assignRole` then threw on |
| `scope: ''` on a role or a permission | `validateRole` | `''` is a scope value, not a missing one. Omit the field for global |
| `scope: ''` or `scope: '*'` on an **assignment** | `iamAssertAssignableScope` (`shared/scope.ts`), write path only | `'*'` means "every scope" on a role's *declared* scope but is matched **literally** on an assignment, so the grant answers only a request whose own scope is the string `'*'`. A lookup (`revokeRole`) still accepts `'*'`, so pre-guard rows can be deleted; `''` is refused there too |
| `__proto__` / `constructor` / `prototype` at any path segment | `isResolvablePath`, warning | The resolver refuses them and answers `null`, so the condition gives every request the same answer (§3.3) |

---

## 7. `POLICY_JSON_SCHEMA`

`src/core/schema/schema.ts`. A JSON Schema Draft 2020-12 document for
`AccessControl.IPolicy`, published so operators can gate policies in an admin UI
or in CI.

```ts
import { POLICY_JSON_SCHEMA } from '@gentleduck/iam/core/schema'
// $id: 'https://gentleduck.dev/duck-iam/policy.schema.json'
```

The contract is **one-directional and exact**: anything the schema rejects,
`validatePolicy` rejects too — a policy the runtime accepts always validates
here. `schema-validator-agreement.test.ts` pins it with a hand-written mini
evaluator over a 17-case corpus plus 4 000 randomised policies from a
fixed seed. The randomised half builds a **valid** policy and perturbs one slot
per pass, drawing from a pool for every optional field; ~1 400 of the 4 000 are
accepted by the validator and so actually reach the comparison, and the test
asserts that floor on the same generator. Randomising every slot independently
is what the generator used to do, and it left only 147 passes carrying any
information — the fields it held constant (`targets`, `description`,
`metadata`, `priority`) were where four divergences survived.

The converse does not hold. Four checks cannot be expressed in JSON Schema, and
the test has a case for each:

| Runtime-only check | Why the schema cannot express it |
|---|---|
| `ERR_REGEX_CATASTROPHIC` | Catastrophic backtracking is a property of the pattern, not of its type |
| `ERR_REGEX_INVALID` | Whether a string compiles as a regex needs a regex engine |
| `LIMIT_EXCEEDED` for the cartesian | The cap spans two sibling arrays |
| `UNREACHABLE_TARGET` | Reachability is a relation between `targets` and `rules` |

Four more could be, but are not in it. The schema accepts each of these and
`validatePolicy` refuses it:

- a `matches` value that starts with `$`;
- an array or an object as the operand of `eq`, `neq`, `contains` or
  `not_contains`;
- an array operand of `in`, `nin`, `subset_of` or `superset_of` that holds
  anything but scalars;
- a control character in an entry of `targets.*`.

So run a policy from a form or a file through `validatePolicy` as well. Each cap
is read from the same constant: `maxItems` from `POLICY_LIMITS`, `maxLength` from
`MAX_FIELD_LENGTH` and `MAX_CONDITION_VALUE_LENGTH`. The operand `if`/`then`
branches are written by hand after the matrix in §3.5, and the `NO_CONTROL_CHARS`
pattern (`schema.ts`) mirrors `hasControlChar` on rule actions and resources only.
`priority` is `type: 'number'` and nothing more — JSON has no `NaN` or
`Infinity` literal, so that is as close as the schema gets to the finiteness
check.

### 7.1 The condition-group chain

The one structurally interesting part. Nesting is expressed as a **finite
`$defs` chain** generated from `MAX_CONDITION_DEPTH`, not as one self-recursive
`$ref`:

```ts
function conditionList(level: number): IConditionListDef {
  const leaf = { $ref: '#/$defs/condition' }
  const deepest = level + 1 >= MAX_CONDITION_DEPTH
  return {
    items: deepest ? leaf : { oneOf: [leaf, { $ref: `#/$defs/${groupName(level + 1)}` }] },
    type: 'array',
  }
}
```

A self-recursive `$ref` is what let a 40-deep tree read as schema-valid while
the runtime truncated it. `$defs` therefore holds `conditionGroup` …
`conditionGroup9` and `conditionList` … `conditionList9` — level 0 keeps the
historical unsuffixed names, and the deepest list admits leaves and nothing
else. `schema-validator-agreement.test.ts` asserts the chain has exactly
`MAX_CONDITION_DEPTH` levels, so a drift in the constant cannot silently re-open
the gap.

### 7.2 Structural strictness

`additionalProperties: false` on the policy, the rule, the target and the
condition; a `oneOf` on the group so exactly one of `all` / `any` / `none` is
admitted. The runtime used to be the more permissive of the two — an operator's
schema gate said no and the store said yes, and the half of the policy the
engine ignores never came up again. `checkKnownKeys` (`validate.libs.ts`)
closed that, with one carve-out: a key explicitly set to `undefined` is ignored,
because `JSON.stringify` drops it, so it reaches neither a store nor an external
validator.

---

## 8. Practical recipes

Validate an untrusted policy and render field-level errors:

```ts
import { validatePolicy, type IamValidate } from '@gentleduck/iam/core/validate'

const result = validatePolicy(await request.json())
if (!result.valid) {
  const byField = new Map<string, IamValidate.IIssue[]>()
  for (const issue of result.issues) {
    if (issue.type !== 'error') continue
    const key = issue.path ?? ''
    byField.set(key, [...(byField.get(key) ?? []), issue])
  }
  return Response.json({ errors: Object.fromEntries(byField) }, { status: 400 })
}
```

Surface warnings without blocking:

```ts
const warnings = result.issues.filter((i) => i.type === 'warning')
// BROAD_ALLOW, UNRESOLVABLE_FIELD and UNRESOLVABLE_VALUE are the three worth
// showing an author: each one means a rule that will not do what it reads like.
```

Check a role catalogue against your declared vocabulary before deploy:

```ts
const report = access.validateRoles(rolesFromYourConfigFile)
for (const issue of report.issues) {
  console.log(`${issue.type} ${issue.code} ${issue.roleId ?? ''} ${issue.path ?? ''}: ${issue.message}`)
}
if (!report.valid) process.exit(1)
```

Screen a user-supplied regex before it ever reaches a policy:

```ts
import { detectCatastrophicRegex } from '@gentleduck/iam/core/validate'

const check = detectCatastrophicRegex(input)
if (!check.safe) return `Pattern rejected: ${check.reason}`
```

Guard your own store's read path the way the shipped adapters do:

```ts
import { parsePolicyRow } from '@gentleduck/iam/core/validate'

const policy = parsePolicyRow(row)
if (policy === null) {
  // Refuse, do not skip: the dropped policy may have been the one that denies.
  throw new Error(`policy "${row.id}" cannot be read`)
}
```

## 9. What not to do

- Do not assume `engine.can()` validates anything. It does not, and neither do
  `loadPolicies` / `loadRoles` — those apply a row-count cap and nothing else. A
  policy is checked when it is saved, and again when the drizzle, prisma, redis,
  file or http adapter reads it.
- Do not seed `new IamMemoryAdapter({ policies, roles })` with fixtures you have
  not run through `validatePolicy` / `validateRole`. The constructor accepts
  what `savePolicy` refuses, and a suite built on such a fixture certifies
  behaviour the product cannot produce.
- `validateRoles` accepts untyped data. It reports a list that is none, and
  shape-checks each row first and reports a malformed one, as an `INVALID_TYPE`
  issue rather than throwing, then runs the cross-role passes over the
  well-formed remainder.
- Do not name an action or resource `'unknown'`. It validates clean, and the
  engine refuses every request that names it. See §3.7 and §6.1.
- Do not give a policy the id `'__rbac__'`. `validatePolicy` answers
  `RESERVED_ID`, and a stored row under it denies every check. See §6.2.
- Do not spell "global" as `''`. Omit the field. Both `''` and, on an
  assignment, `'*'` are refused.
- Do not rely on a warning to stop a deploy. `valid` ignores warnings by design.
  If `BROAD_ALLOW` or `UNRESOLVABLE_FIELD` should block your pipeline, filter for
  them yourself.
- Do not write a `matches` pattern sourced from request data. It is refused at
  both ends, and before it was, the rule holding it never fired.
- Do not give two rules the same `id`. It is only a warning, but traces and
  explain output become ambiguous.
