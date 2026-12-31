# Compiled engine, explained

Three things covered in full (wildcard buckets, role grants, the
`CompiledTable` shape) with real code and real worked examples, then a
tight recap of the rest of the engine. Diagrams are Mermaid -
render in GitHub or any Mermaid-aware markdown viewer.

Companion docs, not duplicated here: [`engine-rewrite.md`](./engine-rewrite.md)
(design history, the limits on roles, the two scope mechanisms, benchmark
log) and the package [`README.md`](../README.md) (perf tables vs other
libraries).

---

## 1. The whole system, request time

```mermaid
flowchart TD
    A["engine.check(subjectId, action, resource)"] --> B["resolveSubject() + enrichSubjectWithScopedRoles()"]
    B --> C{"policyCombine?"}
    C -->|"'first-applicable'<br/>development only"| D["evaluate(policies, req) — the interpreter alone"]
    C -->|"'and' or 'allow-overrides'"| F["lookup(table, action, resource, req)"]
    F --> G["flatVotes — one cell in the table"]
    F --> H["rbacVote — allow OR rbacDynamic OR rbacWildcard,<br/>for the roles the subject holds"]
    F --> I["residualVotes — evaluatePolicyFast per policy"]
    G --> J["combine per table.policyCombine"]
    H --> J
    I --> J
    J --> K{"mode?"}
    K -->|production| L["boolean"]
    K -->|development| M["evaluate() re-run for reason/policy/rule;<br/>a verdict disagreement throws"]
    M --> N["IDecision (allowed, effect, reason, policy, rule)"]
    D --> N
```

The compiled table produces the verdict in *both* modes. Development
then runs `evaluate()` as well, because the table cannot explain itself:
`CONST_ALLOW`/`CONST_DENY` is one `kind` byte and `allow` is raw bits, so
policy identity is erased at compile time. The interpreter supplies
`reason`/`policy`/`rule`, the table supplies the verdict, and a
disagreement between the two throws. One config has no table:
`policyCombine: 'first-applicable'`, which only development accepts. It
runs on the interpreter alone. Production never runs `evaluate()`.

Everything under `lookup()` is array indexing and Map lookups, plus the
conditions of the rules and grants it finds there. The only place rules are
*matched* against a request is `residualVotes`, which reuses
`evaluatePolicyFast`. That is not the
function `evaluate()` calls: `evaluate()` goes through `evaluatePolicy`,
which walks `policy.rules` in order so it can name the rule that decided.
The wildcard buckets of §4 are `evaluatePolicyFast`'s alone.

## 2. The whole system, compile time

```mermaid
flowchart TD
    R["roles[]"] --> RW{"isWildcardPermission(perm)?<br/>wildcard action or resource"}
    RW -->|yes| FILT["rbacWildcard: the grant, by action pattern,<br/>resource pattern and holding role"]
    RW -->|no| RP{"a scope, or conditions?"}
    RP -->|no| BAKE["allow: a bit for every holding role,<br/>in the row allowRow[a*nR+r] names"]
    RP -->|yes| RDYN["rbacDynamic[a*nR+r]: the grant,<br/>under every holding role"]

    P["policies[]"] --> PC{"isResidualPolicy(policy)?<br/>any wildcard rule, a wildcarded target,<br/>or a stored value the types do not allow"}
    PC -->|no| FLAT["flatPolicies"]
    PC -->|yes| RESID["residualPolicies"]

    FLAT --> CELL{"per rule × (action,resource) cell"}
    CELL -->|conditions, or role-targeted| DYN["kind = DYNAMIC<br/>dynamic[idx] = DynamicPolicyGroup[]"]
    CELL -->|unconditional allow| CA["kind = CONST_ALLOW"]
    CELL -->|unconditional deny| CD["kind = CONST_DENY"]
    CA -. "same cell also gets a deny" .-> DYN

    BAKE --> TABLE["CompiledTable"]
    CA --> TABLE
    RDYN --> TABLE
    FILT --> TABLE
    CD --> TABLE
    DYN --> TABLE
    RESID --> TABLE
```

`kind`/`dynamic`/`allowRow`/`rbacDynamic` are 4 parallel arrays, all
indexed by the same `idx = actionId(a) * nResources + resourceId(r)`.
ABAC owns the first two and RBAC the last two, so a cell only roles
grant keeps `kind = NONE`.
Real code, [`compiled.compile.ts`](../src/core/engine/compiled/compiled.compile.ts).

## 3. File map

```mermaid
graph LR
    subgraph "engine/"
        ENGINE["engine.ts<br/>mode branch, cache, hooks"]
        ELIBS["engine.libs.ts<br/>enrichSubjectWithScopedRoles"]
    end
    subgraph "engine/compiled/"
        COMPILE["compiled.compile.ts<br/>compileTable() — build time"]
        LOOKUP["compiled.lookup.ts<br/>lookup(), flatVotes, rbacVote, residualVotes — request time"]
        PATTERNS["compiled.patterns.ts<br/>PatternMap — finds wildcard role grants"]
        CTYPES["compiled.types.ts<br/>CompiledTable, CellKind, DynamicPolicyGroup, RbacGrant"]
    end
    subgraph "evaluate/"
        EVAL["evaluate.ts<br/>evaluate, evaluatePolicy (trace)<br/>evaluatePolicyFast (no trace)"]
        ELIBS2["evaluate.libs.ts<br/>indexPolicy, combiners, policyApplies"]
        ETYPES["evaluate.types.ts<br/>IPolicyRuleIndex, IIndexedRule"]
    end
    RESOLVE["resolve/resolve.ts<br/>matchesAction, matchesResource(Hierarchical)"]
    RBAC["rbac/<br/>rolesToPolicy — roles → synthetic ABAC policy"]
    COND["conditions/<br/>evalConditionGroup"]

    ENGINE --> ELIBS
    ENGINE -->|"every mode"| LOOKUP
    ENGINE -->|"development only"| EVAL
    LOOKUP --> CTYPES
    LOOKUP --> PATTERNS
    LOOKUP -->|residual policies| EVAL
    LOOKUP -->|ABAC DYNAMIC cells + conditional role grants| COND
    COMPILE --> CTYPES
    COMPILE --> PATTERNS
    COMPILE --> RBAC
    COMPILE --> ELIBS2
    EVAL --> ELIBS2
    EVAL --> RESOLVE
    EVAL --> COND
    ELIBS2 --> ETYPES
    ELIBS2 --> RESOLVE
```

`indexPolicy` and the wildcard buckets of §4 are reached through
`evaluatePolicyFast` only, so in the engine through `lookup()`'s
`residualVotes`. `evaluate()`'s traced path (`evaluatePolicy`) walks
`policy.rules` in order instead, which is what lets it report the rule
that decided.

---

## 4. Deep dive: wildcard buckets

This section is about the rules of a *policy*. A wildcard in a *role's*
permission never gets here: see "Wildcard grants" in §5.

**The problem this replaced.** Before this rewrite, every rule with a
wildcard action or resource (`'*'`, `'foo:*'`, `'foo.*'`) landed in one
flat array, `wildcardAny`, scanned in full on *every* request regardless
of whether any of those rules could possibly match. Cost: `O(W)` where
`W` = every wildcard rule in the policy, paid unconditionally.

**The fix.** `indexPolicy` (`evaluate.libs.ts`) splits wildcard rules
into 3 buckets by *which side is still literal*:

```ts
// evaluate.libs.ts — indexPolicy's routing loop
if (hasWildcardAction && hasWildcardResource) {
  // Neither side is literal - nothing to key on, stays a linear scan.
  wildcardBoth.push(entry)
} else if (hasWildcardResource) {
  // Action is guaranteed all-literal - key on every literal action so a
  // request only finds this entry via its own exact action.
  for (const a of actions) addToBucket(byActionWildcardResource, a, entry)
} else if (hasWildcardAction) {
  // Mirror of the above: resource is guaranteed all-literal here.
  for (const r of resources) addToBucket(byResourceWildcardAction, r, entry)
} else {
  for (const a of actions) {
    // Two-level action -> resource map, not one `${a}\0${r}` key: literal
    // buckets are trusted as exact-key hits and skip the shape re-check, so a
    // NUL inside either side collided two unrelated pairs onto the same key.
    for (const r of resources) addToPairBucket(byActionResource, a, r, entry)
  }
}
```

At request time (`evaluate.ts`, `evaluatePolicyFast`):

```ts
const wildcardBuckets: Evaluate.IIndexedRule[][] = []
const byAction = idx.byActionWildcardResource.get(action)
if (byAction) wildcardBuckets.push(byAction)
const byResource = idx.byResourceWildcardAction.get(resType)
if (byResource) wildcardBuckets.push(byResource)
if (idx.wildcardBoth.length > 0) wildcardBuckets.push(idx.wildcardBoth)
```

New cost: `O(A + R + B)` — `A`/`R` are the sizes of the two targeted
bucket lookups (0 or small, almost always), `B` = `wildcardBoth` (always
paid, since neither side is literal enough to key on). Worst case (every
rule is `wildcardBoth`) degrades back to the old `O(W)` — never worse,
usually far better.

**A literal exact hit never skips `wildcardBoth`.** Combining algorithms
need every rule that could apply — a wildcard rule can independently
match and its effect can outrank a literal match's. Only the two
*targeted* buckets get skipped when their specific key misses; `wildcardBoth`
is always scanned if non-empty.

### Worked example

One policy, 4 rules:

```ts
R1: { actions: ['read'],     resources: ['post'] }        // pure literal
R2: { actions: ['update'],   resources: ['report:*'] }    // resource wildcard
R3: { actions: ['admin:*'],  resources: ['comment'] }      // action wildcard
R4: { actions: ['*'],        resources: ['*'] }            // both wildcard
```

`indexPolicy` produces:

| Structure | Contents |
|---|---|
| `byActionResource` | `'read' → { 'post' → [R1] }` |
| `byActionWildcardResource` | `"update" → [R2]` |
| `byResourceWildcardAction` | `"comment" → [R3]` |
| `wildcardBoth` | `[R4]` |

Three requests, three different bucket paths:

```mermaid
flowchart LR
    subgraph "Request A: read / post"
        A1["literalBuckets: byActionResource.get('read')?.get('post') → [R1]"]
        A2["wildcardBuckets: byActionWildcardResource.get('read') → miss<br/>byResourceWildcardAction.get('post') → miss<br/>wildcardBoth (non-empty) → [R4]"]
        A3["Scanned: R1, R4. R2 and R3 never touched."]
        A1 --> A2 --> A3
    end
```

```mermaid
flowchart LR
    subgraph "Request B: update / report:q3"
        B1["literalBuckets: byActionResource.get('update')?.get('report:q3') → miss (R2 was never keyed here)"]
        B2["wildcardBuckets: byActionWildcardResource.get('update') → [R2]<br/>byResourceWildcardAction.get('report:q3') → miss<br/>wildcardBoth → [R4]"]
        B3["candidateShapeMatches(R2): action 'update' literal-hit, then matchesResource('report:*','report:q3') → prefix 'report:' → startsWith → true"]
        B4["Scanned: R2, R4. R3 never touched."]
        B1 --> B2 --> B3 --> B4
    end
```

```mermaid
flowchart LR
    subgraph "Request C: admin:delete / comment"
        C1["literalBuckets: miss"]
        C2["wildcardBuckets: byActionWildcardResource.get('admin:delete') → miss<br/>byResourceWildcardAction.get('comment') → [R3]<br/>wildcardBoth → [R4]"]
        C3["candidateShapeMatches(R3): matchesAction('admin:*','admin:delete') → prefix 'admin:' → startsWith → true, then resource 'comment'==='comment' → true"]
        C4["Scanned: R3, R4. R2 never touched."]
        C1 --> C2 --> C3 --> C4
    end
```

Old behavior for all 3 requests: scan `[R2, R3, R4]` every time (every
wildcard rule, unconditionally). New behavior: exactly the bucket(s)
whose literal side matches, plus `wildcardBoth`. Request A goes from
scanning 3 wildcard rules to 1 (`R4`); requests B and C each go from 3
to 2.

`matchesAction`/`matchesResource` themselves (`resolve.ts`) are plain
prefix checks. Both call one helper. They differ only in the endings that
make a pattern a wildcard: `':*'` for an action, `':*'` or `'.*'` for a
resource.

```ts
function matchesWithWildcardSuffix(pattern: string, value: string, wildcardSuffixes: readonly string[]): boolean {
  if (pattern === '*') return true
  if (pattern === value) return true
  if (wildcardSuffixes.some((suffix) => pattern.endsWith(suffix))) {
    const prefix = pattern.slice(0, -1) // includes the trailing separator
    return value.startsWith(prefix)
  }
  return false
}

export function matchesAction(pattern: string, action: string): boolean {
  return matchesWithWildcardSuffix(pattern, action, [':*'])
}
```

## 5. Deep dive: role grants

**Goal.** Answer "does a role this subject holds grant this?" by looking
only at the roles they hold, with inheritance already worked out. How many
roles exist must not matter.

Each role permission goes to one of three places when the table is built:

| The permission has | It goes to |
|---|---|
| a literal action and resource, no scope, no conditions | `allow`: one bit for every role that holds it |
| a literal action and resource, with a scope or conditions | `rbacDynamic`: listed under every role that holds it |
| a wildcard action or resource (`*`, `posts:*`, `org.*`) | `rbacWildcard`: filed by its patterns, then listed the same way |

### Who holds a permission

A role holds its own permissions and those of every role it inherits.
`compileTable` numbers the roles (`roleId`) and walks `inherits` once from
each. The result is `holders[i]`: every role that holds role *i*'s
permissions.

```ts
// compiled.compile.ts — holdersOf()
for (const [id, holder] of roleId) {
  const seen = new Set([id])
  let level = [holder]
  for (let depth = 0; level.length > 0 && depth <= MAX_INHERITANCE_DEPTH; depth++) {
    const next: number[] = []
    for (const i of level) {
      holders[i]!.push(holder)
      for (const parent of roles[i]!.inherits ?? []) {
        const p = roleId.get(parent)
        if (p === undefined || seen.has(parent)) continue
        seen.add(parent)
        next.push(p)
      }
    }
    level = next
  }
}
```

The walk goes level by level, so it meets a role by its shortest route. It
therefore stops where the interpreter stops, at `MAX_INHERITANCE_DEPTH` (32
levels), whatever the order of `inherits`. Nobody is checked against a chain
that goes further: `resolveEffectiveRoles` refuses its holder first. A cycle
ends there too. Two roles that share an id never get this far: the pre-pass
refuses the pair (`refuseSharedIds`), so no table is built and every check
denies until one of them is gone.

### Plain grants: `allow`

Roles are bits, and JavaScript's bit operations work on 32 at a time. So a
row of `allow` is as many numbers ("words") as the roles need,
`words = Math.ceil(roles.length / 32)`. Role *r* is bit `r & 31` of word
`r >> 5`.

Only the pairs some role grants outright have a row. `allowRow[idx]` is the
row, or `-1` when there is none. With 10,000 roles, 300 actions and 300
resources, a row for every pair would take 113 MB.

```ts
// compiled.compile.ts
for (const holder of grant.holders) allow[grant.row * words + (holder >> 5)]! |= 1 << (holder & 31)

// compiled.lookup.ts — rbacVote()
const row = table.allowRow[idx]!
if (row !== -1) {
  granted = true
  const { allow, roleId } = table
  const base = row * table.words
  for (let i = 0; i < roles.length; i++) {
    const role = roleId.get(roles[i]!)
    if (role !== undefined && (allow[base + (role >> 5)]! & (1 << (role & 31))) !== 0) return ALLOW
  }
}
```

The loop goes over the roles the subject holds, never over the words, and
it builds no list. A role the table does not know is skipped. A role listed
twice asks the same question twice.

### Worked example

```
viewer (role 0)                  grants read post
editor (role 1) inherits viewer  grants update post
admin  (role 2) inherits editor  grants delete post
```

| Role `i` | `holders[i]` | meaning |
|---|---|---|
| 0 (viewer) | `[0, 1, 2]` | viewer, editor and admin all hold viewer's permissions |
| 1 (editor) | `[1, 2]` | editor and admin hold editor's |
| 2 (admin) | `[2]` | only admin holds admin's |

The table gets one row per pair, one word wide:

| pair | `allowRow` | `allow` | roles that may |
|---|---|---|---|
| read post | 0 | `0b111` | viewer, editor, admin |
| update post | 1 | `0b110` | editor, admin |
| delete post | 2 | `0b100` | admin |

A subject with `roles: ['editor']` asks for `read` on `post`. Editor is role
1: word `1 >> 5 = 0`, bit `1 & 31 = 1`. `allow[0] & 0b010` is not zero, so
the answer is **allowed**. Nothing walked the inheritance; it was already in
the row.

Now take 40 roles where only role 33 grants `read` on `post`. `words` is 2
and the row is `[0, 0b10]`. Role 33 is bit 1 of word 1. Role 1 is also bit 1,
but of word 0, which is empty. Reading the wrong word would hand role 1 the
permissions of role 33. So `compiled.boundary.test.ts` gives 100 roles one
resource each and checks that every role reaches its own and no other, for
every kind of grant.

### Grants with a scope or conditions: `rbacDynamic`

A permission like `{ action: 'update', resource: 'org', scope: 'org-1' }`
depends on the request, not only on who is asking, so one bit cannot answer
it. Its cell keeps the grants in a Map by role id, and a check reads only
the lists of the roles the subject holds:

```ts
// compiled.lookup.ts — heldGrantApplies()
const pass = ++passes
const { roles } = req.subject
let conditional: AccessControl.IConditionGroup[] | undefined
for (let i = 0; i < roles.length; i++) {
  const grants = byRole.get(roles[i]!)
  if (!grants) continue
  for (let k = 0; k < grants.length; k++) {
    const grant = grants[k]!
    if (grant.triedBy === pass) continue
    grant.triedBy = pass
    if (grant.scope !== undefined && !scopeCovers(grant.scope, req.scope, scopeMode)) continue
    if (grant.conditions === undefined) return true
    conditional ??= []
    conditional.push(grant)
  }
}
if (!conditional) return false
for (let i = 0; i < conditional.length; i++) {
  const grant = conditional[i]!
  try {
    if (evalConditionGroup(req, grant.conditions!, IAM_RBAC_CONDITION_DEPTH, caches)) return true
  } catch (err) {
    safeErrorReport(onPolicyError, withIamErrorMeta(err, grant.origin), RBAC_POLICY)
  }
}
return false
```

- **Conditions come last.** They are the slow part, so a held grant without any
  is looked for first. The list of conditions is made only when one is needed.
- **`triedBy`.** A subject can hold the same grant through several roles. The
  grant remembers the last pass that tried it, so its conditions run once per
  check. A `Set` would do the same, but every check would allocate one.
- **The `try` is per grant.** They are separate grants, so one condition that
  cannot be evaluated loses only itself. Role permissions only ever allow, so
  skipping one can never skip a deny.
- **The report names the role.** Each grant keeps `origin`, the role that lists
  the permission and the permission's action and resource. An `IamError` is
  reported as a copy with those in `meta.roleId` and `meta.permission`, its code
  kept and the original on `cause`. The interpreter reads the same from a mark
  `rolesToPolicy` leaves on each rule. Before 6.1.0 the report said `__rbac__`
  and nothing else.
- **`IAM_RBAC_CONDITION_DEPTH`, not 0.** `rolesToPolicy` nests the same
  conditions one level down for the interpreter. Starting at 0 would give the
  table one more level of nesting than development allows.

Two roles that grant the same cell in different orgs, and one that inherits
both:

| role | grants listed under it at `update`/`org` |
|---|---|
| `org1-admin` | the `org-1` one |
| `org2-admin` | the `org-2` one |
| `lead`, inherits both | both, the same two objects |

A subject holding `org1-admin` reads one list with one grant in it, however
many other orgs there are.

### Wildcard grants: `rbacWildcard`

A permission on `*`, `posts:*` or `org.*` belongs to no single cell. It is
filed by its action pattern, then its resource pattern, then by role as
above. Both lookups go through a `PatternMap` (`compiled.patterns.ts`).

A value can match a pattern in three ways: the pattern is `*`, it is the
value itself, or it is a prefix of it. So there are few places to look. For
the resource `billing.invoice`, with prefix patterns of two different
lengths in use:

| place | looks for |
|---|---|
| 0 | `*` |
| 1 | `billing.invoice` |
| 2 | `billing.*`, because some pattern has a prefix of 8 characters |
| 3 | nothing: some pattern has a prefix of 4, but `bill` does not end in `.` or `:` |

The number of places depends on how many different prefix *lengths* there
are, not on how many patterns. A thousand tenants with a pattern each, all
the same length, are one place.

A request whose action or resource type is not a string cannot be compared
with a prefix. If there is a prefix to compare it with, the check throws
`IAM_VALIDATION_FAILED` before it tries any wildcard grant, and so denies.

### How many roles

As many as you like: a check costs the same with 10,000 roles defined as
with 14. What it does depend on is how many roles the *subject* holds. Two
limits remain, and neither has to do with the table:

- **`maxRoles`**, 10,000 unless you set it. An adapter that returns more
  makes the load fail with `IAM_ENGINE_ROW_CAP_EXCEEDED`, and every check is
  denied until you raise it.
- **The HTTP adapter** refuses a response over 4 MiB, which a large role
  list can reach.

The two separate scope mechanisms (scoped role assignments, and a scope on a
permission) are explained in
[`engine-rewrite.md`](./engine-rewrite.md#known-limits-roles-and-scope), not
repeated here.

## 6. Deep dive: `CompiledTable`, field by field

```ts
export interface CompiledTable {
  readonly nResources: number
  readonly actionId: ReadonlyMap<string, number>
  readonly resourceId: ReadonlyMap<string, number>
  readonly roleId: ReadonlyMap<string, number>
  readonly policyCombine: AccessControl.PolicyCombine
  readonly scopeMode: 'flat' | 'hierarchical'  // IConfig.scopeMode, baked in for RbacGrant.scope matching
  readonly kind: Uint8Array           // CellKind per cell
  readonly allowRow: Int32Array       // the cell's row of `allow`, or -1 when no role grants it outright
  readonly allow: Uint32Array         // RBAC grants: `words` numbers per row, one bit per role
  readonly words: number              // Math.ceil(roles / 32)
  readonly dynamic: (readonly DynamicPolicyGroup[] | undefined)[]
  readonly rbacDynamic: (RbacGrantsByRole | undefined)[]  // scoped/conditional role grants per cell, by role id
  readonly rbacWildcard: PatternMap<ReadonlyMap<string, RbacGrantsByRole>>  // by action, then resource pattern
  readonly rbacWildcardResources: PatternMap<string>  // every resource pattern in `rbacWildcard`
  readonly residualPolicies: readonly AccessControl.IPolicy[]  // ABAC's wildcard policies
}
```

`kind`/`allowRow`/`dynamic`/`rbacDynamic` are 4 parallel arrays, all keyed by
`idx = actionId.get(action)! * nResources + resourceId.get(resource)!`.
`allow` is not: it has rows only for the cells `allowRow` points at.

The table is never changed after it is built, except for
`RbacGrant.triedBy`. An invalidation replaces it whole, so a check that has
started keeps reading one consistent model.

This is real, captured output — one role (`editor`, permission
`update`/`post`), one ABAC policy (`ownership`: allow `read`/`post` when
`subject.id === resource.attributes.ownerId`):

```
{
  nResources: 1,
  actionId: Map(2) { 'update' => 0, 'read' => 1 },
  resourceId: Map(1) { 'post' => 0 },
  roleId: Map(1) { 'editor' => 0 },
  policyCombine: 'and',
  scopeMode: 'flat',
  kind: Uint8Array(2) [ 0, 3 ],
  allowRow: Int32Array(2) [ 0, -1 ],
  allow: Uint32Array(1) [ 1 ],
  words: 1,
  dynamic: [ <1 empty item>, [ { rules: [Array], policy: [Object], targetRoles: undefined } ] ],
  rbacDynamic: [ <2 empty items> ],
  rbacWildcard: PatternMap {},           // nothing filed
  rbacWildcardResources: PatternMap {},  // nothing filed
  residualPolicies: []
}
```

Reading it cell by cell — `nResources = 1`, so `idx = action * 1 + 0 = action`:

| `idx` | action, resource | `kind` | `allowRow` | `dynamic` | why |
|---|---|---|---|---|---|
| 0 | update, post | 0 (`NONE`) | 0, so `allow[0] = 0b1` (bit 0 = editor) | `<empty>` | No ABAC policy has a rule for `update`/`post`, so none votes. The answer comes from the cell's row of `allow`: editor is granted it outright. |
| 1 | read, post | 3 (`DYNAMIC`) | -1, no row | one group: `ownership` and its rule | The rule has a condition, so the cell cannot be a fixed answer, and `flatVotes` runs the group per request. No role grants `read`/`post`, so RBAC has nothing to say here. |

`rbacDynamic` and `rbacWildcard` are empty because editor's permission is a
plain one: literal, with no scope and no conditions. §5 has examples of the
other two. `residualPolicies: []` (no wildcard policies in this example).

`CellKind` itself, for reference (`compiled.types.ts`):

```ts
export enum CellKind {
  NONE = 0,
  CONST_DENY = 1,
  CONST_ALLOW = 2,
  DYNAMIC = 3,
}
```

---

## 7. Everything else, recap

**Residual vs. flat.** A policy is *residual* (evaluated per-request via
`evaluatePolicyFast`, never compiled to fixed cells) only if it has a
wildcard rule, a *wildcarded* `targets.actions`/`targets.resources`
value, or something the table must not answer itself: an `algorithm` that
is not a key of `combiners`, a rule `effect` that is neither allow nor
deny, or a `priority` that is not a finite number under an algorithm that
ranks by it (`isResidualPolicy`, `compiled.compile.ts`). The algorithm
check is the load-bearing one: cell kind is decided from `rule.effect` alone, so a
deny-carrying policy with an unrecognised algorithm would compile to
`CONST_ALLOW` and grant, while the interpreter throws and denies. Residual
keeps it on `evaluatePolicyFast`, which rejects it the same way. A
**literal** target restriction compiles in instead — resolved once at
compile time, since it depends only on the (action, resource)
pair, which is already the cell's own key. A flat policy's targets hold
no wildcard, so `compileTable` reads each list as a set, once a policy,
and files each distinct action and resource of a rule once. Before 6.1.0
it ran `policyTargetsActionResource` (`evaluate.libs.ts`) against the
whole lists for every pair, which took seconds for long ones, and a rule
that repeated a name was filed, and evaluated, once per repeat. A role-only target
(`targets.roles`) also compiles in — it can't be resolved at compile
time (depends on the request's subject), so it rides along as
`targetRoles` on `DynamicPolicyGroup` instead, gating the vote the same
way `policyApplies()` does in the interpreter: missing the role means
"not a voter," not "deny."

**Conflict resolution is entirely the combining algorithms.** Nothing
else picks a winner between competing rules. `deny-overrides`/
`allow-overrides`/`first-match`/`highest-priority` decide *within* one
policy (`combiners`, `evaluate.libs.ts`); `table.policyCombine` decides *across*
policies, at the end of `lookup()`. Every policy votes once and the roles vote
once: allow, deny, or undecided. Only *which* votes were cast matters, so they
are bits of one number and no list is built. Undecided then counts as
`defaultEffect`, and so does no vote at all. `'allow-overrides'` needs one
allow, anything else needs no deny. Only two of the three values ever reach
it: `'first-applicable'` gets no table at all (`_getCompiledTable()` returns
`null` for it), because `lookup()` would silently answer it as `'and'`.

**RBAC is one vote, not three.** `rbacVote` (`compiled.lookup.ts`) looks in
`allow` first, then `rbacDynamic`, then `rbacWildcard`, and stops at the
first grant that applies. The three are never separate voters: under `'and'`
a miss in one would veto a hit in another. When nothing applies, the vote
depends on whether *any* role grants this action and resource, held by this
subject or not. If one does, the vote is undecided, so `defaultEffect`. If none
does, RBAC does not vote: not "no", just "not applicable", the same distinction
`evaluatePolicy`'s NotApplicable makes in the interpreter. `rbacVote` learns
this on the way, because a row, a Map at the cell, or a matching pattern
exists only when some role grants the pair.

**Speed, honestly.** `engine.can()` in `mode: 'production'` measures ~2.2M
checks/sec full-stack (adapter + hooks + compiled table), ~37x behind CASL's
~82M. CASL is a narrower tool (one flat rule set, sync, no persistence
layer); duck-iam runs a policy engine, RBAC inheritance, an adapter/cache
layer, and hooks inside that same call, and it's `async`. Neither number is
the bottleneck in a real deployment (~0.45µs per check vs. the
network/DB/serialization around it), and throughput doesn't degrade with
the number of roles: `lookup()` reads only the grants of the roles the
subject holds. What actually constrains scale is catalog *shape*: very wide
action×resource grids, which take memory, and policies with wildcards, which
are evaluated on every request. Full numbers:
[`README.md` § Performance](../README.md#performance).
