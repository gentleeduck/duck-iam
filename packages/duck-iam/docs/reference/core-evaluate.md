# Core: the evaluator and the condition language

`src/core/evaluate` decides whether one request is allowed by one policy set;
`src/core/conditions` decides whether one condition tree holds against one
request. Between them they are the whole ABAC decision path — the compiled table
and its role grants are optimisations layered over these two modules, and both
call back into them for anything they could not bake in. This document covers
the two interpreters, rule and target matching, the complete operator table, the
operand-type guard, and the fail-closed contract that decides what happens when
a condition cannot be answered at all.

Companion docs, not duplicated here: [`core-engine.md`](./core-engine.md) for
engine lifecycle, caching, hooks and modes, and
[`../compiled-engine-explained.md`](../compiled-engine-explained.md) for how a
conditional rule becomes a `DYNAMIC` cell, how the wildcard buckets are laid
out, and how role grants are stored.

---

## 1. Two interpreters, one contract

There are three evaluator entry points.

| Function | Returns | Scope | Used by |
|---|---|---|---|
| `evaluatePolicy` | `AccessControl.IDecision` | one policy | `evaluate`, and the fast path's own delegation |
| `evaluate` | `AccessControl.IDecision` | policy set | `IamEngine` in `mode: 'development'` |
| `evaluatePolicyFast` | `boolean \| null` | one policy | `lookup()` for residual policies |

`evaluatePolicy` (`src/core/evaluate/evaluate.ts`) walks `policy.rules`
linearly, collects every rule that applies, hands the matches to the policy's
combining algorithm, and returns a decision carrying the winning rule, a reason
string, a duration and a timestamp. It is the reference implementation. Nothing
about it is indexed or memoized.

`evaluatePolicyFast` (`evaluate.ts`) answers the same question against a
memoized per-policy rule index and returns a bare tri-state: `true` allow,
`false` deny, `null` NotApplicable. It builds no decision and no reason string,
and never calls `performance.now()`.

Both exist because they answer different questions. The interpreter has to be
able to say *which rule* decided and *why*, because development mode's
`IDecision` and the explain API are built on that. The fast path only has to
produce a vote, and dropping the trace is what makes it cheap enough to run per
request in production. The invariant that matters is that they never disagree:

> For every `(policy, request, defaultEffect)`, `evaluatePolicyFast` returns
> `null` exactly when `evaluatePolicy(...).applicable === false`, and otherwise
> returns `evaluatePolicy(...).allowed`.

`oracle.test.ts` exercises that invariant across 6000 generated policy sets (3
`combine`s × 2 `defaultEffect`s × 1000 iterations). It combines the votes of
`evaluatePolicyFast` by hand and asserts that `evaluate(...).allowed` and the
compiled table both give the same answer. The file's own docblock is explicit
that roughly half those iterations prove less than they look (see §7 — a
throwable policy is handed straight back to the interpreter, so the oracle
compares the interpreter with itself); the run asserts a floor of 300 iterations
in which no policy delegated. The delegation itself is pinned separately by
`fast-path-throwable-delegation.test.ts`.

### Public names carry a fail-open gate

The raw three are internal. `src/core/evaluate/evaluate.public.ts` wraps each one
with `asTheEngine` (`evaluate.public.ts`) and exports it under an `iam` prefix:

```ts
function asTheEngine(
  request: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect,
  allowFailOpen: boolean,
): IamRequest.IAccessRequest | undefined {
  assertFailOpenOptIn(defaultEffect, allowFailOpen)
  assertReadableRequest(request)
  if (iamIsReservedRefusal(request.action) || iamIsReservedRefusal(request.resource.type)) return undefined
  return ensureEnvNow(request)
}
```

`undefined` is the reserved refusal token, which the wrappers deny with the
engine's own decision (`failure: 'input'`; `iamEvaluatePolicyFast` answers
`false`). Each policy then goes through `assertPolicyAsTheEngine`
(`evaluate.libs.ts`): the readability check and the well-formed-text check the
engine's load runs. The rules are walked for text again only when the `rules` array
holds other rules than at the last call, so a call costs one comparison per rule.
`public-evaluator-input-parity.test.ts` pins the token, the text and the clock
against the engine.

`assertFailOpenOptIn` (`evaluate.libs.ts`) is the one gate the engine's constructor,
these three and `explainEvaluation` ask. Only the boolean `true` opts in; `undefined`
or `null` is `false`. An `allowFailOpen` that is no boolean, or a `defaultEffect` that
is neither `'allow'` nor `'deny'`, throws `IAM_ENGINE_INVALID_CONFIG`. Before 6.1.0
the gate took any truthy value, so the text `'false'` turned on the widest allow, and
`explainEvaluation` had no gate.

`assertReadableRequest` (`evaluate.libs.ts`) is the engine's own check: it throws
`IAM_VALIDATION_FAILED` for a request that holds something else than text where text
belongs, such as the list a catch-all route gives for `resource.id`
([`core-engine.md`](./core-engine.md) §5.1). It also refuses a `subject` that is
missing, and a `subject`, a `resource.attributes`, an `environment` or, for a subject
the engine did not load, a `subject.attributes` that is a promise, a `Map`, a `Set`,
a list, text or a function (`bagProblem`): a condition reads such a bag by key and
found nothing, so a deny on it was skipped. `assertOwnRequest` asks it of the
subject, so `authorize()` refuses one before it gives a subject with no roles an
empty list, which turned such a value into an object. A promise is told by
`instanceof Promise` or a `then` method anywhere up the prototype chain, as a class
that defines `then()` has; no getter is read, since a server gate has already read
an answer's `then` once. `explainEvaluation` runs it too.

The exported names are `iamEvaluate`, `iamEvaluatePolicy` and
`iamEvaluatePolicyFast`. All three are gated, and
`fail-open-optin-parity.test.ts` pins them together with `explainEvaluation` and
the engine. The first version of this
file gated only the multi-policy entry points while `evaluate/index.ts` still
re-exported the raw single-policy pair, so `iamEvaluatePolicy(policy, req,
'allow')` off the package root answered `allowed: true` with no opt-in. A
half-gated boundary is what made the "only route to the evaluator" claim false
the first time; do not add an export without the gate.

Internal callers import from `./evaluate` directly, so the gate is off the
per-request hot path.

---

## 2. Applicability: three outcomes, not two

Every policy contributes one of three things to a decision, and conflating the
last two is the single most common way to get this subsystem wrong.

| Outcome | Interpreter | Fast path | Cross-policy meaning |
|---|---|---|---|
| **Applicable, decided** | `IDecision` with `rule` set | `true` / `false` | a real vote |
| **Applicable, defaulted** | `IDecision`, `rule` undefined, `applicable` not `false` | `true`/`false` from `defaultEffect`, `voteSource.fromDefault = true` | a real vote — the policy considered the request and its rules all said no |
| **NotApplicable** | `applicable: false` | `null` | skipped entirely |

`evaluatePolicy` produces NotApplicable in exactly two places:

1. `policyApplies(policy, request)` is false — a `targets` dimension did not
   match (`evaluate.ts`).
2. No rule of the policy shape-matches the request's action/resource at all
   (`evaluate.ts`). A policy about `update` has nothing to say about `read`,
   even when its `targets` were silent.

After both, a policy whose `targets` cannot be read (`targetsProblem`,
`evaluate.libs.ts`: a key other than `actions`, `resources` and `roles`, `null`
for one of them, or a prototype that holds anything but a constructor, as a
`Map`'s or a class's with a getter or a method does) throws `IAM_EVALUATE_POLICY_TARGETS_UNREADABLE`, which the
combine reads as Indeterminate. Up to 6.0.0 such targets were read as none, so a
misspelled `role` applied the policy to everyone. They are not refused at load,
where one stored row would fail every check: the table compiles such a policy
apart (`isResidualPolicy`), the fast path hands it to `evaluatePolicy`, and
`explain()` names the cause (`policyRefusal`). An instance of a class with fields
alone, whose prototypes hold only their constructors, is read as a plain object,
as a custom adapter over an ORM gives one. A method could read a list from a
private field no check sees, so a class with one is refused.

Note that a NotApplicable decision still carries `allowed: defaultEffect ===
'allow'`. That field is meaningless for a NotApplicable policy — the combiner
must read `applicable` first. `iamEvaluatePolicy` returning `{ allowed: true,
applicable: false }` for a fail-open default is precisely the shape the opt-in
gate above exists to make loud.

The fast path tracks the same distinction with a `hasCandidate` flag, seeded
from `literalBuckets.length > 0` (a literal bucket is an exact-key hit, so its
existence is itself a shape match) and set inside the wildcard loops when
`candidateShapeMatches` passes. `hasCandidate === false` returns `null`.

---

## 3. Rule matching

### Shape first, conditions second

```ts
// evaluate.libs.ts
export function ruleTargetsMatch(rule: AccessControl.IRule, req: IamRequest.IAccessRequest): boolean {
  const actionMatch = rule.actions.some((a) => matchesAction(a, req.action))
  if (!actionMatch) return false
  return rule.resources.some((r) => matchesResource(r, req.resource.type))
}
```

`ruleApplies` (`evaluate.libs.ts`) is `ruleTargetsMatch` AND
`evalConditionGroup`. Keeping the two separate is what lets the evaluator tell
*"this rule has nothing to do with the request"* from *"the rule considered it
and its condition said no"*, which §2 needs.

A rule's `actions` and `resources` are OR-lists: any alternative matching is
enough. A rule may mix literal and wildcard alternatives in one list
(`actions: ['read', 'admin:*']`) and both alternatives stay live —
`indexPolicy` buckets such a rule by its wildcard side, and
`candidateShapeMatches` (`evaluate.ts`) re-checks every alternative rather
than trusting the bucket.

### Wildcard semantics

The three matchers live in `src/core/resolve/resolve.ts` and are plain prefix
tests, not globs.

| Pattern | Function | Matches | Does **not** match |
|---|---|---|---|
| `'*'` | all three | anything | — |
| `'posts:*'` (action) | `matchesAction` (`resolve.ts`) | `posts:read`, `posts:a:b` | `comments:read`, `posts` |
| `'org:*'` (resource) | `matchesResource` (`resolve.ts`) | `org:project`, `org:project:doc` | `team:project`, `org` |
| `'dashboard.*'` (resource) | `matchesResource` | `dashboard.users`, `dashboard.users.settings` | `reports.summary`, bare `dashboard` |
| `'dashboard'` (bare literal) | either | `dashboard` only | `dashboard.users`, `dashboard:x` |

Three consequences worth internalising:

- **A bare literal never parent-matches.** `resources: ['dashboard']` does not
  cover `dashboard.users`. Recursive grants must be written `dashboard.*`
  explicitly. Symmetrically, `dashboard.*` does not cover bare `dashboard`.
- **The separator comes from the pattern.** `matchesResource` slices off only
  the trailing `*`, keeping the separator, so a `:`-pattern only matches
  `:`-style resources and a `.`-pattern only `.`-style. It is the *pattern* that
  decides, never the request: `'posts:*'` covers `posts:comment.reply`, because
  that type starts with `posts:`. A separator further along the type is data,
  not a mode switch.
- **Actions have no `.` form.** `matchesAction` recognises `':*'` only. An
  action pattern `foo.*` is treated as a literal string containing a dot and
  matches nothing but itself — but note `isExpansivePattern` in
  `indexPolicy` keys on `p.includes('*')`, so such a rule is still routed into
  a wildcard bucket, where it correctly matches nothing.

### Policy targets

`policy.targets` is a pre-filter over the whole policy, checked before any rule.

```ts
// evaluate.libs.ts — the action/resource half, request-independent
export function policyTargetsActionResource(policy, action, resource): boolean {
  const targets = policy.targets
  if (!targets) return true
  if (targets.actions?.length && !targets.actions.some((a) => matchesAction(a, action))) return false
  if (targets.resources?.length && !targets.resources.some((r) => matchesResource(r, resource))) return false
  return true
}
```

`policyApplies` (`evaluate.libs.ts`) is that plus the roles dimension.
Details that bite:

- **An empty array is "unconstrained", not "matches nothing".** The guard is
  `targets.actions?.length &&`, so `targets: { actions: [] }` applies to
  everything.
- **Dimensions AND together**; alternatives within a dimension OR.
- **`targets.roles` reads `request.subject.roles` defensively**: one that is left
  out is treated as the empty list, so the policy is NotApplicable rather than
  throwing. Anything else that is no list never gets here: the engine and the public
  evaluators refuse such a request first.
- **A role id here is matched by equality against nothing but the request.**
  There is no catalogue lookup: an entry naming a role no stored row defines
  matches only a subject assigned that very id, so a policy that targets nothing
  else is skipped for everyone else. A typo is enough, and for a deny policy the result is a deny that silently never fires —
  the one failure this module otherwise refuses to be quiet about. Because
  emptying `targets.roles` would *widen* the policy to every subject (see the
  empty-array rule above) rather than narrow it to none, there is nothing to
  sweep and nothing to fix at evaluation time; the engine reports the entry
  instead, once per pair, through `onPolicyError`. See
  `core-engine.md` §8.
- **Target resources are matched with `matchesResource`, never the hierarchical
  variant.** Both recognise `.*`, so `targets: { resources: ['dashboard.*'] }`
  works; a bare `dashboard` target still does not cover `dashboard.users`.
- The split between `policyTargetsActionResource` and `policyApplies` exists
  because `compileTable` can resolve the action/resource half at compile time
  (it depends only on the cell's own key) while the role half needs the request.
  `compileTable` reads the same half from sets of the literal targets, since a
  flat policy holds no wildcard there.

### Precedence between allow and deny

Nothing outside the combining algorithms picks a winner. There is no implicit
"deny wins" anywhere in this module.

**Within one policy** — `combiners` (`evaluate.libs.ts`), keyed by
`policy.algorithm`:

| Algorithm | Rule |
|---|---|
| `deny-overrides` | any matched deny wins; else the first matched allow; else `defaultEffect` |
| `allow-overrides` | any matched allow wins; else the first matched deny; else `defaultEffect` |
| `first-match` | highest `priority` among matched rules wins, ties to source order |
| `highest-priority` | identical ranking to `first-match`; only the reported `reason` differs |

`first-match` and `highest-priority` are one algorithm with two labels — they
share `topByPriority` (`evaluate.libs.ts`) rather than two copies that could
drift, and `algorithm-alias-precompute.test.ts` agrees them across 3000
generated rule sets in both engines. The names are kept because the `reason`
string is what an operator reads in an audit log.

Ties fall to source order via a strict `>` in `topByPriority`. Source order is
`policy.rules` order, which for a stored policy is the adapter's row order —
both engines agree on the answer for any given order, but the order itself is
the adapter's to guarantee.

`rulePriority` (`evaluate.libs.ts`) refuses a priority that is not a finite
number instead of ranking it:

```ts
export function rulePriority(rule: { readonly priority: number }): number {
  if (!Number.isFinite(rule.priority)) {
    throwIamError('IAM_EVALUATE_RULE_PRIORITY_INVALID', { priority: rule.priority })
  }
  return rule.priority
}
```

Ranking it as `0` was the first fix and it was wrong the same way abstaining was
wrong for `rule.effect`: `0` is a real rank, the lowest meaningful one, so a
`deny` carrying `NaN`, `null` or no priority at all lost to any allow with a
positive priority and the deny disappeared. `-Infinity` loses the same way. The
write path refuses the row (`INVALID_TYPE`), and so do the shipped adapters'
reads, so anything reaching here came from a memory adapter seed, a custom
adapter or a direct `iamEvaluate` call.

Both evaluators refuse it at **policy** level, after the two NotApplicable tests
they already share (`policyApplies`, then `policy.rules.some(ruleTargetsMatch)`),
so they refuse exactly the same requests. Throwing at ranking time instead
poisons a different set of requests in each, which the 6000-catalog differential
reports as 44 disagreements. `isResidualPolicy` keeps such a policy out of the
flat table, whose cells never read `priority` and would otherwise answer where
the ranked algorithms refuse. `deny-overrides` and `allow-overrides` never call
`rulePriority`, so a bad priority on one of those changes nothing.

**Across policies** — `combine`, one of `'and'`, `'allow-overrides'`,
`'first-applicable'` (`VALID_POLICY_COMBINES`, `evaluate.libs.ts`):

| `combine` | Rule |
|---|---|
| `'and'` (default) | every applicable policy must allow; the first deny short-circuits |
| `'allow-overrides'` | the first applicable policy that allows wins; else deny if any applicable policy denied; else `defaultEffect` |
| `'first-applicable'` | the first policy that is not NotApplicable wins, whatever it said |

`evaluate` branches on the first two and treats anything else as
`first-applicable`, which is the most permissive of the three — which is why an
unrecognised value has to be rejected at engine construction rather than
silently dropping deny-overrides semantics. TypeScript refuses one; a
config-driven or plain-JS caller does not.

`first-applicable` tests `applicable === false` and nothing else
(`evaluate.ts`). It used to gate on `decision.rule !== undefined` — "the
first policy that names a rule" — which dropped two real votes: an applicable
policy whose rules all evaluated false (no rule, but a real `defaultEffect`
vote) and the Indeterminate deny synthesized by `safeEval` (also rule-less). A
padded request header was therefore enough to disable the first deny policy in
the list.

`first-applicable` is also the only combine whose verdict depends on the order
of the policy list, and the engine controls one thing about that order: the
synthetic `__rbac__` policy `rolesToPolicy` generates. `loadAllPolicies` used to
hand it over first, so it pre-empted every policy the operator wrote. It is
applicable to any action/resource pair *any* role grants, including one this
subject does not hold, so it decided both ways it should not have: a role holder
got the allow and never reached the ABAC deny beside it, and a non-holder got
the RBAC policy's `defaultEffect` deny and never reached the ABAC allow.
`firstApplicableOrder` (`evaluate.libs.ts`) moves it to the end, and both
`evaluate` and `explain`'s `decideFinal` call it so the trace cannot name a
different policy than the decision. The remaining order is the stored policies'
own, which is the adapter's row order — the same guarantee rule order carries.
The memory, file and Redis adapters list policies in the order they were saved,
a policy saved again keeping its place (file and Redis since 6.1.0: before, a
whole-number id such as `2024` listed first); the SQL adapters order nothing.

The compiled table implements `'and'` and `'allow-overrides'` only; anything else
would be answered as `'and'`. So the engine constructor refuses `first-applicable`
in production, and in development the interpreter answers it alone.

---

## 4. The rule index and the fast path's decision order

`indexPolicy` (`evaluate.libs.ts`) builds a
`Evaluate.IPolicyRuleIndex` once per rules array and memoizes it in a `WeakMap`,
read again when the array's length or the algorithm changes. The public wrappers
also drop it when the array holds other rules than at their last call
(`assertPolicyAsTheEngine`), so a rule replaced by index, a splice that keeps the
length or a reorder is seen; a rule object edited in place is not. The engine
indexes copies of the rules it loaded, so it never meets either. `iamIndexPolicy`
hands out a new index (`buildPolicyIndex`), never the cached one, so a caller who
changes it cannot change what the fast path answers.
The bucket layout, the `O(A + R + B)` cost argument and a worked example are in
[`../compiled-engine-explained.md`](../compiled-engine-explained.md#4-deep-dive-wildcard-buckets)
and are not repeated here. What matters at this level:

- **The memo is keyed on `policy.rules`, not on the policy object**, with
  `length` and `algorithm` recorded alongside so an append or an algorithm
  change also invalidates. `readonly rules` is a compile-time annotation only;
  keying on the policy served a stale index for the object's whole lifetime, and
  the divergence was always prod-allows/dev-denies.
- **The literal bucket map is two levels deep** (`addToPairBucket`,
  `evaluate.libs.ts`), not one map keyed `` `${a}\0${r}` ``. Literal hits
  skip `candidateShapeMatches` entirely, so a non-injective key was enough to
  fire a rule for an unrelated request: action `read\0post` / resource `x`
  collided with action `read` / resource `post\0x`, in production only.
- **`precomputed`** is an `action → resource → boolean` map filled only when the
  policy has no wildcard rule at all, its algorithm is one of the four, and
  every rule in that exact bucket is unconditional. It is the O(1) answer.
- **`mayThrow`** is the delegation flag; see §7.

`evaluatePolicyFast` checks, in order:

```mermaid
flowchart TD
  A["reset voteSource.fromDefault = false"] --> B{"policy.targets match?"}
  B -->|no| N1["return null"]
  B -->|yes| C{"isAlgorithm(policy.algorithm)?"}
  C -->|no| C2{"any rule shape-matches?"}
  C2 -->|no| N2["return null"]
  C2 -->|yes| TH["throw IAM_EVALUATE_ALGORITHM_UNKNOWN"]
  C -->|yes| P{"ranking algorithm and a non-finite priority?"}
  P -->|"yes, and no rule shape-matches"| N4["return null"]
  P -->|"yes, and one does"| TP["throw IAM_EVALUATE_RULE_PRIORITY_INVALID"]
  P -->|no| D["idx = indexPolicy(policy)"]
  D --> E{"idx.mayThrow?"}
  E -->|yes| F["evaluatePolicy(...) — interpreter decides"]
  E -->|no| G{"precomputed hit?"}
  G -->|yes| H["return the baked boolean"]
  G -->|no| I["scan literal buckets, then wildcard buckets"]
  I --> J{"hasCandidate?"}
  J -->|no| N3["return null"]
  J -->|yes| K["voteSource.fromDefault = true; return defaultEffect === 'allow'"]
```

Under `allow-overrides` the scan goes on after an allow. Reading a field can throw
in any condition left, for a value the request object inherits (see `readField`),
and the index cannot know which. The interpreter then makes the policy
Indeterminate, so the fast path has to meet that throw too. Under
`deny-overrides` it stops at the first deny, which is safe: a policy that holds a
deny denies when it is Indeterminate as well.

The unknown-algorithm guard (`evaluate.ts`) mirrors the interpreter's
NotApplicable test before throwing, because the interpreter only reaches
`combiners[policy.algorithm]` for a policy that is applicable at all. Without
the guard the final ranked scan silently ran as `first-match`, so one
mistyped column granted in production and denied in development.

`isAlgorithm` (`evaluate.libs.ts`) is the one test every path asks: text, and an
own key of `combiners`. Text matters. As a property name the list
`['deny-overrides']` reads as `deny-overrides`, so a lookup alone finds it, while
each comparison with a name says it is some other algorithm. `isOperator`
(`conditions.libs.ts`) is the same test for `ops`.

Both effect tests in every branch are positive (`=== 'deny'` **and**
`=== 'allow'`), never an `!== 'deny'` else-branch. `IRule.effect` is typed
`'allow' | 'deny'`, but a seeded row or a custom adapter's can carry any string,
and an else-branch read every one of them as an allow — a policy whose only rule was
`effect: 'DENY'` answered allow.

Voting for neither side was the first fix, and it was only half right. It is
fail-closed for a policy whose *only* rule carries the bad effect, which is the
shape that was tested: nothing matches, so `defaultEffect` answers. Give that
deny a sibling allow in the same policy and it inverts — the allow is the only
vote left, and `deny-overrides` returns it. Measured, one policy with an
unconditional allow and a second rule spelled `'DENY'`: `can()` → **true**,
against `false` for `'deny'`. The compiled table did the same, by a different
route: the flat model reads a non-allow effect as a deny, so the cell became
DYNAMIC, and the DYNAMIC cell asks the combiners, which read it as neither.

This is the same rule as a condition that cannot be answered: `false` is not
fail-closed, it is fail-closed for an allow and fail-open for a deny. An
unrecognised effect is therefore **Indeterminate**, not an abstention. Three
places implement that: `evaluatePolicy` throws
`IAM_EVALUATE_RULE_EFFECT_UNKNOWN` (`{ policyId, ruleId, effect }`) when such a
rule matches; `indexPolicy` sets
`mayThrow`, which is what sends the policy from the fast path to the
interpreter to be refused; and `isResidualPolicy` keeps it out of the compiled
table. `policyHasDenyRule` counts anything that is not `'allow'`, so the
Indeterminate that results denies rather than casting `defaultEffect`
(`unknown-effect-fail-closed.test.ts`).

---

## 5. Conditions: the group grammar

A rule's `conditions` is an `AccessControl.IConditionGroup`: exactly one of
`all` (AND), `any` (OR), `none` (NOR), each holding an array of leaf
`ICondition`s or nested groups.

```ts
// conditions.ts
export function evalConditionGroup(req, group, depth = 0, caches?): boolean {
  if (depth >= MAX_CONDITION_DEPTH) throwIamError('IAM_CONDITION_GROUP_INVALID', { reason: 'depth', ... })
  if (group === null || typeof group !== 'object') throwIamError('IAM_CONDITION_GROUP_INVALID', { reason: 'unknown-keys', ... })
  const key = groupKeyOf(group) // 'all' | 'any' | 'none', '' for none of them, null for keys the validator refuses
  if (key === null) refuseGroupKeys(group) // reason 'several-keys' or 'unknown-keys'
  // Each list is read by index, and stops at the item that settles the group. evalItem refuses an item that is
  // not an object (null, undefined, a hole, a primitive) with reason 'unknown-keys' before it asks isCondition.
  if (key === 'all')  { for (const i of assertItems(group.all, 'all'))   if (!evalItem(req, i, depth + 1, caches)) return false; return true }
  if (key === 'any')  { for (const i of assertItems(group.any, 'any'))   if (evalItem(req, i, depth + 1, caches))  return true;  return false }
  if (key === 'none') { for (const i of assertItems(group.none, 'none')) if (evalItem(req, i, depth + 1, caches))  return false; return true }
  if (Object.keys(group).length === 0) return true
  throwIamError('IAM_CONDITION_GROUP_INVALID', { reason: 'unknown-keys', ... })
}
```

Behaviours that follow from that shape:

- **A group has one key and nothing else, as the validator says.**
  `groupKeyOf` (`conditions.libs.ts`) counts keys the way
  `validateConditionGroup` does: a group key through `definesKey` (`in`, and not
  `undefined`), and any other key only when it is the group's own, enumerable and
  not `undefined`. A group whose group keys all hold `undefined` is read by the
  first of them, so its missing list throws `IAM_CONDITION_ITEMS_NOT_ARRAY`.
  `isCondition` (`readsAsLeaf`) reads `field` the same way, so a DTO group that
  declares `field` is a group, but a node that names `field` and defines no group
  key is a leaf whatever its `field` holds, and `evalCondition` refuses it. Read as
  a group, a leaf whose keys sit behind getters held no key of its own and was the
  empty group, which is true. A group with two
  of `all`, `any` and `none` throws `reason: 'several-keys'`, and a group with
  another key beside its one throws `reason: 'unknown-keys'`, both naming the
  keys. Up to 6.0.0 the evaluator read the first key and ignored the rest, so
  `{ all: [], any: [<something false>] }` returned `true` and a restriction
  written in the second key never ran. `groupKeyOf` allocates nothing; the
  message is built only on the way to the throw.
- **A leaf that also carries `all`, `any` or `none`** throws
  `reason: 'leaf-and-group'` from `evalCondition`, before the operator is
  read. Read as a leaf, the group it carried would be passed over. A leaf with
  any other own key besides `field`, `operator` and `value` throws
  `reason: 'unknown-keys'` there too (`leafHasForeignKey`), as a misspelled
  `nnone` was passed over the same way up to 6.0.0. A key holding `undefined`,
  an inherited key and a symbol key are no keys, as `validatePolicy` reads them.
- **`{}` is unconditionally true.** So is `{ all: [] }` and `{ none: [] }`. A
  group with no key of its own counts as `{}` only when it answers to no leaf key
  either (`holdsNothing`): a leaf whose keys sit behind getters of its class is
  refused like a plain one.
  `{ any: [] }` is unconditionally **false**: no item is true.
- **`MAX_CONDITION_DEPTH` is 10** (`conditions.libs.ts`) and the comparison
  is `>=`, so a tree exactly 10 groups deep evaluates and 11 throws. Role
  permissions start at depth `IAM_RBAC_CONDITION_DEPTH = 1`, not 0, because
  `rolesToPolicy` wraps them one level down; anything evaluating a permission's
  conditions outside the generated policy must start there too.
- **An array as a group** is read structurally: `[]` has no recognised key and
  no keys at all, so it returns `true`; a non-empty array throws
  `IAM_CONDITION_GROUP_INVALID` with `reason: 'unknown-keys'`, naming its
  numeric indices.
- **`null`, `undefined`, a primitive or a function throw
  `IAM_CONDITION_GROUP_INVALID` with `reason: 'unknown-keys'`**, naming the
  non-object test runs before the key tests because `'all' in undefined` raises
  a bare `TypeError`, which is Indeterminate to a caller but unreportable — the
  arm written to describe a non-object could never be reached.
- **An item in a list that is not an object**, such as `{ all: [null] }`,
  throws `IAM_CONDITION_GROUP_INVALID` with `reason: 'unknown-keys'` from
  `evalItem` (`refuseConditionItem`), for the same reason: `isCondition` reads
  an item with `in`. A hole is read as `undefined` and refused too. Up to 6.0.0
  the lists were read with `every` and `some`, which pass over a hole, so
  `{ none: [ , ] }` was true for every request. `conditionsMayThrow` reads a
  list by index for the same reason, so such a rule is handed to the
  interpreter.

### `matchesUnconditionally`

```ts
// conditions.ts
export function matchesUnconditionally(group: AccessControl.IConditionGroup | undefined): boolean {
  if (group === null || typeof group !== 'object') return false
  // A group with `any`, or with a list that has items, is not unconditional whatever else it holds.
  if ('any' in group) return false
  const items: unknown = 'all' in group ? group.all : 'none' in group ? group.none : undefined
  if (items !== undefined && !(Array.isArray(items) && items.length === 0)) return false
  const key = groupKeyOf(group)
  if (key === 'all') return Array.isArray(group.all) && group.all.length === 0
  if (key === 'none') return Array.isArray(group.none) && group.none.length === 0
  return key === '' && Object.keys(group).length === 0
}
```

This is the single answer to *"may a caller treat this rule as matching without
running the evaluator?"* — `indexPolicy` asks it (as `needsConditionEval`,
`evaluate.libs.ts`) and so does `compileTable`. The contract is
one-directional: `true` promises `evalConditionGroup` would also answer `true`;
`false` promises only "ask the evaluator". `{ any: [] }` is request-independently
false, which is not the same as unconditional — skipping the evaluator for it
would turn a rule that never fires into one that always does. Two fast paths
used to classify this themselves, both read `{ typo: 1 }` as "no conditions",
and every divergence ran prod-allows / dev-denies. It reads the keys through
`groupKeyOf` for the same reason: up to 6.0.0 it read `{ all: [], none: [x] }`
by its `all` alone, so the compiled table made a constant allow cell, or a
plain role grant, of a group the evaluator should have refused.

Reading every key has a price when a policy is indexed, and it is not won back.
For a group with `any`, or with a list that has items, the answer comes before
the keys are read, but an empty list or `{}` still needs them all, to refuse a
second key. On the evaluate bench's policy of 100 rules, each with `{ all: [] }`,
`iamIndexPolicy` the first time it sees the policy took 30 microseconds against
18 for 6.0.0, the mean of two runs each, taken in turn on a quiet machine. A
plain Node loop over the built package puts it at 42 against 31, so the cost is
about 10 to 12 microseconds a policy of that size, paid once when it is loaded.
Earlier runs on a busy machine put it at 16 percent. A check costs about what it did in 6.0.0: 9.6 against 9.3 microseconds for the
role-count bench's 32 conditional grants, best of five, 5 percent faster by the
median of the paired runs, and it allocates 5.0 KB a check against 8.6 KB, since
the lists are no longer read with a callback. The machine was busy for the runs
of a check, so read them as a range, not a figure.

---

## 6. The request context conditions read from

A condition's `field` is a dot-path resolved by `resolve`
(`src/core/resolve/resolve.ts`) against the
`IamRequest.IAccessRequest`. Roots are fixed.

| Path | Reads |
|---|---|
| `action` | `request.action` (special-cased, not a dot-path) |
| `scope` | `request.scope ?? null` (special-cased) |
| `subject.*` | `id`, `roles`, `attributes.<key>` (`scopedRoles` is walked but narrows to `null` — see below) |
| `resource.*` | `type`, `id`, `attributes.<key>` |
| `environment.*` | `ip`, `userAgent`, `timestamp`, `now`, any custom key |

`ALLOWED_ROOTS` is `{subject, resource, environment}`; a path with any other
first segment resolves to `null` without walking anything.
`BLOCKED_SEGMENTS` (`__proto__`, `constructor`, `prototype`) is refused at parse
time and the result memoized as invalid.

Two properties of `resolve` that determine what "missing" means:

1. **Own fields, and the getters of a class.** `readField` reads a field the
   object holds itself, and a getter that its class defines, as the models of an
   ORM have them. What every object inherits — `toString`, `valueOf`,
   `hasOwnProperty` — and a method are no fields, so they are missing. A plain
   `Reflect.get` resolved them to a function on any object, and an
   `exists`-gated allow fired against a subject with no attributes at all. Any
   other inherited value throws `IAM_VALIDATION_FAILED`: a request body with a
   `__proto__` key can plant one, so it must not grant, and the app reads it, so
   it must not be missing from a deny. The policy of a condition that meets one is
   Indeterminate. A path that reads below a value that is there and is no
   object, such as a record sent as JSON text, throws the same error
   (`refuseReadBelow` in `resolve.ts`). Up to 6.0.0 the walk stopped there and
   answered `null`, so a deny on a field inside such a record never fired. A
   missing or `null` parent is still missing.
2. **The result is narrowed, not asserted.** `iamIsAttributeValue` accepts a
   scalar, an array of scalars, or a plain object whose values are all scalars.
   A `Date`, a nested object, a function from a live `getSubjectAttributes` —
   all resolve to `null`. `evalCondition` reads a field with `resolveHeld`,
   which keeps such a value, so for a condition it is there (section 9).

### undefined vs absent

There is no distinction. `resolve` returns `null` for all four of:

- an unknown or blocked path,
- a key that is not present,
- a key present with value `undefined`,
- a key present with value `null`.

**On the field (left-hand) side an absent value is a match failure, not a
refusal.** So the neutral outcome of an absent field is `false` for most
operators — which is fail-closed on an allow rule and fail-**open** on a deny
rule. §8 tabulates it per operator; the operators that answer `true` on an
absent field are `neq`, `nin`, `not_contains` and `not_exists`. A field that is
there but cannot be compared is refused instead (§9, "The field side"). A field
with an empty segment is refused too, there: it holds nothing on every request.

**On the operand (right-hand) side it is a refusal**, but only for a
`$`-reference:

```ts
// conditions.libs.ts
if (isUserSourcedValue(cond.value) && condVal === null) {
  throwIamError('IAM_CONDITION_OPERAND_TYPE', {
    field: cond.field,
    operator: cond.operator,
    detail: `operand reference ${JSON.stringify(cond.value)} resolved to nothing`,
  })
}
if (isUserSourcedValue(cond.value) && Array.isArray(condVal) && condVal.includes(null)) {
  throwIamError('IAM_CONDITION_OPERAND_TYPE', {
    field: cond.field,
    operator: cond.operator,
    detail: `operand reference ${JSON.stringify(cond.value)} resolved to a list that holds null`,
  })
}
```

This is the fix for the canonical multi-tenant guard. `subject.attributes.tenant
eq $resource.attributes.tenant` compared `null === null` and **allowed** a
request carrying neither attribute, through the fully validated authoring path —
the validator cannot type a `$`-reference, so it had nothing to say. The list
form had the same hole: an app writes `null` into a list for "none", as Postgres
`array_agg` over a LEFT JOIN with no rows gives `{NULL}`, and `in` then matched
every request that lacks the field. A literal `value: null`, or a literal list
that holds `null`, is an author explicitly testing for null and still works.

The engine injects `environment.now = Date.now()` (`ensureEnvNow`,
`engine.libs.ts`) after `beforeEvaluate`, so a hook-pinned clock survives, and
reads a `now` of `null` as none. The public evaluators and `explainEvaluation`
call the same helper, so a request built by hand reads the same clock. Before
6.1.0 they did not: a temporal rule against `$environment.now` on such a request
threw `IAM_CONDITION_OPERAND_TYPE` by the rule above, and a deny in the field form
(`environment.now after <date>`) read nothing and was skipped.

### Caches

Both `resolve` and the `matches` operator take an optional per-Engine cache
(`{ regex?: Map<string, RegExp>; path?: Map<string, string[] | null> }`) threaded
through every evaluator entry point. Omitting it falls back to the module-global
`pathCache` / `regexCache`. Multi-tenant deployments should pass per-Engine maps
so one tenant cannot evict another's compiled patterns, or crowd out its
refusals. `iamClearRegexCache()` flushes the process-wide pool and its refusals
only.

---

## 7. Fail-closed semantics

The governing rule, stated once:

> `false` is fail-closed only for an **allow** rule. On a deny rule it retires
> the deny, and inside a `none` the negation turns it into a grant. So anything
> the evaluator cannot answer **throws**, and the caller decides the vote.

Every refusal in `src/core/conditions` is the same `IamError` class, distinguished
by `code` and exported once from the package root, so a consumer routes them
through `onPolicyError` by checking `err.code` (or `hasIamErrorCode(err, code)`),
never by string-matching `err.name`.

| Code | Thrown when |
|---|---|
| `IAM_CONDITION_OPERAND_TYPE` | operand absent, wrongly typed, or a `$`-reference that resolved to nothing or to a list that holds `null` |
| `IAM_CONDITION_GROUP_INVALID` | group nested past `MAX_CONDITION_DEPTH`, not an object, carrying no recognised key, carrying more than one, or carrying another key beside its one; a leaf that also carries a group key; or an item in a list that is not an object, a hole included |
| `IAM_CONDITION_ITEMS_NOT_ARRAY` | `all` / `any` / `none`'s value is not an array |
| `IAM_CONDITION_OPERATOR_UNKNOWN` | the operator is not one of `ops`' own keys — an unknown name, a typo, or anything that is not text, such as the list `['eq']` |
| `IAM_CONDITION_REGEX_INPUT_TOO_LARGE` | `matches` field exceeds `MAX_REGEX_INPUT_LENGTH` (2048 UTF-16 code units) |
| `IAM_CONDITION_PATTERN_REFUSED` | `matches` pattern over `MAX_REGEX_LENGTH` (128), refused by the ReDoS detector, or uncompilable |
| `IAM_CONDITION_USER_SOURCED_PATTERN` | `matches` pattern is a `$`-reference |

### What a throw becomes

**At the rule level** (`evaluate.ts`) a throw normally propagates out of
`evaluatePolicy`. The one exception is `rulesAbstainOnThrow`:

```ts
const rulesAbstainOnThrow = policy.id === IAM_RBAC_POLICY_ID && !policyHasDenyRule(policy)
```

Both halves are load-bearing. `rolesToPolicy` folds every role permission into
one allow-only `__rbac__` policy, but those are independent grants from separate
roles that the compiled table evaluates first-match-wins — one rotten permission
must not poison the others, and before this gate a conditional permission that
threw denied a subject their unconditional grant from a different role while the
compiled table answered allow. An operator's own allow-only policy is the
opposite case: a single authored unit whose rules were meant to be read
together, which the table also treats as one (`flatVotes`), so widening this to
every allow-only policy makes the interpreter disagree with the table in the
other direction. `rbac-abstain-scope.test.ts` pins both halves — the same rules
under two different `id`s produce opposite outcomes.

**At the policy level** (`safeEval` in `evaluate.ts`, and `voteOfThrown` in
`compiled.lookup.ts` for the table) a throw is **Indeterminate, never
NotApplicable**:

| Policy shape | Vote | Applicable? |
|---|---|---|
| carries any deny rule (`policyHasDenyRule`) | `deny` | yes |
| allow-only | `defaultEffect` | yes |
| `rules` is not an array | `defaultEffect` in the internal `evaluate` only. `iamEvaluate`, `iamEvaluatePolicy`, `iamEvaluatePolicyFast` and `explainEvaluation` throw `IAM_POLICY_COMPILE_FAILED` for it (`assertPolicyAsTheEngine`), and an engine refuses the policy the same way, so every check denies | — |

Skipping is the thing that must not happen. Under `policyCombine: 'and'` with
`defaultEffect: 'deny'`, the vote an allow-only policy would have cast is itself
a deny; dropping it is what turns a throw into an allow. Padding a User-Agent
past 2048 characters is enough to make a `matches` rule throw, and no validator
sees request attributes.

**The error hook cannot change the decision.** Every catch site calls
`safeErrorReport` (`evaluate.libs.ts`) rather than the hook directly,
because these sites are *inside* the catch that implements the Indeterminate
contract — a hook that throws (a metrics backend that is down) would propagate
out of it, the vote would never be cast, and the padded field would take the
whole decision with it. The "hook threw" warning is latched per hook in a
`WeakSet`, not in one module-level boolean: a single latch let one engine's
transiently broken hook permanently silence a different tenant's.

### `mayThrow`: why the fast path delegates

`conditionsMayThrow` (`evaluate.libs.ts`) walks a rule's condition tree at
index time, the way `evalConditionGroup` walks it later, and flags the policy if
anything under it could throw. When
`idx.mayThrow` is set, `evaluatePolicyFast` hands the whole policy to
`evaluatePolicy`:

```ts
// evaluate.ts
if (idx.mayThrow) {
  const decision = evaluatePolicy(policy, request, defaultEffect, caches, onRuleError)
  return decision.applicable === false ? null : decision.allowed
}
```

The reason is that a policy carrying a throwable condition is Indeterminate *as
a whole*, and every fast-path branch can reach a verdict without ever evaluating
the offending rule — `allow-overrides` returns on its first unconditional allow,
and the precomputed map answers before any condition runs. A 10 000-case
throw-injection fuzz found 71 such divergences, every one prod-allows /
dev-denies. Delegating makes the two modes agree by construction rather than by
two implementations being kept in step.

It deliberately over-approximates. It flags:

| Shape | Why |
|---|---|
| depth `>= MAX_CONDITION_DEPTH` | matches `evalConditionGroup`'s own `>=` |
| `operator` not a string, or absent from `ops` | unknown operator throws |
| `field` not a string | `evalCondition` reads it as text |
| `operator === 'matches'` | can throw on input size or pattern refusal whatever the operand looks like |
| `value` absent on a non-valueless operator | `ICondition.value` is optional in the type, so this is a *type-valid* policy |
| `value` is a `$`-string | its resolved type is unknowable at index time |
| `value` fails `operandHasType` | decidable outright for a literal |
| a non-object node: `null`, a primitive, a function, or a hole in a list | `evalConditionGroup` refuses it, and `conditions` is a required field |
| a group with two of `all`, `any` and `none`, another key beside its one, or a leaf that carries one | `groupKeyOf` and `evalCondition` refuse it |
| non-array `all`/`any`/`none` body | `assertItems` throws |
| a node with keys but none recognised | `evalConditionGroup` refuses it |
| one condition, or a list of them, where a rule's group belongs | the same: at the top neither has an `all`, `any` or `none` |

In the allow-only policy `rolesToPolicy` builds (id `__rbac__`, no deny rule), any
rule with a condition to evaluate sets the flag. The interpreter skips a rule that
throws there (`rulesAbstainOnThrow`), and a condition can throw from a request field
of the wrong type, such as `resource.attributes.size` holding text under `gt`, which
no row above sees. Before 6.1.0 `iamEvaluatePolicyFast` threw on such a request
where `iamEvaluate` and `iamEvaluatePolicy` skipped the grant.

Flagging only `matches` and unknown operators missed three shapes that throw on
a perfectly well-known operator, and each one let the fast path return an allow
from a literal bucket without reaching the wildcard deny that would have thrown.
That last row and the one about `field` were added in 6.0.0, for the same reason.

The cost is one interpreter pass for any policy that trips a row above — in
practice one that uses `matches` or compares with a `$`-reference. `mayThrow` is
computed once per rules array and cached with the index. A rule whose conditions
`matchesUnconditionally` accepts is not walked: the fast path never evaluates
them, and none of `{}`, an empty `all` or an empty `none` can throw.

---

## 8. The operator table

Nineteen operators, `ops` in `conditions.libs.ts`. `f` is the resolved
field value, `v` the resolved operand.

Dispatch is **own-property only**. `ops` is an object literal, so
`ops['constructor']`, `ops['toString']`, `ops['valueOf']` and the rest of
`Object.prototype` are all functions, and `typeof op !== 'function'` — the
check that was supposed to catch an unknown operator — let them through.
`constructor` then answered a boxed object and `toString` the string
`"[object Undefined]"`, both truthy, so a rule whose condition never matched
fired anyway: an allow rule granted, and a deny under a `none` guard was
retired. `conditionMayThrow` (`evaluate.libs.ts`) had it right all along —
it tests `Object.hasOwn(ops, operator)` and classified these as "will throw".
`evalCondition` then did not throw. Both sides now use `Object.hasOwn`, as does
`iamEvaluateOperator`, and the write-path validator already refused these names
(`inherited-operator-names.test.ts`).

Two column conventions below: **absent field** means the request holds nothing
there (unknown path, missing key, or explicit null); **wrong-typed field** means
it holds something the operator cannot compare, a value outside
`AttributeValue` such as a `Date` included. The operand column is what
`OPERAND_TYPES` demands — anything else throws `IAM_CONDITION_OPERAND_TYPE`
*before* the operator runs, so the operator never sees it. A wrong-typed field
throws the same error at the same point (section 9), so the semantics column is
only ever asked about a field it can compare.

| Operator | Operand type required | Semantics | Absent field | Wrong-typed field |
|---|---|---|---|---|
| `eq` | scalar | `f === v`, strict | `false` (`true` if `v` is literal `null`) | throws (`false` against a literal `null`) |
| `neq` | scalar | `f !== v`, strict | **`true`** (`false` if `v` is literal `null`) | throws (`true` against a literal `null`) |
| `gt` | number | `typeof f === 'number' && f > v` | `false` | throws, `NaN` included |
| `gte` | number | `f >= v` | `false` | throws |
| `lt` | number | `f < v` | `false` | throws |
| `lte` | number | `f <= v` | `false` | throws |
| `in` | array of scalars | array field: any element in `v`; scalar field: `v.includes(f)` | `false` (`true` if `v` is a literal list that holds `null`) | throws, also for a type `v` does not hold |
| `nin` | array of scalars | negation of `in` | **`true`** (unless `v` is a literal list that holds `null`) | throws, as `in` |
| `contains` | scalar | `Array.isArray(f) && f.includes(v)` | `false` | throws, also for a list without `v`'s type |
| `not_contains` | scalar | `f == null` → `true`; non-array `f` → `false`; else `!f.includes(v)` | **`true`** | throws, as `contains` |
| `starts_with` | string; a `$`-reference that resolves to `''` throws | `typeof f === 'string' && f.startsWith(v)` | `false` | throws |
| `ends_with` | string, as `starts_with` | `f.endsWith(v)` | `false` | throws |
| `matches` | string (non-`$`) | compiled regex `.test(f)` | `false` | throws |
| `exists` | — (valueless) | `f !== null && f !== undefined` | `false` | `true` |
| `not_exists` | — (valueless) | `f === null \|\| f === undefined` | **`true`** | `false` |
| `subset_of` | array of scalars | both arrays and `f.every((i) => v.includes(i))` | `false` | throws, also for a list of other types than `v` |
| `superset_of` | array of scalars | both arrays and `v.every((i) => f.includes(i))` | `false` | throws, as `subset_of` |
| `before` | finite number or date text (`dateTextEpoch`) | `toEpoch(f) < toEpoch(v)` | `false` | throws, also for text that is not a date, a date and time with no offset, or a number that is not finite |
| `after` | finite number or date text | `toEpoch(f) > toEpoch(v)` | `false` | throws, as `before` |

The four bolded `true`s are the whole risk surface for a missing attribute. An
`allow if subject.attributes.tier neq 'banned'` rule grants to a subject with no
`tier` at all. Prefer pairing a negated operator with an `exists` guard:
`{ all: [{ field, operator: 'exists' }, { field, operator: 'neq', value }] }`.

Notes per family:

- **`eq`/`neq` are bare `===`/`!==`.** The `scalar` entry in `OPERAND_TYPES`
  exists because a non-scalar operand meant reference equality against a value
  resolved out of the request — never the same object — so `eq` was permanently
  false and `neq` permanently true, and both validated clean before the entry
  was added.
- **`contains` is array membership, not substring search.** The old string
  fallthrough meant a `groups` claim arriving as the CSV string
  `'not-admins-really'` satisfied `contains 'admins'`, which is the normal shape
  of a JWT claim. A present non-array field is now refused by *both* `contains`
  and `not_contains`, so the same type confusion cannot bypass one in each
  direction. An absent field is a different case: an empty list contains
  nothing, so `not_contains` holds.
- **`in`/`nin` read a list that arrives as text as one value.** Text is a
  scalar to them, so a `groups` claim of `'banned,staff'` is not `in
  ['banned']`, and `nin ['banned']` holds. They cannot refuse a text field, since
  `tier in ['gold', 'silver']` is their normal use. Split such a claim before the
  check, or write the deny with `contains`, which refuses a field that is not a
  list.
- **`in`/`nin` require every operand element to be a scalar**, not just the
  container (`operandHasType('array', v)`), because the membership check is
  `includes`. An array of objects matched nothing by reference and quietly
  retired the rule holding it.
- **An operand is read as JSON writes it.** `operandHasType` wants a finite
  number, alone or in a list, and reads a list by index, so a hole is refused.
  JSON writes `NaN`, `Infinity`, `-Infinity` and a hole as `null`, and
  `in [null]` matches an absent field, so a row a store had written as JSON
  answered otherwise than the one checked. A `$`-reference is held to the same
  rule once resolved.
- **`subset_of`/`superset_of` use `includes` too**, so element comparison is
  SameValueZero — object elements compare by reference and effectively never
  match.
- **Long lists go through a `Set`** (`someIn`, `everyIn`): once both lists of
  `in`, `nin`, `subset_of` or `superset_of` hold more than `SET_COMPARE_MIN`
  (64) elements, the operand is put in a `Set`, which compares by SameValueZero
  as `includes` does. Below that `includes` costs at most 64 steps per element
  and allocates nothing. `includes` once per element cost the product of the
  two lengths, and a request can carry both lists: two of 100,000 numbers took
  1.4 s.
- **`exists`/`not_exists` are `VALUELESS_OPERATORS`** and skip the operand guard
  entirely: any `value` on them, including a `$`-reference that resolves to
  nothing, is ignored rather than refused.
- **`before`/`after` coerce with `toEpoch`** (`conditions.libs.ts`): numbers
  pass through as epoch ms, text goes through `dateTextEpoch`, anything else is
  `NaN`. Both operands are checked with `Number.isFinite`, so `Infinity` fails
  too — a `NaN`-only guard let those through. `dateTextEpoch` reads
  `YYYY-MM-DD` as midnight UTC, and `YYYY-MM-DDTHH:mm[:ss[.f]]`, `T` or a
  space, with `Z`, `+hh`, `+hhmm` or `+hh:mm`, and checks that the day is in
  the calendar and the time is a time of day. It reads by character, faster
  than `Date.parse`. Up to 6.0.0 text went through `Date.parse`, which reads a
  date and time with no offset in the zone of the server, `'1'` as 2001 and
  `'2027-02-30'` as 2 March. `operandHasType('temporal')` takes text only in
  these forms, so the validator refuses a literal the evaluator would refuse,
  and `validatePolicy` marks that issue so a stored row with it is still read
  (`isReadableWhenStored`). `operandProblem` and `OPERAND_WANTED` word every
  operand refusal, in the evaluator and the validator alike. Pair with the
  engine-injected `$environment.now`.

### `evaluateOperator` is not the decision path

`evaluateOperator` (`conditions.ts`, exported as `iamEvaluateOperator`) calls
`ops[op]` directly. It carries **none** of `evalCondition`'s guards apart from
the own-property check: no operand typing, no `$`-pattern refusal for
`matches`, and the process-wide regex cache rather than a per-Engine one. Anything deciding or *reporting* access must call
`evalCondition` — the explain trace used to call `evaluateOperator` and
consequently showed a condition as satisfied that the engine had refused. It is
kept exported for a policy linter or a condition preview.

`ops` itself and `regexCache` are deliberately absent from the barrel
(`src/core/conditions/index.ts`). Neither is frozen at runtime, so withholding
them is the only thing keeping them internal — `ops.eq = () => false` would
retire every `eq` deny rule in both evaluation modes.

---

## 9. The operand-type guard, and commit `366e3b49`

`evalCondition` (`conditions.libs.ts`) runs seven checks before it dispatches
to an operator. The operator itself comes first, because the others go by its
name.

```mermaid
flowchart TD
  A["evalCondition(req, cond)"] --> D{"isOperator(operator)?"}
  D -->|no| E2["throw IAM_CONDITION_OPERATOR_UNKNOWN"]
  D -->|yes| B{"operator === 'matches'<br/>AND value is a $-string?"}
  B -->|yes| E1["throw IAM_CONDITION_USER_SOURCED_PATTERN"]
  B -->|no| C["held = resolveHeld(req, cond.field)<br/>condVal = resolveValue(req, cond.value ?? null)"]
  C --> F{"operator is valueless?"}
  F -->|yes| N
  F -->|no| G{"cond.value === undefined?"}
  G -->|yes| E3["throw IAM_CONDITION_OPERAND_TYPE — key absent"]
  G -->|no| H{"$-reference that resolved to null?"}
  H -->|yes| E4["throw IAM_CONDITION_OPERAND_TYPE — resolved to nothing"]
  H -->|no| I{"operandHasType(OPERAND_TYPES.get(op), condVal)?"}
  I -->|no| E5["throw IAM_CONDITION_OPERAND_TYPE — wrong type"]
  I -->|yes| U{"$-reference to NaN, or a non-date for before/after?"}
  U -->|yes| E6["throw IAM_CONDITION_OPERAND_TYPE — does not compare"]
  U -->|no| N{"held is there and the operator cannot compare it?"}
  N -->|yes| E7["throw IAM_CONDITION_OPERAND_TYPE — the field ..."]
  N -->|no| J["dispatch"]
  J --> K{"operator === 'matches'?"}
  K -->|yes| L["evalMatchesOp(fieldVal, condVal, caches?.regex)"]
  K -->|no| M["ops[operator](fieldVal, condVal)"]
```

The guard exists at read time, not only in the validator. `validatePolicy` guards
`savePolicy` and `import`, and the file, redis, http, prisma and drizzle adapters
refuse a bad row on read with `IAM_UNREADABLE_POLICY`, but **nothing guards a row
seeded through the memory adapter's constructor, handed over by a custom adapter,
or passed straight to `iamEvaluate`**. `OPERAND_TYPES`
(`conditions.libs.ts`) is imported by `validate.libs` so write-time and
read-time cannot drift apart — one table, two call sites.

`condVal` comes from `operandOf(req, cond)`: `resolveValue` of `cond.value`, except
for a condition `literalCondition` made, whose value is compared as it is written
even when it starts with `$`. Only the package makes one, for what is below a scope
that starts with `$` (`textCondition` in `rbac.libs.ts`), and the mark is a symbol,
so no stored row carries it. It is made with `Symbol.for`, so another copy of the
package in the process (the CJS build beside the ESM one, or another version)
reads it too; before 6.1.0 each copy read the other's as a path and denied. `resolveValue` resolves a reference whose path has an
empty segment, such as `$resource.attributes.tenant.`, to `null`, so a copy that
lost the mark is Indeterminate rather than reading a key `''` the request supplies.
`validatePolicy` warns about such a reference with `UNRESOLVABLE_VALUE`, as
`isResolvablePath` refuses a path with an empty segment. A condition field with an
empty segment reads nothing in the same way, and is Indeterminate for every operator
("The field side" in §9). `validatePolicy` warns about one with
`UNRESOLVABLE_FIELD`.

Note that `condVal` is the **resolved** operand, which is what the validator
cannot see: a `$`-reference is skipped at authoring time because its type is
unknowable then, and it lands here as whatever the request actually carried.
So it is also held to the readability rule a field is held to: `NaN` for the
order operators, and anything but a date or a finite number for `before` and
`after`, throws. `deny if environment.now after $resource.attributes.expiresAt`
answered `false`, and was skipped, for an `expiresAt` of `''`.

### The `matches` ordering fix

Commit `366e3b49` ("run the matches operand-type guard before dispatch, not
after") moved two lines. Before it, the file read:

```ts
try {
  // Per-Engine regex cache when supplied, module-global fallback.
  if (cond.operator === 'matches') return evalMatchesOp(fieldVal, condVal, caches?.regex)
  const op = ops[cond.operator]
  ...
  if (!VALUELESS_OPERATORS.has(cond.operator)) { /* the guard */ }
```

The `matches` early return sat above the guard, which made the guard dead code
for the one operator whose operand the validator screens hardest. A `matches`
condition with an absent or non-string `value` fell into `evalMatchesOp`, failed
that function's own `typeof v !== 'string'` test, and answered a plain `false`.
A seeded `deny` rule therefore read as "condition not met" and never denied.

**Current behaviour.** Every row but the 128-character one is pinned by
`matches-operand-type.test.ts`; the pattern-length refusal is pinned in
`conditions.test.ts`.

| `matches` operand | Result |
|---|---|
| a literal string | compiles and answers `true`/`false` |
| `42`, `true`, `null`, `['^curl']` | `IAM_CONDITION_OPERAND_TYPE`, naming `field` and `operator` |
| key absent entirely | `IAM_CONDITION_OPERAND_TYPE` — "requires a `value` and the key is absent" |
| a `$`-reference | `IAM_CONDITION_USER_SOURCED_PATTERN` — refused before resolution, never compiled |
| over 128 characters | `IAM_CONDITION_PATTERN_REFUSED`, `reason: 'too-long'` |
| refused by `detectCatastrophicRegex`, or not a valid regex | `IAM_CONDITION_PATTERN_REFUSED`, `reason: 'uncompilable'` |

The commit message says the pattern-sourced and uncompilable refusals "stay a
plain `false`". That is no longer true — later work moved both to Indeterminate
for the same reason the operand guard exists, and the tests in that same file
now assert `toThrow('IAM_CONDITION_USER_SOURCED_PATTERN')` and
`toThrow('IAM_CONDITION_PATTERN_REFUSED')` — `IamError#message` is the bare
code. Read the source, not the commit body, for those two.

The end-to-end statement is the second describe block of that test: a seeded
deny rule with `value: 42` under `defaultEffect: 'allow'` now denies and calls
`onPolicyError`, where before the fix the request was allowed outright.

### The field side

A field that is absent answers as the operator table says. A field that is there
must be of a type the operator can compare (`fieldProblem` in
`conditions.libs.ts`), or `evalCondition` throws `IAM_CONDITION_OPERAND_TYPE`
with a `detail` that starts with "the field". Until 6.0.0 such a field answered
`false`, which skipped a deny rule whose field arrives as text, as a Postgres
`numeric` or `bigint` does, or as `1`, as a MySQL boolean does.

- `eq` and `neq` need a scalar of the operand's type, except against a literal
  `null`, which tests whether the field is there.
- The order operators need a number that is not `NaN`; `starts_with`,
  `ends_with` and `matches` need a string; `before` and `after` need a date
  string or a finite number.
- The list operators compare elements, so the two sides must share a type
  (`typeBits`, one bit for each scalar type, allocates nothing). An empty
  list, or one of only `null`s, has no type and compares as usual.
- A value outside `AttributeValue`, such as a `Date`, a `bigint` or a nested
  object, is there: `exists` holds, `not_exists` does not, a literal `null`
  test answers as for any present field, and everything else throws.
  `resolveHeld` is what tells it apart from a missing field, since `resolve`
  returns `null` for both.
- A field with an empty segment, such as `resource.attributes.tenant.`, holds
  nothing on every request, as `getSegments` refuses it, and throws for every
  operator, presence tests included, with the `detail` "the field has an empty
  segment, so it reads nothing". It is tested only for a field that holds
  nothing, so a check pays nothing for it. Before, it read the key `''` that the
  request supplies, so `deny if resource.attributes.tenant. neq 'acme'` let
  `{ tenant: { '': 'acme' } }` through, and read as an absent field it would
  give every request the answer of a typo.

`evalMatchesOp` keeps its own `typeof f !== 'string' || typeof v !== 'string'`
test. Through `evalCondition` neither half is reachable any more; it exists for
direct callers, which get `false`.

A field of the wrong type is a request-dependent throw, which
`conditionMayThrow` cannot see. The fast path stays in step with the interpreter
because it returns early only at a deny, and a policy with a deny rule answers a
throw with a deny too.

### Regex safety

`detectCatastrophicRegex` (`conditions.libs.ts`) is the single predicate
both `getCachedRegex` and the validator run, so a pattern accepted at import
time can never be refused at evaluation time or the reverse
(`regex-safety-agreement.test.ts`). It refuses, in order of specificity:

| Reason | Example |
|---|---|
| `pattern length exceeds MAX_REGEX_LENGTH` (128) | any 129-char pattern |
| `backref-quantifier` | `(\w+)\1+`, `(?<n>\w+)\k<n>+` |
| a repeated part that reads no character | `(?:\b)+`, `()*`, `(?=a){2}` |
| `lookaround-with-quantified-group` | `(?=(a+)+)`, `(?<=(a*)*)` |
| `bounded-large-quantifier` (> 1000) | `a{1,2000}` |
| nested quantifier | `(a+)+`, `([a-z]+)+` |
| alternation inside a quantified group | `(a\|aa)+`, `(foo\|bar)+` |
| more than 4 unbounded quantifiers | `^a+b+c+d+e+$` |
| adjacent unbounded quantifiers over overlapping atoms | `^a+a+$`, `.*.*` |
| 3+ unbounded quantifiers competing for the same characters | `^.*\/.*\/.*\/.*\.json$` |
| `^` after a part that can read a character | `a?^b`, `x(?=y^)` |
| more than `MAX_REGEX_STEPS` (500 million) steps on a value of 2048 characters | `(\d+)(\d+)x`, `^(\w\d?)+$`, `.*foo.*bar` |
| as many steps to compile, at 128 for every way to read 8 characters | 30 optional letters, `a?b?c?...` |
| a modifier group that names `i`, at any depth | `^(?i:admin)$`, `(?-i:a)` |
| a repeated group a round of which can read nothing, past `MAX_REGEX_STEPS` once each step counts 8 times | `(?:a?){6}[a-z]+[a-z]$` |

The input cap alone does not stop backtracking: `2048^4` is astronomical, and a
513-character input already stalled `^a+a+a+a+$` for eight seconds.

`parseRegex` (`regex/regex.parse.ts`) reads the pattern into parts the way
`RegExp` does, and every rule works on those parts. Whether two parts can read
the same character is decided by *probing* (`regex/regex.chars.ts`): each part of
one character is compiled alone and tested against one sample of every stretch of
characters that the pattern can tell apart. So `[a-z]+@[a-z]+\.[a-z]+` stays
accepted (neither `@` nor `.` is matchable by `[a-z]`, so each `+` is confined to
its own segment) while `.*` chains are refused. The engine is never asked about a
group: a group like `((|)(|)(|)...)` can keep it busy for hours.

The first rules name the usual mistakes. The last one, `countSteps`
(`regex/regex.steps.ts`), judges the pattern as a whole. It writes the pattern out
into states that read one character each, and bounds in how many ways the matcher
can be in each state at each place in the value. That number, times what it tries
from there, is what a value that does not match costs.

- A repeat that can read one text in two ways has twice as many with every round,
  so it has no useful limit: `(?:a?b?a?)+`.
- A pattern without `^` starts with a repeat of its own, since it is tried from
  every place. That is why `.*foo.*bar` is refused while `^.*foo.*bar` and
  `foo.*bar` are not.
- An end that cannot fail, such as the last `.*` of `^a.*`, is read once.

`regex.steps.test.ts` holds the count against a matcher that follows ECMA-262 and
takes every step, on every small pattern and on random ones, and the count must
never be the lower one. It is often a few times too high, because it adds up what
the worst value for each state would cost.

Some steps take V8 much longer, so they count as more than one. Up to Node 25, V8
calls out of its compiled code to test a class of more than 16 ranges against a
character outside Latin-1, which costs about 48 steps, and a backreference that
ignores case costs about 128 steps a character. A group that names `i` is
refused outright (below), so the count never has to guess whether a runtime
applies it.

V8 also compiles a pattern before it first runs it on a value. To find where a
match can start, it follows every way to read up to 8 characters from some places
in the pattern. `countWaysAhead` counts those ways from every state, in the pattern
and in its lookarounds, and the guard adds 128 steps for each. 30 optional letters
in a row have so many that one compile took a second.

A `^` after a part that can read a character can only match where that part read
nothing. V8 then takes every part before it to read 255 characters. Among optional
parts with a capture and a count such as `a{4}`, that made a pattern of 117
characters take 0.4 seconds to compile on Node 22 to 25. `findLateStart` refuses
such a `^`, also inside a lookahead and inside `(?m:`, since Node 24 and 25 do not
always apply a modifier where it is written. A lookbehind is read backwards and is
not slowed, and neither is a `$`. The reason says what to write instead: such a
pattern means what it does with those parts left out, so `a?^b` is `^b`; write
`^a?b` if the part was meant to read, which matches more.

`findMisreadModifier` runs last and refuses every modifier group that names `i`,
as `(?i:`, `(?is:` and `(?-i:` do, at any depth, whatever it holds. A pattern
must decide the same on every runtime, and such a group does not. V8 14.8 and
older, on Node 25 and Cloudflare Workers, read a class in a later branch with
the case told apart, so `^(?i:admin|[a-z]+-ops)$` missed `DEV-OPS` and skipped a
deny there. Deno, and Node 25 once it has compiled about 17,000 patterns, read a
group of one branch with the case told apart too, so the rewrite into one group
per branch that this page once gave is refused as well. And past ASCII each
runtime folds case by its own Unicode tables: Bun 1.4 lacks five pairs of
Unicode 16. It is a refusal for correctness, not cost, so its reason
(`MISREAD_MODIFIER_REASON`) names the rewrite: write both cases out, as
`^[Aa][Dd][Mm][Ii][Nn]$`. Running last means a pattern refused for this alone is
one 6.0.0 accepted, and `validatePolicy` marks that issue so a stored row that
holds it is still read, with only its condition Indeterminate
(`isReadableWhenStored`).

A part that repeats more than once and reads no character, such as `(?:\b)+`,
`()*` or `(?=a){2}`, means the same written once. Bun 1.4 runs every step of a
pattern that holds one about six times slower than Node does, which the count does
not weigh, and such a pattern took 1.1 seconds there. `findRiskyPart` refuses it.

A repeated group a round of which can read nothing, such as `(?:a?){6}` or
`(?:a?a?){3}`, slows Bun the same way: it took 1.2 seconds over
`(?:a?){6}[a-z]+[a-z]$` on a value of 2,048 characters, where Node took 0.15
and the same pattern spelled out, `a?a?a?a?a?a?[a-z]+[a-z]$`, 0.1. So every
step of a pattern that holds one counts 8 times (`stepWeight`,
`EMPTY_ROUND_STEPS` in `regex/regex.steps.ts`), and one that the weight alone
takes past `MAX_REGEX_STEPS` is refused with `EMPTY_ROUND_REASON`, which says to
write `a{0,6}` or spell the rounds out. The weight is asked last, so such a
pattern is one 6.0.0 accepted, and a stored row that holds it is still read.
The run budget is weighted, the compile budget is not. Up to 6.0.0 such steps
counted once. The slowest pattern of that kind the guard still accepts took
220 ms of CPU on Bun 1.4.3.

**The pattern budget.** Each pattern is held under `MAX_REGEX_STEPS` alone, and
one check may run every pattern of a policy on the same value. So the literal
`matches` patterns of every policy one check reads share the same 500 million
steps, counted in policy order before any pattern runs (`chargePatternSteps`,
`evaluate.libs.ts`). The policy that would take the check past them is not
evaluated: it fails with `IAM_POLICY_COMPILE_FAILED`, naming the policy, and is
Indeterminate, so it denies if it holds a deny rule and else votes
`defaultEffect`. This holds in production and development mode, in `explain()`
and in the public evaluators; the fast path hands such a policy to the
interpreter (`patternsNeedInterpreter`). The role permissions a check holds are
charged too, where the engine reads the roles' policy, so before the policies,
or after them under `'first-applicable'`: those for its action and resource, of
roles the subject holds, at a scope where they hold, each conditions object once
however many held roles pass it on (`heldGrantsRefusal` in the interpreter, the
same count in the compiled table). When they would take the check past the
budget, nothing of them is charged and every held permission whose conditions
hold a pattern abstains (`heldGrantsGate`), which can only lose access, as role
permissions only allow; `onPolicyError` gets one `IAM_POLICY_COMPILE_FAILED` for
`__rbac__`, and a permission without a pattern still allows. `explain()` asks the
same gate and traces each such rule unmatched, with the refusal as its
`conditionError`. A conditions object charged once runs once a check, its
answer or its error kept for the other grants and rules that share it. Up to
6.0.0 the roles' policy was left out, as each role is held to the limit when it
is saved, so a subject holding two roles each just under it cost twice what one
check may spend. `validatePolicy` holds a policy or a role to 256 literal patterns
(`POLICY_LIMITS.matchesPerPolicy`) and to the same 500 million steps for all of
them together, compile cost included, so a save past either is refused, while a
stored row past them is still read. Up to 6.0.0 nothing added patterns up, so ten
near copies of `foo.*bar.*baz`, in one policy or spread over many, cost a second
of CPU on every check.

`getCachedRegex` runs a new pattern once on the empty string before it hands it
back. V8 runs a pattern in its interpreter, up to 8 times slower, until it has run
once on a value of under 1,000 characters, and after this run the first check runs
code compiled for it, as the count assumes.

The detector is deliberately conservative in the safe direction, but two rounds
of false positives were fixed because they refused the shapes deny guards are
written in: a blanket ban on any quantifier inside a lookaround (so
`^(?!.*admin).*$` was refused, pushing authors toward the weaker
`not_contains`), and a body scan that stripped escapes but not character
classes, so the literal `*` in `^([a-z0-9*-])+$` read as a quantifier.

`getCachedRegex` (`conditions.libs.ts`) is an LRU of 256, re-inserting on
hit so eviction drops the least *recently used* rather than the oldest inserted.
A new pattern goes through `new RegExp` before the detector. V8 and
JavaScriptCore only check the syntax there, in microseconds, and compile a
pattern when it first runs, so the detector still judges every pattern before
it runs. The three slowest patterns the detector is known to refuse, at tens
of milliseconds each, do not compile, and are now refused without it. A
refused pattern, whether the detector refused it or `new RegExp` threw a
`SyntaxError`, is kept beside the cache (`refusedPatterns`, a `WeakMap` from
each cache to its own set), so it costs the detector once. Up to 6.0.0 it ran
again on every check.

The set keeps the first 256 refusals a cache meets and then takes no more. It
does not evict the oldest, as the cache of compiled patterns does: a policy with
257 refused patterns, met in turn on every check, would then push out each one
just before it came round again, and every check would run the detector on all
of them, as 6.0.0 did. A refusal is final, so keeping an old one is never wrong;
it only takes a place. Past 256, a new refusal is judged each time it is met. The
cache map still holds only compiled patterns. A pattern longer than
`MAX_REGEX_LENGTH` is neither read nor kept, and neither is a refusal for any
other error, which may not recur.

`evalCondition` does not ask the LRU on every check. `evalMatchesOp` keeps what
it answered for each leaf in `leafPatterns`, a `WeakMap` from the leaf to its
pattern, the cache that answered and the compiled pattern or `null` for a final
refusal, and asks the cache again when the leaf's pattern or the cache changed,
or after `iamClearRegexCache()`. A refusal that may not recur, such as a full
stack while the pattern first runs, is not kept: that check is refused and the
next one asks again. A check meets
a policy's patterns in the same order every time, so with more than 256 distinct
patterns each was pushed out of the LRU just before it came round again, and
every check compiled and judged every one: in 6.0.0, 1,000 rules took 63 ms
to 1.4 s a check. The map holds no more than the loaded policies hold, goes
with them, and never takes a pattern from the request.

---

## 10. Signals: `failOpen` and `IVoteSource`

`IEvalSignals` (`evaluate.ts`) is an out-parameter both multi-policy entry
points accept.

```ts
export interface IEvalSignals {
  failOpen?: boolean
}
```

It is set to `true` only when the verdict is `allow` **and** a vote behind that
allow came from `defaultEffect` rather than from a rule. Three shapes qualify:

1. no policy was applicable at all — including the empty policy list (the rare
   one),
2. a policy *was* applicable and every one of its rules evaluated false (the
   common one), and
3. an allow-only policy threw and `safeEval` cast the `defaultEffect` vote for
   it (§7); that decision also carries no rule, so it counts here too.

The second used to go uncounted, which made the metric `SECURITY.md` tells
operators to alert on flat at zero for exactly the failures it was written to
catch: an attribute rename, an adapter returning empty conditions, or a
condition dropped for being oversized makes every deny rule stop matching, the
system opens up, and the boolean verdict hides it.

`failOpen` is never set on a deny verdict. An allow rule in one policy does not
clear it for another: under `'and'` every vote has to be an allow, so one that
fell back is enough. Under `'allow-overrides'` it is the other way round: an
allow by a rule decides whatever the fallback says, so the flag stays down when
one is there. Before 6.1.0 both engines raised it there all the same, the table
always and the interpreter when the policy that fell back came first.

`onMetrics` gets the same flag in both modes, because a metric that moves in
development and not in production is worse than no metric.
`failopen-signal.test.ts` runs a 40-case dev/prod parity matrix over policyCombine ×
defaultEffect × policy set, and the random comparison in
`verdict-differential.test.ts` covers the rest, and `compiled.votes.test.ts`
holds both engines to the same flag on every mix of votes. Under
`'allow-overrides'` the interpreter stops at the first allow; when that allow
came from the fallback, and only when signals are asked for, it reads the
policies after it to see whether one allows by a rule, reporting nothing they
throw. Development reports what either of them raised.

`IVoteSource` (`evaluate.ts`) is the per-policy half of the same mechanism:
`evaluatePolicyFast` cannot carry "this vote came from the fallback" in a
boolean return, so `lookup()` passes one object, reused across the residual
policies, each of which resets `fromDefault` on entry. Flat cells and role grants
mark a defaulted vote with a bit of their own (`UNDECIDED`).

---

## 11. Worked examples

### A. Ownership plus a tenancy guard, `combine: 'and'`

```ts
const ownership: AccessControl.IPolicy = {
  id: 'ownership',
  name: 'Owners may read their own posts',
  algorithm: 'deny-overrides',
  rules: [
    {
      id: 'own-read',
      effect: 'allow',
      priority: 0,
      actions: ['read'],
      resources: ['post'],
      conditions: { all: [{ field: 'resource.attributes.ownerId', operator: 'eq', value: '$subject.id' }] },
    },
  ],
}

const tenancy: AccessControl.IPolicy = {
  id: 'tenancy',
  name: 'Never cross a tenant boundary',
  algorithm: 'deny-overrides',
  rules: [
    {
      id: 'same-tenant',
      effect: 'deny',
      priority: 10,
      actions: ['*'],
      resources: ['*'],
      conditions: {
        none: [{ field: 'subject.attributes.tenant', operator: 'eq', value: '$resource.attributes.tenant' }],
      },
    },
  ],
}
```

Request: `u1` (tenant `acme`) reads `post` owned by `u1` in tenant `acme`.

1. `evaluate([ownership, tenancy], req, 'deny', 'and')`.
2. **`ownership`.** No `targets`, so `policyApplies` is `true`. `own-read`
   shape-matches (`read`/`post` literal), so the policy is applicable.
   `evalConditionGroup` → `all` → `eq`: field `resource.attributes.ownerId`
   resolves to `'u1'`; operand `$subject.id` resolves to `'u1'`; both scalars,
   so the guard passes; `'u1' === 'u1'` → `true`. Matched.
   `deny-overrides` finds no deny, takes the first allow → `allow`, reason
   `Allowed by rule "own-read"`.
3. `'and'` sees `allowed: true`, records it, continues.
4. **`tenancy`.** `same-tenant` is `*`/`*`, so it shape-matches everything.
   `none` → the inner `eq` compares `'acme' === 'acme'` → `true`, so `none`
   returns `false`. Not matched. `deny-overrides` finds nothing → `defaultEffect`
   = `deny`, with **no rule**.
5. `'and'` sees `allowed: false` and short-circuits: final decision `deny`.

That is the trap. The tenancy policy is written as an all-purpose deny, but
under `combine: 'and'` a policy that fails to match still votes `defaultEffect`,
and `defaultEffect` is `deny`. A deny-only policy that is meant to be silent
when it does not fire has to be NotApplicable, not merely unmatched. The ways to
make it so each remove the guard. Targets and rule shapes cannot read
attributes: `targets` that leave out this read, or a shape narrowed until
`ruleTargetsMatch` fails, leave out the same read in another tenant too, so the
guard never runs. Change `combine` to `'allow-overrides'` and `ownership`
returns `true` first and the scan stops, for an owner's post in another tenant
as well.

Write the guard as the condition that lets a request in, an allow under `'and'`,
on the pairs the other policies grant:

```ts
const tenancy: AccessControl.IPolicy = {
  id: 'tenancy',
  name: 'Never cross a tenant boundary',
  algorithm: 'deny-overrides',
  rules: [
    {
      id: 'same-tenant',
      effect: 'allow',
      priority: 10,
      actions: ['read'],
      resources: ['post'],
      conditions: {
        all: [{ field: 'subject.attributes.tenant', operator: 'eq', value: '$resource.attributes.tenant' }],
      },
    },
  ],
}
```

The read in `acme` is allowed by both policies, and the same read in another
tenant is denied by `tenancy`. Keep its actions and resources to the pairs
something else grants. On a pair only `tenancy` covers, its allow is the only
vote, so `*`/`*` here would allow every request inside a tenant, a `delete`
included.

### B. Denylist and timeout, showing the absent-attribute trap

```ts
const membership: AccessControl.IPolicy = {
  id: 'membership',
  name: 'Members may post unless timed out',
  algorithm: 'deny-overrides',
  rules: [
    {
      id: 'not-banned',
      effect: 'allow',
      priority: 0,
      actions: ['sendMessages'],
      resources: ['message'],
      conditions: {
        all: [
          { field: 'subject.attributes.groups', operator: 'exists' },
          { field: 'subject.attributes.groups', operator: 'not_contains', value: 'banned' },
        ],
      },
    },
    {
      id: 'timed-out',
      effect: 'deny',
      priority: 10,
      actions: ['sendMessages'],
      resources: ['message'],
      conditions: {
        all: [{ field: 'subject.attributes.timedOutUntil', operator: 'after', value: '$environment.now' }],
      },
    },
  ],
}
```

Request A — `groups: ['members']`, no `timedOutUntil`, engine-injected
`environment.now`:

- `not-banned`: `exists` on an own property → `true`; `not_contains` on
  `['members']` → `!includes('banned')` → `true`. Matched (allow).
- `timed-out`: operand `$environment.now` resolves to a number, so the guard
  passes; field `subject.attributes.timedOutUntil` resolves to `null`;
  `toEpoch(null)` → `NaN`; `Number.isFinite(NaN)` → `false`. Not matched.
- `deny-overrides`: no deny, first allow wins → **allow**.

Request B — same subject, `timedOutUntil: <5 minutes from now>`:

- `timed-out` matches, `deny-overrides` returns it → **deny**, reason
  `Denied by rule "timed-out"`.

Request C — a subject whose `groups` attribute was never populated:

- `exists` → `false`, so `all` short-circuits and `not-banned` does not match.
  Without the `exists` guard, `not_contains` alone would have returned `true`
  for the absent field (§8) and granted. The `exists` leaf is the whole reason
  this rule is safe.
- `timed-out` does not match either. No rule matched, so `deny-overrides`
  returns `defaultEffect`. The policy is **applicable** (both rules
  shape-match), so it casts that vote — a deny under the default engine config,
  and an allow with `failOpen: true` raised under `defaultEffect: 'allow'`.

### C. An oversized attribute, traced through Indeterminate

```ts
const denyBots: AccessControl.IPolicy = {
  id: 'p-deny-bots',
  name: 'deny bots',
  algorithm: 'first-match',
  rules: [
    {
      id: 'r-deny',
      effect: 'deny',
      priority: 10,
      actions: ['*'],
      resources: ['*'],
      conditions: { all: [{ field: 'environment.userAgent', operator: 'matches', value: 'curl' }] },
    },
  ],
}
```

Request: `environment.userAgent` is 2052 characters — a header the caller
controls, which no catalog validator ever sees.

1. `indexPolicy(denyBots)`: `conditionsMayThrow` sees `operator === 'matches'`
   and sets `mayThrow = true`. The rule has a wildcard action *and* resource, so
   it lands in `wildcardBoth`; `precomputed` stays empty.
2. `evaluatePolicyFast` reaches the `mayThrow` branch and delegates to
   `evaluatePolicy`.
3. `evaluatePolicy`: `policyApplies` → `true` (no targets);
   `ruleTargetsMatch` → `true` (`*`/`*`). `ruleApplies` → `evalConditionGroup` →
   `all` → `evalCondition`.
4. `evalCondition`: the pattern `'curl'` is a literal string, so no
   `IAM_CONDITION_USER_SOURCED_PATTERN`; the operand guard passes
   (`OPERAND_TYPES.get('matches') === 'string'`); dispatch to `evalMatchesOp`,
   passing `cond.field` (`'environment.userAgent'`) as its `field` argument.
5. `evalMatchesOp`: both sides are strings; the pattern is under 128 characters;
   `f.length === 2052 > MAX_REGEX_INPUT_LENGTH` → throws `IamError` with code
   `IAM_CONDITION_REGEX_INPUT_TOO_LARGE`, `{ field: 'environment.userAgent',
   length: 2052 }` — the real field is already in hand, no separate rethrow
   step. The regex is never compiled — the cache is untouched.
6. `evaluatePolicy` does not absorb it — `rulesAbstainOnThrow` is false, since
   `p-deny-bots` is not `__rbac__` and carries a deny — so it propagates.
7. `safeEval` catches, calls `safeErrorReport(onPolicyError, err, policy)`, sees
   `policyHasDenyRule(policy) === true`, and returns
   `{ allowed: false, effect: 'deny', policy: 'p-deny-bots', reason: 'Policy evaluation error - denied (indeterminate)' }`.
   The decision names the policy, as `explain()` does; before 6.1.0 it named none,
   so a development deny cast this way could not be traced.
8. Final verdict: **deny**, under every `combine`, and under
   `defaultEffect: 'allow'` as well. The padded header cost the attacker the
   request instead of buying one.

Had the rule been an allow instead, step 7 would have taken the other arm and
cast `defaultEffect` — still applicable, still not skippable.

---

## 12. Invariants and things that will bite

- **Under `first-applicable`, whatever is first decides — including a policy
  nobody wrote.** The generated `__rbac__` policy goes last
  (`firstApplicableOrder`); anything that reorders the list, in `loadAllPolicies`
  or in an adapter, changes verdicts. The other two combines fold commutatively,
  so order moves only the reported `reason`/`policy` there.
- **A silent policy still votes.** "Applicable but no rule fired" is
  `defaultEffect`, not abstention. Only NotApplicable is skipped. Under
  `combine: 'and'` with `defaultEffect: 'deny'`, an over-broad `*`/`*` deny rule
  that does not fire denies everything.
- **A rule's `conditions` is a required object, and the fast path must know
  that.** `conditionsMayThrow` read a non-object node as a leaf that cannot
  throw, so `evaluatePolicyFast` scanned a policy the interpreter refuses; on a
  residual policy under `allow-overrides` it returned the first allow and
  production allowed what development denied. Anything that is not an object is
  a throw site, at the top of a rule's tree and inside a group body.
- **A non-finite `rule.priority` is Indeterminate under the two ranking
  algorithms.** Ranking it as `0` is not a safe default — it is the lowest
  meaningful rank, so a mistyped deny loses to any allow above `0` and the deny
  is gone. Refuse it at policy level, after the NotApplicable tests, or the two
  evaluators refuse different requests.
- **An unrecognised `rule.effect` is Indeterminate, not an abstention.** A row
  spelled `'DENY'` is refused by the write path and by the shipped adapters'
  reads, but not from a memory seed or a custom adapter. Abstaining looks safe on a policy whose only rule carries it, and inverts the
  moment that rule has a sibling allow. Same for the combining algorithm and the
  condition operator: refuse, do not guess.
- **`false` from a condition is not fail-closed.** It is fail-closed for an
  allow rule and fail-open for a deny rule and for anything inside a `none`.
  This is why every unanswerable condition throws. If you add an operator, give
  it a fixed verdict only when that verdict is correct for both effects.
- **Index a lookup table with `Object.hasOwn`, never a bare `[key]`.** `ops`,
  `combiners` and any table keyed by a string off a stored row are object
  literals, so every `Object.prototype` member is a function on them.
  `typeof value === 'function'` does not separate a real entry from an
  inherited one; only own-property narrowing does. `resolve` already applies
  this per path segment, and `BLOCKED_SEGMENTS` names the same three keys.
- **Adding an operator means five edits**: `AccessControl.Operator`, `ops`,
  `CONDITION_OPERATORS` in `validate.libs.ts`, `OPERAND_TYPES` (or
  `VALUELESS_OPERATORS`), and the `conditionMayThrow` classification if it can
  throw. Its operand also needs a branch in `schema.ts` when it has a fixed type.
  Miss `CONDITION_OPERATORS` and `validatePolicy` and the JSON schema refuse the
  operator; miss `OPERAND_TYPES` and it answers a fixed verdict for
  wrongly-typed operands; miss `conditionMayThrow` and the fast path can decide a
  policy the interpreter refuses.
- **The index memo is keyed on the rules array**, with the array's `length` and
  the policy's `algorithm` recorded alongside. Swapping the array is honoured;
  so is any in-place edit that changes the length, or an algorithm change. The
  public wrappers also drop the memo when the array holds other rules than at
  their last call (§4), so a rule replaced by index, a splice or a reorder is
  seen through them. Only a field edited inside a rule *object* is **not** seen,
  by the memo or by the wrappers. `indexPolicy` called directly checks the
  length and the algorithm alone.
- **Do not import `ops` or `regexCache`.** They are excluded from the barrel on
  purpose. `ops.eq = () => false` retires every `eq` deny rule in both modes,
  and a mutable shared `regexCache` lets a caller seat a permissive `RegExp`
  under a pattern a deny rule relies on. Use `iamClearRegexCache()` for the one
  legitimate need. `iamGetCachedRegex` hands out a new `RegExp` on each call, not
  the cached one, so `compile()` on what it returns changes no check.
- **Use `evalCondition`, not `evaluateOperator`, anywhere a result is shown to a
  human.** The raw operator table skips the `$`-pattern refusal, so an explain
  trace built on it reports a condition as satisfied that the engine refused.
- **`environment.now` is injected when absent or `null`.** By the engine and, since
  6.1.0, by `iamEvaluate`, `iamEvaluatePolicy`, `iamEvaluatePolicyFast` and
  `explainEvaluation`, all through `ensureEnvNow`. Call the raw `evaluate` without
  one and `after`/`before` against `$environment.now` throws
  `IAM_CONDITION_OPERAND_TYPE` (a `$`-reference that resolved to nothing) —
  Indeterminate, not `false`.
- **Negated operators are permissive on absent fields.** `neq`, `nin` and
  `not_contains` hold when the field is missing. In an *allow*, guard them with
  `exists` in the same `all`, so a request that lacks the field is not let in.
  Never guard a *deny* that way: a deny with a negated operator already fires on
  a missing field, and the guard turns it off for every check that does not
  carry the field, so a guard that passes no resource attributes lets a
  non-owner delete the owner's document. For a deny, give the check the record
  (the resource's `attributes`, or a guard's `getResourceAttributes`) or check
  again in the handler with the loaded row.
- **`{ any: [] }` never matches** and `{ all: [] }` / `{ none: [] }` / `{}`
  always do. An adapter that writes an empty `any` for "no conditions" disables
  every rule it touches.
- **Some rows reach this module unchecked.** A policy is validated when it is
  saved and again when a shipped adapter reads it, and `policyCombine` by the
  engine constructor. A memory seed, a custom adapter's row and a direct
  `iamEvaluate` call get no check at all. That is the premise behind every guard
  here: the unknown-algorithm throw, the positive effect tests, the operand-type
  guard and the `mayThrow` delegation.
