# Core: the engine

`src/core/engine/` is the runtime every authorization question goes through.
It owns the public `IamEngine` class, the five caches in front of the adapter,
the compiled lookup table and its rebuild lifecycle, the hook bus, and the
fail-closed contract. This document covers the engine's own surface — every
config option, every decision method, what each mode actually does differently,
and every place the engine denies rather than throws. The table's internal
layout (wildcard buckets, role grants, `CompiledTable` field by field) lives
in [`compiled-engine-explained.md`](../compiled-engine-explained.md) and is
linked, not repeated.

---

## 1. File map

| File | Owns |
| --- | --- |
| `engine.ts` | The `IamEngine` class: config validation, mode branch, verdict path, hooks, the compiled-table lifecycle |
| `engine.types.ts` | `IamEngineTypes` — `IConfig`, `IHooks`, `IAdmin`, `IInvalidator`, `IMutationEvent`, `IHealth`. Type-only |
| `engine.libs.ts` | `enrichSubjectWithScopedRoles`, `scopeCovers`/`scopeAncestors`, `ensureEnvNow`, single-flight helpers, `createAdmin` |
| `engine.loaders.ts` | `loadPolicies`, `loadRoles`, `loadRbacPolicy`, `loadAllPolicies`, `resolveSubject` — cache-fronted adapter reads |
| `engine.invalidation.ts` | `invalidateAll/Policies/Roles/Subject`, `applyInvalidateEvent`, the cache + in-flight bags |
| `engine.bound.ts` | `withTransaction`'s facade: fresh caches, buffered invalidation, buffered mutation events |
| `engine.lifecycle.ts` | `preloadEngine`, `runHealthCheck`, `disposeInvalidator` |
| `engine.hooks.ts` | `safeHookCall`, `emitMetrics` — both swallow user throws |
| `engine.stats.ts` | `statsSnapshot`, `resetStats`, `aggregateCacheHitRate` |
| `compiled/compiled.compile.ts` | `compileTable()` — the bake |
| `compiled/compiled.lookup.ts` | `lookup()`, `flatVotes`, `rbacVote`, `residualVotes` — request time |
| `compiled/compiled.types.ts` | `CompiledTable`, `CellKind`, `DynamicPolicyGroup`, `RbacGrant` |
| `compiled/compiled.patterns.ts` | `PatternMap` — finds the wildcard role grants that match a request |

The public barrel (`src/core/engine/index.ts`) exports exactly eight names:

```ts
export { IAM_MAX_TABLE_PAIRS } from './compiled/compiled.types'
export { IamEngine, iamEngine, iamFlushSharedCaches } from './engine'
export type { Bound } from './engine.bound'
export { scopeAncestors as iamScopeAncestors, scopeCovers as iamScopeCovers } from './engine.libs'
export type { IamEngineTypes } from './engine.types'
```

---

## 2. Construction

```ts
import { IamEngine } from '@gentleduck/iam'

const engine = new IamEngine({
  adapter,
  mode: 'production',
  defaultEffect: 'deny',
  cacheTTL: 60,
})
```

`iamEngine(config)` (`engine.ts`) is the same thing for callers who prefer
a function. It forwards the config unchanged and propagates every construction
throw — it does not swallow them.

### 2.1 Every option

All fields live on `IamEngineTypes.IConfig` (`engine.types.ts`).

| Option | Default | What it changes at runtime |
| --- | --- | --- |
| `adapter` | *(required)* | The store every loader reads. Also the only thing `withTransaction` swaps. |
| `mode` | `'production'` | `'production'` returns bare booleans and runs only the compiled table. `'development'` returns `IDecision`, runs the interpreter alongside the table, and enables `explain()`. See §4. The constructor refuses any other value; see §2.2. |
| `defaultEffect` | `'deny'` | The vote cast when a source is applicable but no rule fired. `'allow'` requires `allowFailOpen`. |
| `allowFailOpen` | `false` | Opt-in gate for `defaultEffect: 'allow'`, in **both** modes. |
| `policyCombine` | `'and'` | Cross-policy fold. `'and'` → every applicable vote must allow; `'allow-overrides'` → any allow wins; `'first-applicable'` → interpreter only. |
| `cacheTTL` | `60` (seconds) | TTL for all five LRU caches *and* the compiled table. `0` means "do not cache": every LRU entry is expired the moment it is written, and the compiled table is rebuilt on every request. Non-finite or negative values throw from `IamLRUCache`'s constructor. |
| `maxCacheSize` | `1000` | Subject-cache capacity only. The other four caches are hard-coded single-entry (`engine.ts`). Non-finite or `< 1` throws from `IamLRUCache`'s constructor. |
| `maxPolicies` | `10_000` | Ceiling on `listPolicies()` results. Over-cap throws at cache fill, not per request. |
| `maxRoles` | `10_000` | Same for `listRoles()`. |
| `adapterTimeoutMs` | `5_000` | Per-adapter-call timeout, enforced with a fresh `AbortController` per call. Covers the decision path *and* every `engine.admin` call, read or write; a write cannot take the signal, so the timeout frees the caller while the write runs on. `0` disables. The transaction-bound admin is deliberately unbounded — see §5.4. |
| `hookTimeoutMs` | `5_000` | Bound on a promise a hook returns. `0` waits indefinitely. A `beforeEvaluate` that times out fails the evaluation through `onError` and denies; `afterEvaluate`, `onDeny`, `onError` and `onMutation` are logged and left running while the call returns; `onMetrics` and `onPolicyError` are never awaited. A hook that returns synchronously starts no timer. Applies on the transaction path too, where `pending.flush()` drains `onMutation`. |
| `maxConcurrentSubjectLoads` | `512` | Ceiling on concurrent *distinct, never-before-cached* subject loads. `0` restores unbounded. |
| `hooks` | `{}` | `beforeEvaluate`, `afterEvaluate`, `onDeny`, `onError`, `onPolicyError`, `onMetrics`, `onMutation`. See §8. |
| `invalidator` | *(none)* | Cross-instance pub/sub. Constructor-only; use `setInvalidator` to attach later. |
| `scopeMode` | `'flat'` | `'hierarchical'` makes a dotted scope a path: a grant at `org-1` reaches `org-1.team-2.repo-3`. Applies to **both** kinds of scope — the one an assignment carries and the one a role/permission declares. |
| `scopeCombine` | `'union'` | Under `'hierarchical'` only. `'union'` ORs every matching ancestor level; `'override'` applies only the most specific matching level. |

Two defaults are worth flagging because they changed and the change is visible
in behaviour, not just in types.

`mode` defaults to `'production'`. It used to default to `'development'`, so a
consumer who never set it ran a production authorization engine that allocated a
full `IDecision` on every call; rich objects are now opt-in
(`engine.types.ts`, CHANGELOG entry `8c131a4`).

`maxConcurrentSubjectLoads` defaults to `512`, not `0`
(`DEFAULT_MAX_CONCURRENT_SUBJECT_LOADS`, `engine.ts`). At `0` the cap was a
safety limit that protected nobody: a burst of cold subjects was let through by
default, and only an operator who had already read about it was protected.

### 2.2 What the constructor refuses

The constructor first reads the config by name (`readEngineConfig`,
`engine.config.ts`), then runs eleven checks in its body, plus two more inside
`IamLRUCache`'s own constructor when the caches are built. All of them are
boot-time, so a bad config is a failed start rather than a surprise on the first
request.

| Condition | Throws |
| --- | --- |
| the config is not an object | `IamError: IAM_ENGINE_INVALID_CONFIG` (`field: 'config'`) |
| a key the engine does not read, such as a misspelt option | `IamError: IAM_ENGINE_INVALID_CONFIG` (`field` the key, `got: 'unknown option'`, `nearest` the option it was most likely meant as) |
| a hook written at the top level, such as `onDeny` | `IamError: IAM_ENGINE_INVALID_CONFIG` (`field` the key, `nearest: 'hooks'`) |
| `hooks` neither an object, `null` nor `undefined` | `IamError: IAM_ENGINE_INVALID_CONFIG` (`field: 'hooks'`) |
| a hook the engine does not call, a method of a hooks class included | `IamError: IAM_ENGINE_INVALID_CONFIG` (`field: 'hooks.<key>'`, `got: 'unknown hook'`, with `nearest`) |
| a hook that is neither a function nor `undefined`, `null` included | `IamError: IAM_ENGINE_INVALID_CONFIG` (`field: 'hooks.<key>'`) |
| `mode` not in `VALID_MODES` | `IamError: IAM_ENGINE_INVALID_CONFIG` (`field: 'mode'`) |
| `policyCombine` not in `VALID_POLICY_COMBINES` | `IamError: IAM_ENGINE_INVALID_CONFIG` (`field: 'policyCombine'`) |
| `mode: 'production'` + `policyCombine: 'first-applicable'` | `IamError: IAM_ENGINE_POLICY_COMBINE_INCOMPATIBLE` |
| `allowFailOpen` present and no boolean, or `defaultEffect` not `'allow'`/`'deny'` | `IamError: IAM_ENGINE_INVALID_CONFIG` (`field: 'allowFailOpen'` / `'defaultEffect'`) |
| `defaultEffect: 'allow'` without `allowFailOpen: true` | `IamError: IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED` |
| `maxPolicies` / `maxRoles` non-finite or `< 1` | `IamError: IAM_ENGINE_INVALID_CONFIG` |
| `adapterTimeoutMs` non-finite, `< 0` or `> 1_073_741_823` | `IamError: IAM_ENGINE_INVALID_CONFIG` |
| `hookTimeoutMs` non-finite, `< 0` or `> 2_147_483_647` | `IamError: IAM_ENGINE_INVALID_CONFIG` |
| `maxConcurrentSubjectLoads` non-finite, or neither `0` nor `>= 1` | `IamError: IAM_ENGINE_INVALID_CONFIG` |
| `cacheTTL` non-finite or negative | `IamError: IAM_CACHE_CONFIG_INVALID` (`field: 'ttlMs'`), from `IamLRUCache` |
| `maxCacheSize` non-finite or `< 1` | `IamError: IAM_CACHE_CONFIG_INVALID` (`field: 'maxSize'`), from `IamLRUCache` |
| `scopeMode` not in `VALID_SCOPE_MODES`, `null` included | `IamError: IAM_ENGINE_INVALID_CONFIG` (`field: 'scopeMode'`) |
| `scopeCombine` not in `VALID_SCOPE_COMBINES`, `null` included | `IamError: IAM_ENGINE_INVALID_CONFIG` (`field: 'scopeCombine'`) |

Up to 6.0.0 the engine spread its config, so an option a class getter or
`Object.create(defaults)` gave was lost, and a misspelt key, a hook at the top
level, a misspelt hook or one that was no function was ignored, each leaving a
default in place that could widen access. A `null` `scopeMode` or
`scopeCombine` was read as unset, and each default is the wider choice
somewhere. `createIam()` refuses its input the same way: one that is not an
object (`field: 'createIam'`), and any key but `actions`, `resources`,
`scopes`, `roles` and `context`. An engine option written there, such as
`scopeCombine: 'override'`, is refused with a message that it goes to
`createEngine`; 6.0.0 ignored it and kept the default.

The `policyCombine` guard exists because neither evaluator refuses an unknown
value: the interpreter falls through to `first-applicable` — the most permissive
of the three — and the compiled table folds it as `'and'`. A typo, or a value read from a config file
rather than written in TypeScript, silently lost deny-overrides semantics. A
guide in this repo once recommended `policyCombine: 'or'`, which turned a deny
into an allow for anyone who followed it (`policy-combine-validation.test.ts`).

`scopeMode` and `scopeCombine` are guarded for exactly the same reason, and
`scopeCombine` is the sharper of the two. Both branch on one literal and fall
through on anything else: `scopeMode` falls through to `'flat'`, which is
narrower, but `scopeCombine` falls through to `'union'`, which is **wider**. A
subject holding `admin` at `org-1` and `viewer` at `org-1.team-a`, checked at
`org-1.team-a`, gets `['viewer']` under `'override'` and `['admin', 'viewer']`
under anything that is not the exact string `'override'`. One mistyped
character in a config file was a privilege escalation
(`scope-config-guards.test.ts`).

`mode` is guarded for the same reason, and its fall-through is the one an
operator is least likely to notice. Every site compares `this._mode ===
'production'`, so `'prodution'` selects development everywhere at once:
`check()` stops answering a bare boolean and answers an `IDecision` instead —
an object that is **truthy even when it denies**, so `if (await
engine.check(...))` admits every deny at the call site while TypeScript still
types the result `boolean`. `explain()` also becomes callable, handing policy
ids, rule ids and condition values to whatever calls it, and the
`mode: 'production'` + `policyCombine: 'first-applicable'` check below is
bypassed, because the typo is not the string it compares against
(`mode-config-guard.test.ts`).

The non-finite guards exist for the same class of reason: `NaN > x` is always
false, so a `NaN` limit silently disables the bound rather than failing.

With `defaultEffect: 'allow'` accepted, the constructor also emits an
unconditional `console.warn` naming the fail-open configuration, so an operator
searching the logs for one always finds it.

`mode: 'development'` warns for the same reason, and it is the sharper of the
two. Under `defaultEffect: 'allow'` a deny still answers `false`; in development
`check()` and `authorize()` answer an `IDecision`, and **an object is truthy
even when `allowed` is `false`**. So `if (await engine.check(...))` allows every
request, including every deny. Read `.allowed`, or call `can()`, which is a
boolean in both modes. `explain()` also becomes callable and returns policy
internals.

That warning is latched for the process rather than emitted per engine: it
states a static configuration fact, and one findable line is what a log search
needs. Note the shape of the trap - `policyCombine: 'first-applicable'` is
refused in production, so choosing that combine chooses this mode with it.

Three more, for the same reason. `adapterTimeoutMs`, `hookTimeoutMs` and
`maxConcurrentSubjectLoads` all read `0` as "off", and each one turned off is a
fail-closed mechanism: with a timeout, an adapter that stops answering makes
`can()` **deny**; with `0` it hangs the check instead, forever. A hook whose
promise never settles does the same to the evaluation. An unbounded subject
loader never sheds a cache-miss burst.

The non-finite guard beside them does not catch this, and cannot: `0` is a legal
value and a documented one. What makes it worth a line is that **`Number('')` is
`0`** - an environment variable that is *set but empty* lands on the off switch,
while an *unset* one gives `NaN` and is refused. Each option warns once per
process, naming what stops happening.

### 2.3 `TMode` is a type argument, not a setting

```ts
// Runs in PRODUCTION. `check()` is typed to return IDecision and returns a boolean.
const e = new IamEngine<A, R, Ro, S, 'development'>({ adapter })
```

`IConfig.mode` is optional, so naming `TMode` in the type arguments does not set
it. Reading `.allowed` off the boolean yields `undefined` — falsy — so the
mismatch shows up as assertions that quietly pass rather than as a crash. Four
E2E suites were written that way. Making `mode` required whenever `TMode`
excludes `'production'` needs a conditional type on the constructor parameter
that TypeScript cannot then carry through `withTransaction`'s config spread, so
the behaviour is pinned by `mode-type-argument-does-not-set-mode.test.ts`
instead. **Always pass `mode` explicitly.**

The constructor cannot catch that mismatch — `mode` is absent, not wrong, and
absent is a documented default. It does catch the adjacent mistake: a `mode`
that is present and misspelled is refused at boot (§2.2).

---

## 3. The decision API

| Method | Signature | Returns | Invalid `subjectId` |
| --- | --- | --- | --- |
| `can` | `(subjectId, action, resource, environment?, scope?)` | `Promise<boolean>` — always, in both modes | `false`; `afterEvaluate`, `onDeny` and `onMetrics` fire, `onError` does not |
| `check` | `(subjectId, action, resource, environment?, scope?)` | `Promise<ModeResult<TMode>>` — `boolean` in production, `IDecision` in development | `false` / `IDecision{failure:'input'}` |
| `authorize` | `(request: IAccessRequest)` | `Promise<ModeResult<TMode>>` | n/a — takes a resolved `ISubject` |
| `permissions` | `(subjectId, checks[], environment?, opts?)` | `Promise<ModePermissionMap<TMode,…>>` | **throws** |
| `explain` | `(subjectId, action, resource, environment?, scope?)` | `Promise<Explain.IResult>` | **throws** |
| `getEffectiveRoles` | `(subjectId, scope?)` | `Promise<readonly TRole[]>` | `[]` |

`subjectId` is valid when it is a string of length 1–1024. The cap is not
cosmetic: it bounds URL length on the HTTP adapter, key length on Redis, and
JSON column size on SQL.

It must also be well-formed text, with no half of a surrogate pair on its own.
Postgres, MySQL, SQLite and Redis keep an id as UTF-8, where such a half becomes
U+FFFD, so `x\uD800`, `x\uDBFF` and `x\uFFFD` are one subject to them, and each
would read the roles and attributes kept for the others. `resolveSubject`
(`engine.loaders.ts`) refuses such an id with `IAM_VALIDATION_FAILED` before it
asks the adapter: `can`, `check` and `permissions` deny and report it to
`onError`, and `explain` and `getEffectiveRoles` reject with it. The test runs
only when the subject cache misses, after the in-flight lookup, since such an id
is never cached, so a cached check costs nothing more. The helpers are in
`src/shared/well-formed.ts`. They use `String.prototype.isWellFormed` where the
runtime has it, and a regex on Node 18, which lacks it.

It must not hold U+0000 or start with U+FEFF or U+FFFE either, and the refusal
says so in a message of its own. Node's `node:sqlite` reads a text only up to U+0000, which
Postgres refuses, and `bun:sqlite` drops a U+FEFF or U+FFFE at the start of a
text it binds, so on Drizzle over `bun:sqlite` a check for `\uFEFFbob` read the
grants and attributes of `bob`. `isKeepableText` asks for both. The walks over
stored policies and roles still ask `isWellFormedText` alone, so a row 6.0.0
stored with such text stays readable. A check denied for such an id, or for half
a surrogate pair, says `failure: 'input'`, as for an empty id: `failureOf`
(`engine.ts`) labels a failed load that way when `isKeepableText` refuses the id,
so an alert on `'resolution'`, the label of an outage, does not fire for it.

Every place a check denies after a failure turns the failure into an `Error`
through `readableRejection` (`engine.libs.ts`). It reads the fields a reader
reaches for (`name`, `message`, `code`, `meta`) once, inside a `try`, and a value
that throws there, a proxy or an error with a throwing getter, becomes
`IAM_ENGINE_REJECTION_UNREADABLE`. `failureOf` and `refusedWrite` catch a throw
of their own as well: `'resolution'`, and "may have written". Before, such a value
threw again inside the catch, so `can()` rejected, and from the late clear of an
admin write it was a rejection nobody handled, which ends Node
(`a-rejection-nobody-can-read.test.ts`).

A request's `scope` and `resource.id` must be well-formed too, since an app
often looks them up in its own store. Dave is banned in `org\uFFFD`: a check in
`org\uFFFD` is denied, but in 6.0.0 a check in `org\uD800` was allowed, while
the app's SQL read that scope as `org\uFFFD`. A ban granted in `org\uD800` was
kept as `org\uFFFD` and missed the same way. A resource id `\uFEFFsecret` or
`secret\u0000x` passed a deny on `secret`, while the app's lookup on SQLite read
the row `secret`. `requestProblem` (`evaluate.libs.ts`) now refuses such a scope
or resource id, and one that holds U+0000 or starts with U+FEFF or U+FFFE, on
every check, so
`can`, `check`, `authorize` and each check of `permissions` deny with
`IAM_VALIDATION_FAILED` and report it to `onError`. `explain`,
`getEffectiveRoles` and the evaluators that run without an engine throw it.

The scope is tested twice. `enrichSubjectWithScopedRoles` tests it before it
merges the roles held in that scope, since that runs before `beforeEvaluate`: a
hook that made `org\uD800` into `org\uFFFD` would pass the test after it, with
none of the roles held in `org\uFFFD` merged, a ban among them.
`requestProblem` tests it again after the hook, for a scope the hook returns.

A subject the engine did not load, one handed to `authorize` or to an evaluator
that runs without an engine, was never looked up by its id. Its `id`, each of
its `roles`, and the `role` and `scope` of each of its `scopedRoles` must be
well-formed too, and its `id` must not hold U+0000 or start with U+FEFF or
U+FFFE. Its roles
are asked only to be well-formed: they are compared with nothing a store keeps.
A subject the engine loaded skips these tests, since its id was tested before
the load, and its grants at the load: `illFormedGrantProblem`
(`src/shared/well-formed.ts`) refuses a subject when the store answers a grant
whose role or scope is not well-formed text. The memory, file and HTTP stores
keep such text as it is, and 6.0.0 granted it. No request can name such a
scope. A check with a hook tests the loaded subject as if the caller had built
it, and `explain` tests it again, so a grant left for them to find would refuse
those while the other checks allowed what its other roles grant. Refused at the
load, the subject is denied on every path alike, until the grant is revoked by
its exact text. The grant is not dropped instead, since a condition
can read a grant by its place, as `subject.scopedRoles.0.role` or
`subject.grants.0.role`.

Each test is one `isWellFormed` call, about 8 ns, and allocates nothing. A
cached `can()` with neither a scope nor a resource id costs the same as
before; one with both, for a subject holding a role in that scope, costs about
5% more. The action, the resource type and the attributes are not tested:
testing the first two as well made a cached check about 6% slower. The test
for U+0000 and a leading U+FEFF or U+FFFE adds an `includes` and a read of the
first character, about 8 ns more on Node, so a cached `can()` with both a
scope and a resource id costs about 25 ns more again, some 4%.

### 3.1 Which one to call

`can` when you want a boolean and nothing else. It is the only method whose
return type does not move with `mode`, which makes it the right choice in shared
code that must compile against either mode.

`check` when you are in development and want the reason, the rule and the
policy id. In production it is `can` with a wider return type.

`authorize` when you already hold a resolved `ISubject` — a request middleware
that resolved the subject once for several checks, or a caller injecting a
synthetic subject. It loads no subject, but it closes the one it is given over
`inherits` as `resolveSubject` does (`closedSubject`, below); `can`/`check` are
thin wrappers that resolve and then call it.

`permissions` for a UI gate: one subject, many `(action, resource)` pairs. It
resolves the subject and makes sure the compiled table is built once, then
evaluates each check through the same `_evaluateOnce` the single path uses.

`explain` for a human reading a denial. Development only.

### 3.2 `authorize`, step by step

The order matters and several steps exist because of a specific past failure.

```mermaid
flowchart TD
    A["authorize(request)"] --> B["t0 = performance.now() — only if a timing hook is wired"]
    B --> C{"req.scope, and subject.scopedRoles is not an empty list?"}
    C -->|yes| D["enrichSubjectWithScopedRoles — throws for a scope or roles that are no text"]
    C -->|no| E
    D --> E["hooks.beforeEvaluate(req) — may replace the request"]
    E --> F{"every id, the action, the type and the scope are text, and subject.roles is a list of text?"}
    F -->|no| G["throw IAM_VALIDATION_FAILED, which denies"]
    F -->|yes| H["ensureEnvNow — default environment.now AFTER the hook"]
    H --> I["_evaluateOnce(req, onPolicyError, signals)"]
    I --> J{"action or resource.type is the reserved refusal token?"}
    J -->|yes| K["deny with failure:'input', no policy read"]
    J -->|no| N["compiled table, and the interpreter in development"]
    K --> L["trailing hooks OUTSIDE the try: afterEvaluate, then onDeny if denied"]
    N --> L
    L --> M["_emitMetrics(req, allowed, t0, failOpen)"]
```

A subject the caller built gets the roles it inherits (`closedSubject` in
`engine.loaders.ts`). Its `roles` are closed over `inherits`, and with a scope
each of its `scopedRoles` too, by the rule of section 9.1. So an inherited role
that declares a scope of its own is held at that scope, also when no scoped role
given is there, and its permissions and the policies that target it apply there,
as in `can()`. Up to 6.0.0 `authorize()` held it nowhere. The roles given keep
their places and the inherited ones are appended, so a condition that reads one
by its place still finds it. A subject whose roles inherit nothing is passed on
as it is. Up to 6.0.0 there was no closure here, so a deny whose `targets.roles`
or `subject.roles` condition names an inherited role was skipped. A role nothing
defines, given or in a scoped role given, is reported to `onPolicyError` as for a
subject the engine loads (`reportUndefinedGiven`). Up to 6.0.0 it was not. The
ids come from the caller, so the engine remembers at most 1,024 ids it reported,
and past that forgets them and reports each again when it is seen.

The roles are closed at `N`, over the role list that the rows the check
evaluates were made from, after the last read (`_evaluated`). The table is
built, or under `'first-applicable'` the merged policies are loaded, and the
subject is closed over the roles they were made from, so the check reads the
list once, as 6.0.0 did. Nothing awaits between the closure, the merge of the
scoped roles and the evaluation, and the scope is read once for both
(`requestAt`): a request of a class, or a getter, could answer another scope at
each read, and the roles merged at one scope would be evaluated at another. When
the table was dropped between the read and the evaluation, as by an
invalidation, the check reads the rows again.

With `beforeEvaluate` wired, the roles are closed and the scoped roles merged
before `E` as well, against the cached role list or one read then, so the hook
sees them (`_handOver`). The engine keeps what the subject held before that, and
what the hook was handed. At `N` it closes the roles again from that, over the
rows read after the hook (`rederivedSubject`). So a role the hook pushed gets
what it inherits, and an `inherits` edge removed while the hook ran grants
nothing. A role the hook took away stays away, unless a role still held inherits
it: a role held without one it inherits only skips the denies aimed at that one,
as its rules carry the permissions of both. A hook can take any time, so a write
that landed while it ran applies to the check, published or not, and so does a
`cacheTTL` that lapsed. The scoped roles given are merged at the scope the hook
returns, so a hook that sets the scope from the host gets the roles held there,
and none of those of the scope it was called with. What the hook leaves out
takes nothing away (`pinnedRequest`): a `scope` or an `environment` it leaves out
is the one it was handed, and so are the `attributes` of a subject with the id
it was handed; set `scope` or `environment` to `undefined` to drop it. Up to
6.0.0 a scope left out was read as none, so a ban held there no longer applied,
and an environment or attributes left out lifted a deny on a field of them.
With no `subject.scopedRoles`, the grants given are merged as before, so a
scoped ban still applies to a subject the hook builds again without them, and
the conditions read those grants. A hook that then takes a role out of
`subject.roles` that only such a grant holds is refused with
`IAM_VALIDATION_FAILED` naming the role (`refuseTakenGrantRole`), as it says two
things: keep the role, or return `subject.scopedRoles` without the grant. A list it returns is read as written, by role and scope
(`grantsStillHeld`): a grant it takes out is merged no more, unless its role is
still in `subject.roles` and the scope is the one it was merged at. A role it
takes out of `subject.roles` stays out, whatever the list says. A
`subject.scopedRoles` that is no list is refused, and grants the hook adds to it
are not merged, as in 6.0.0. A subject it returns with another id keeps none of
the roles the engine added for the one it was handed, unless the hook made it a
new list of roles, and its own `subject.scopedRoles` are closed and merged.
The hook is handed `subject.grants`, the grants held at the scope, but what it
sets there is not read: the engine sets the field again from the merged grants
(`heldAsReturned`). When the hook returns `subject.scopedRoles`, each grant held
at the scope keeps its place in `subject.grants` and takes the attributes of
the grant the hook returned of the same role and scope, one whose attributes are
the same first, then the others in order, so a grant the hook marks suspended
is read suspended through both lists. For each role and scope held there the
hook must return as many grants as are held, or none: one more or one fewer
cannot be paired, and attributes nobody can read are refused as the store's
are, both with `IAM_VALIDATION_FAILED`. With none, the hook left them out while
it kept the role, so they stay as given. A grant it adds of a role and scope not
held there merges no role and is not listed. Since 6.1.0.
Roles that are not a list of text are left for the hook to repair, and closed at
`N`. The role list is then read before `J`: when it is not cached and the
adapter fails, a request with the reserved token is denied as an evaluation
error, and `onError` gets the failure.

A subject the engine loaded was closed when it was loaded. At `N` it is closed
again only when the rows were made from another role list than the one it was
closed over, as after an admin write, so a cached subject on a warm table costs
one lookup in a `WeakMap` (`closureInputsOf`) and no copy.

What this costs a check is kept small, as `authorize()` runs it on every call
where `can()` closes a subject once per load. The role list is the one the table
was made from (`built.roles`), so no list is read for it. `_handOver` reads the
cached one without a promise (`cachedRoles`), which costs a clock read. What
each role inherits is kept per role list (`closures`), so a subject that holds a
role that inherits others costs a copy of its role list, not a walk of the
graph. With a scope, the roles inherited go onto one copy of the scoped roles
given, and no loop takes an iterator. A list made at its size would hold no room
to spare, but `new Array(n)` has holes, and `enrichSubjectWithScopedRoles` would
then meet two kinds of list and allocate more on every check. So a scoped role
that inherits costs its new entries, one list, the subject and the request, and
allocates a little less than 6.0.0, which did not close it. Where a grant holds
each role it inherits (`placesOf`) is kept per role list too, and a role set in
which no role and no permission names a scope is not walked for it
(`namesAScope`), which matters where nothing is cached and every check has a new
list. A list read after an admin write is another list, so a role is closed as
written. The depth limit counts the shortest way to a role from any role held,
so a subject holding several roles is closed in one walk when one role's own way
is too long, as `resolveSubject` closes it. The closure is a method of its own
(`_evaluated`), and what it needs travels in `signals`, as does the request
evaluated (`signals.evaluated`), so a production verdict is one field. An async
function keeps all its locals at each await, so every variable of `_authorize`
and of `_evaluateOnce` makes the frame of every check bigger: what follows the
reads is in methods of its own (`_tableVerdict`, `_interpretedOnce`), and `L`
and `M` are skipped when none of `afterEvaluate`, `onDeny` and `onMetrics` is
wired: called but not folded into the check by the optimizer, they cost a
promise.

The hooks of a check that the engine loaded the subject for get a copy of it
(`detachedSubject`): every list and plain object in it is new, at any depth, an
object without a prototype included, and an object of a class is kept. The
subject is cached for `cacheTTL`, so a role a hook pushed onto the cached one
would be held on every later check of that person. `onError` gets the copy as
well, also when `beforeEvaluate` threw, and so does each check of
`permissions()`. `explain()` copies the subject whether or not a hook is wired,
since its trace hands the attributes to the caller. A subject that cannot be
copied, such as one with an attribute whose getter throws, fails the copy, and
`onError` gets one that holds the id and the roles alone (`reportableSubject`),
read so that nothing in them can throw again. Before, the copy for `onError`
threw inside the hook's wrapper, so `onError` was never called and the console
blamed it, and `permissions()` rejected with the getter's error; 6.0.0 did the
same. `beforeEvaluate`'s copy is what gets evaluated, so when it fails the check
denies, and in `can()` and `check()` `onError` gets the id alone, as for a
subject that could not be loaded.

With a hook wired that is handed the request (`beforeEvaluate`,
`afterEvaluate`, `onDeny` or `onError`), every check reads one plain copy of
the request (`plainRequest`), made at the call, before the first await:
`can()` and `check()` make theirs before they load the subject, and
`authorize()` copies the subject it is given as well, as its caller may hand
that subject to the next check. Every field is read once, every own key is
kept, a non-enumerable one too, and every list and plain object of the subject,
the resource and the environment is new, at any depth. So a role the hook
pushes, or a flag it sets in the environment or in a list it holds, changes
neither the caller's objects nor the next check, and what the caller changes in
them while the check runs does not reach the check. A list is copied into a new
plain list, its items and its own named fields, and the getters of a class
below `Array.prototype` are read once into own fields. An object of a class is
kept as it is. A value nested more than 1,024 levels deep is refused with
`IAM_VALIDATION_FAILED` (`MAX_COPY_DEPTH`), before the calls that copy it run
out of stack, and a check of `permissions()` that failed is reported with what
could be copied, an empty environment otherwise (`_reportedCheck`), so the
report cannot throw. In `permissions()` the checks share one `environment` and
may share their `attributes`, so each check gets its own copy of both whenever a
hook that is handed the request is wired, and the request `onError` gets is
copied too. What the hook returns is read once, field by field
(`pinnedRequest`), as `readField` reads it, so a getter cannot answer one scope
for the merge and another for the evaluation. With no such hook wired, what
decides the check is copied one level deep at the call (`bagRead`): the
resource read once, with its attributes, and the environment, every own key
once. A value nested deeper is read when the conditions run, as 6.0.0 read it,
so an app must not change it until the check answers. A getter that throws at
that level denies the check with no hook wired too. Nothing writes to the caller's objects: the clock goes on the engine's copy
of the environment.

The copy is made up front only for `beforeEvaluate`, since what it returns is
what gets evaluated. `afterEvaluate` and `onDeny` share one copy, made when one
of them is to run (`_fireTrailingHooks`), and `onError` gets its own when it
runs. A check that runs no hook copies nothing. The copy keeps the path it is on
rather than a map of everything copied, which halved its cost: an object that
two fields share is copied twice, and a cycle stays a cycle.

A development decision names the rule that decided it, and that rule is the one
the cached policies hold: the table and the interpreter read it on every check
until `cacheTTL` ends. So `afterEvaluate` and `onDeny` share a copy of the
decision as well (`detachedDecision`), made when the first of them runs. Its
rule is copied as the subject is, but by a loop rather than by calls
(`copiesOfStored`), as an adapter of your own may hand over `metadata` thousands
of levels deep, where calls would run out of stack and fail the check. An object
two fields of the rule share stays one object in the copy. Unlike the subject's
copy, a rule, a group or a leaf made of a class is copied too, into a plain
object: its own fields, and what the engine reads of it (`READ_OF`), read once
through the getters of its class. Kept, it was the cached rule, so a hook that
redacted it for a log changed every later check. An object of a class that the
rule holds as a value alone, such as in its `metadata`, is kept, as no check
reads it. Every rule and condition is copied before any value, so an object that
a condition holds is copied as a condition, also where the `metadata` holds it
too and comes first. Kept there, it was the cached leaf, and a write to the
copy's `metadata` changed later checks. `check()` and
`authorize()` return a copy of their own, made inside the evaluation's `try` in
`_authorize`, and the hooks' copy is made from it. So what a
hook wrote to its copy is not what the caller gets, and a rule that cannot be
copied, such as one with a getter that throws, is an evaluation error like any
other: `onError` gets it once, the check is an `'evaluation'` deny, neither
`afterEvaluate` nor `onDeny` fires, and neither call rejects. `explain()` throws
it, as it throws for a stored policy it cannot read. `can()` reads the engine's
verdict and copies nothing for itself. In `can()` and `permissions()` such a
rule fails only the hooks' copy: neither hook fires, `onError` gets the error
once per check, and the verdict stands. `onDeny` fires on that
verdict too, not on `decision.allowed`, which a hook may have written to.
`explain()` returns a copy of its whole trace (`detachedTrace`), as the deciding
rule of each policy and the list each condition expected are the stored ones.
Production's decision is made for the hooks and names no rule, so it is not
copied.

The request is checked *after* `beforeEvaluate`, so the hook may turn a list that
a catch-all route gave into text, and what the hook returns is checked as well.
The scoped roles are merged before the hook, so a scope or roles that are no text
are refused there already: the merge cannot read them, and a hook would come too
late. They are merged again after it, at the scope it returns. `explain()` and each check of `permissions()` go through the same step
(`_prepare`, `engine.ts`).

What the engine adds to a request, it adds to a copy, and a spread copies an
object's own fields only. So a request, a subject or an `environment` that is an
instance of a class is copied by `copyWith` (`engine.libs.ts`): every field it
holds and every getter of its class becomes a getter on the copy, which reads the
original through `readField` only when a condition asks for it. Otherwise its
getters would be missing from the copy, and so would a deny that asks about them
(`request-made-of-classes.test.ts`). A plain object is spread as before.

`ensureEnvNow` runs *after* `beforeEvaluate` so a hook-pinned clock (tests,
replay) survives while an ordinary request still gets a real one. It returns the
request object unchanged when `environment.now` is already set — including
`now: 0` — and only allocates on the inject path (`engine.libs.ts`). This is
what makes `before`/`after` operators and `$environment.now` work without the
caller threading a clock through every call (`engine-temporal-now.test.ts`).

The trailing hook block runs **outside** the evaluation `try`. A throwing
`afterEvaluate` must not be caught by the catch that rewrites results into a
deny; each hook is individually wrapped by `_safeHookCall` so a bug in one does
not suppress the others.

### 3.3 The reserved refusal token

Commit `3de42982` moved a refusal that used to live in the HTTP helpers into the
engine. The framework adapters turn an HTTP request into an `(action, resource)`
pair, and some requests cannot be mapped — an unmapped method, or a path this
layer and the router downstream would read differently. Both cases were
expressed by handing the engine the sentinel *string* `'unknown'` and relying on
it to match no policy.

That was never true. `'*'` matches every string, so `.on('*').of('*')` — the
ordinary shape of an admin role — turned the refusal into an allow, on exactly
the requests built to be denied. The traversal guard that refuses to resolve
`/posts/../admin/secret` handed the engine `type: 'unknown'`, and any subject
with a wildcard grant was allowed.

```ts
// src/shared/reserved.ts
export const IAM_RESERVED_REFUSAL = 'unknown'
export function iamIsReservedRefusal(value: unknown): boolean {
  return value === IAM_RESERVED_REFUSAL
}
```

The check runs in two places: `_evaluateOnce` (`engine.ts`), which `authorize`
and every check of `permissions` go through, and `explainEvaluation`
(`explain.ts`). Both produce `failure: 'input'` and the same reason string.
`_evaluateOnce` refuses before consulting any policy; `explainEvaluation`
collects the traces first and then overrides the summary, so a reader can still
see which wildcard rule *would* have matched. The denial is an answer, not an
error, so `onDeny` / `afterEvaluate` / `onMetrics` see it like any other. The
cost of reserving the token is that a resource type or action genuinely named
`'unknown'` can no longer be granted.

### 3.4 `permissions`

```ts
const map = await engine.permissions('u1', [
  { action: 'read', resource: 'post' },
  { action: 'update', resource: 'post', resourceId: 'p1' },
  { action: 'delete', resource: 'post', scope: 'org-1' },
], undefined, { telemetry: false })
```

Keys come from `iamBuildPermissionKey(action, resource, resourceId, scope)`:
`[@scope:]action:resource[:resourceId]`, with `:`, `\` and a leading `@`
backslash-escaped inside each segment. The `@` marker is what makes a
three-segment key unambiguous — without it `('read','doc','42')` and
`('doc','42',undefined,'read')` both produced `read:doc:42` and one check
answered for the other. An empty-string scope is a distinct segment, not an
absent one (`engine-permissions-key-collision.test.ts`).

Behaviour worth knowing:

- **A batch over 1024 checks throws, and so does a check whose `action`,
  `resource`, `resourceId` or `scope` is not text, or is text longer than 1,024
  characters** (`MAX_REQUEST_TEXT_LENGTH`, as for a request's scope and resource
  id). Unlike `can`/`check`, an invalid batch is a caller bug, not a fail-closed
  deny. A key is made of text, so the map would have no place for the answer
  either. Past 16,383 characters Node files every key of the map in one hash
  bucket, so one batch of long scopes cost seconds of CPU before 6.1.0.
- **The table is built up front**, alongside `resolveSubject`, so a failure to
  load or compile denies the whole batch, and is reported once, instead of
  surfacing on whichever check happened to run first. `'first-applicable'` has no
  table, so there the merged policies are loaded instead. Nothing binds the
  result — `_evaluateOnce` reads it back from where this call left it.
- **Scoped enrichment is memoised per scope** (`enrichedByScope`), so N checks
  sharing a scope rebuild the merged role list once.
- **`{ telemetry: false }`** skips the per-check `onMetrics` emission for hot UI
  gates, which saves about a tenth of the time. `afterEvaluate`/`onDeny` still
  fire.
- **A per-check throw** sets that key to `false`, fires `onError` with a request
  built for that check, and continues with the rest of the batch.
- **The verdict is only as precise as the check.** A check is evaluated against
  `{ type, id, attributes }`, and `attributes` defaults to `{}` — so a rule
  conditioned on `resource.attributes.*` sees an instance that has none. A deny
  written that way does not fire, and the key can read `true` where `can()` on
  the loaded row answers `false`. Pass the row's attributes on the check to get
  the same answer `can()` gives (`permission-map-resource-attributes.test.ts`).

### 3.5 `explain`

```ts
async explain<TSelf extends IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>>(
  this: TSelf & (TSelf extends IamEngine<any, any, any, any, 'production'> ? never : unknown),
  subjectId, action, resource, environment?, scope?
): Promise<Explain.IResult>
```

The `this` parameter is what makes `explain()` a type error on a
production-typed engine; the runtime check throws as well. An engine typed with
both modes, as a `NODE_ENV`-driven one is, may call it. The receiver is generic
so the type keeps `TMode` out of it: the class declares `out TMode`, which keeps
the published declaration files from letting an engine of either mode pass
where a production engine is expected. `../explain` is
imported lazily so production bundles never pull the explain chunk in.

`explain` applies `beforeEvaluate` (it changes the evaluation) but fires none of
`afterEvaluate` / `onDeny` / `onError` — it is read-only. It also runs the
**interpreter only**, not the compiled table, with the engine's own regex and
path caches (`this._caches`), and reports `originalRoles` plus
`scopedRolesApplied` alongside the decision. Both are the roles the decision
used: after `beforeEvaluate`, closed over `inherits` against the rows it reads,
as a check closes them. Up to 6.0.0 they were the roles from before the hook,
so a role the hook pushed was evaluated but not shown.

Commit `8a2f5146` closed two drifts between `explain()` and `can()`, both from a
hand-copy of the decision logic: `traceGroup` collapsed an empty group and an
unrecognised key to the same `false`, so explain reported a denial for a rule
`can()` allowed; and `explainEvaluation` had no `try` at all where `evaluate`
absorbs a throwing rule as Indeterminate, so an unknown operator or a
`conditions: {all: null}` raised out of the caller — a diagnostic failing on
precisely the input it exists to explain. The fallback now delegates to
`evalConditionGroup` and records the failure as `conditionError` on the rule
trace, with the policy casting the same Indeterminate vote.

Five more drifts were closed once `verdict-differential.test.ts` started
comparing `explain().decision.allowed` against `check()` on the same catalogs —
until then nothing compared the third evaluator to a verdict at all. `explain`
reported an **allow** where `can()` denied for an unrecognised `rule.effect`
(its combiner matches `'deny'` and `'allow'` positively, so a mistyped one voted
for neither) and for a non-finite `rule.priority` (it never ranked the rule that
carried one); an unknown `algorithm` fell off the end of its combiner's
switch and raised `Cannot destructure property 'effect'` out of `explain()`
itself. In the other direction it reported a **deny** where `can()` allowed,
because it evaluated the conditions of rules that do not target the request —
`ruleApplies` never does — and because it had no counterpart to
`rulesAbstainOnThrow`, the rule that lets a throwing permission abstain inside
the allow-only RBAC union.

The shape of the fix is the one the decision path already uses: `policyRefusal`
runs `evaluate`'s policy-level refusals in the same order, behind the same
rule-target test, and reports them as the Indeterminate vote `conditionError`
already produced. The rest of the copies are gone. `tracePolicy` asks
`policyApplies` whether the targets match, and hands the matched rules to
`evaluate`'s own `combiners`, so the trace cannot name another rule than the one
that decided. `traceGroup` takes a group's answer from `evalConditionGroup`, so a
condition that fails after the group is already settled no longer turns the
policy into an error that the engine never saw.

### 3.6 `getEffectiveRoles`

```ts
const roles = await engine.getEffectiveRoles('u1', 'org-1')
```

Assigned roles closed over `inherits`, plus scoped assignments matching `scope`
— the same merge `can`/`check` do internally, served from the same subject
cache. Note the asymmetry with `can`/`check`: an invalid `subjectId` returns
`[]`, but **an adapter failure rejects**. There is no try/catch around
`_resolveSubject` here, nor in `explain` — those two are the read methods that
reject rather than deny. Callers wiring either into a UI need their own catch.

It also rejects where the list would have a hole: for a `scope` that is not text,
and when the subject holds, in any scope, a role whose `inherits` cannot be read
(`assertWholeRoles`, `engine.loaders.ts`). A check does not need that last one. It
asks the table, and the table cannot be built while such a role is stored.

After the subject, it runs `_loadForChecks()`, the load every check runs: the
table, whose build runs `assertReadableRows` (with `refuseSharedIds`), or under
`first-applicable` `loadAllPolicies`, which runs the same checks. So it rejects
with `IAM_POLICY_COMPILE_FAILED`, reported to `onPolicyError`, wherever every
check denies on a stored row, as `explain()` does: a policy or role that cannot
be read, or two with one id, whoever holds them. It used to answer from those
rows: the subject's closure reads roles by id, the last of two with one id
winning, and never reads `permissions`, so it named roles the checks refuse,
such as an `admin` that a copy of `viewer` inherits. The load is from the cache
when a check has run, so it costs a read of the built table. The load also stops
at its caps, where every check denies too: `IAM_TABLE_TOO_LARGE` past
`IAM_MAX_TABLE_PAIRS`, and `IAM_ENGINE_ROW_CAP_EXCEEDED` past `maxPolicies`.
6.0.0 read no policies here, so it returned the roles in both cases.

Unlike `can`/`check`/`explain`, `getEffectiveRoles` calls
`enrichSubjectWithScopedRoles` unconditionally; the function itself returns the
subject unchanged when `scope` is absent or `''`, or nothing matches.

---

## 4. Development vs production: one verdict, two amounts of provenance

This is the part that most often surprises. **Both modes get their verdict from
the compiled table.** The modes differ in whether a second evaluator runs
alongside it.

```mermaid
flowchart TD
    A["_evaluateOnce(req)"] --> B["_getCompiledTable()"]
    B --> C{"policyCombine 'first-applicable'?<br/>(development only)"}
    C -->|yes, there is no table| D["_interpret() — evaluate(), the interpreter"]
    D --> G["{ allowed, decision }"]
    C -->|no| H["lookup(table, action, resource, req, …)"]
    H --> I{"mode?"}
    I -->|production| J["{ allowed: compiled } — done"]
    I -->|development| K["_interpret() again, with onPolicyError = undefined<br/>and its OWN signals bag"]
    K --> L{"decision.allowed === compiled?"}
    L -->|no| M["console.error + throw — caught by authorize, fail-closed deny"]
    L -->|yes| N["{ allowed: compiled, decision } — union the failOpen signals"]
```

Why it is arranged this way: production used to evaluate through the table and
development through the interpreter, so a disagreement between the two was
invisible until it reached production, where it was an *allow* against a
development run that denied. Now the table produces the verdict in both modes.
Development also runs the interpreter, because the table cannot explain itself:
`CONST_ALLOW`/`CONST_DENY` cells are a single `kind` byte and `allow` is raw
bits, so policy identity is erased at compile time. That erasure is the
optimisation.

Four details of the development run that are easy to get wrong:

1. **The explanatory run is observationally silent.** It is passed
   `onPolicyError: undefined`, because the authoritative run above already
   reported. Without that, a handler wired to an alerting pipeline pages twice
   for one bad policy, in development only. This is safe precisely because
   `onPolicyError` is notification-only: `safeEval`'s control flow is identical
   with or without a handler attached.
2. **It gets its own `signals` bag**, so a `failOpen` seen only by the
   explanatory run cannot rewrite what the authoritative path reported. Once the
   two verdicts agree, the signals take the union.
3. **A disagreement throws.** It means duck-iam has a bug. `authorize()` catches
   it and answers a generic fail-closed `'Evaluation error'` deny, which is the
   right verdict and a useless diagnostic — so the message also goes to
   `console.error`, unbounded on purpose. `unified-verdict-path.test.ts` forces a
   divergence by mocking `lookup` and pins both directions of the message.
4. **It reads the rows the table was built from**, kept beside the table (§7.1),
   and not the caches. When it read the caches, a row that changed in the store
   between the two gave a disagreement that was nobody's bug.

Production does **not** run the interpreter and therefore cannot detect a
disagreement. That asymmetry is deliberate: the second evaluator is the cost the
fast path exists to avoid, and development is where the divergence is meant to
be caught. Which is also why the divergence has to be hunted at
build time rather than waited for: `compiled-interpreter-parity.test.ts` pins
named cases, and `compiled-interpreter-shape-differential.test.ts` sweeps
instead - every rule and condition shape the audit has named, crossed with
`policyCombine`, `defaultEffect`, scope mode and the effect of the rule under
test, then every policy `targets` shape against every rule set and request form.
Both sweeps assert that the two paths agree **and** that the answers are not all
one value, and a third case re-runs the sweep against a deliberately wrong
second opinion, so a green is evidence the comparison happened rather than
evidence it compared nothing.

### What you actually give up in production

| | development | production |
| --- | --- | --- |
| `check()` return | `IDecision` | `boolean` |
| `decision.reason` | interpreter's real reason | `'Allowed/Denied (production mode; compiled table does not retain policy identity)'` |
| `decision.policy` / `decision.rule` | present | `undefined` |
| `decision.failure` | `'input'` / `'resolution'` / `'evaluation'` | not on the returned boolean; `afterEvaluate` and `onDeny` get it (§8.1). A throw inside `authorize` reaches only `onError` |
| `explain()` | available | throws |
| `afterEvaluate` / `onDeny` | fire, with full decision | **fire**, with a synthesised verdict-only decision |
| `onMetrics` / `onPolicyError` | fire | fire |
| Table/interpreter cross-check | on | off |

`afterEvaluate` and `onDeny` used to be development-only, which put a denial
log — a production concern if there is one — out of reach exactly where
operators need it. The verdict-only decision is built by `_verdictOnlyDecision`
(`engine.ts`) and **only when one of the two hooks is wired**, so an install
that leaves them unset still pays no allocation. `permissions()` fires the same
two hooks per check in both modes: with the interpreter's decision in
development, with the same synthesised one in production.

---

## 5. Fail-closed inventory

The rule: an authorization question is answered `false`; a programming or
configuration mistake throws.

### 5.1 Denies (never surface as a rejection)

| Situation | Result | Hooks |
| --- | --- | --- |
| `can()` / `check()` with a malformed `subjectId` | `false` / `IDecision{failure:'input', reason:'invalid subjectId'}` | `afterEvaluate`, `onDeny`, `onMetrics` |
| `can()` / `check()` subject resolution throws (adapter down, `listRoles` cap, load shed) | `false` / `IDecision{failure:'resolution'}` | `onError`, then `afterEvaluate`, `onDeny`, `onMetrics` |
| Anything thrown inside `authorize`'s try | `false` / `IDecision{failure:'evaluation', reason:'Evaluation error'}` | `onError`, `onMetrics`. **Not** `afterEvaluate`/`onDeny` |
| Action or resource type is the reserved refusal token | `false` / `IDecision{failure:'input'}` | `afterEvaluate`, `onDeny`, `onMetrics` |
| `permissions()` subject or policy load fails, or the table cannot be built | every key `false` | `onError` once, then `afterEvaluate`, `onDeny`, `onMetrics` per check |
| `permissions()` one check throws | that key `false`, batch continues | `onError`, then `afterEvaluate`, `onDeny`, `onMetrics` |
| A policy throws during evaluation | Indeterminate: deny if the **policy** carries any deny rule, else the `defaultEffect` vote | `onPolicyError` |
| A policy's `targets.roles` names a role nothing defines | **not a deny** — the entry matches only a subject assigned that very id. If the list names nothing else, the policy is NotApplicable for everyone else | `onPolicyError` once per pair, else one `console.warn` |
| A policy's `targets.actions` / `targets.resources` match no rule the policy holds | **not a deny** — the targets admit only requests no rule answers, which retires it | `onPolicyError` once per policy and dimension, else one `console.warn` |
| A rule's `actions` / `resources` fall outside its own policy's targets | **not a deny** — the policy fires, but that rule never does | `onPolicyError` once per policy, rule and dimension, else one `console.warn` |
| A rule's condition reads a path that can never resolve | **not a deny** — `resolve` answers `null` for every request, so the condition has one fixed answer: never true with `eq` or `in`, always true with `neq`, `nin`, `not_contains` and `not_exists`, unless the operand is `null` or a list that holds `null`, which turns each answer round, so an allow lets everyone in | `onPolicyError` once per policy, rule and path, else one `console.warn` |
| A rule's condition reads a field with an empty segment, such as `resource.attributes.tenant.` | Indeterminate on every request, for every operator: deny if the **policy** carries any deny rule, else the `defaultEffect` vote. `resolve` reads such a path as nothing, even where the request holds a key `''`, as it reads a `$` reference with one, so no request can steer it | at load, `onPolicyError` once per policy, rule and path, else one `console.warn`; at each check, `onPolicyError` as for any policy that throws |
| A rule is unreachable from its own contents (empty `actions`/`resources`, an empty `any`, `in` against an empty list) | **not a deny** — no request can reach the rule | `onPolicyError` once per policy and rule, else one `console.warn` |
| A subject holds a role nothing defines, one the engine loads or one handed to `authorize` | **not a deny** — the id stays an effective role, but its `inherits` are unwalkable, so a deny targeting a role it conferred retires | `onPolicyError` once per role id, else one `console.warn`. Past 1,024 ids the engine forgets those it reported and reports each again |
| A stored policy or role cannot be read, so the compiled table cannot be built | `false` for every request until fixed. `explain()` throws | `onError`, plus `onPolicyError` for `IAM_POLICY_COMPILE_FAILED`. Without that hook, and for anything else, one `console.error` |
| The stored rows name more than `IAM_MAX_TABLE_PAIRS` (1,000,000) pairs of an action and a resource, each entry in the index of a policy with a wildcard counted as twelve | `false` for every request until fixed, `'first-applicable'` too. `explain()` throws. The admin refuses a write that would get there | `onError` with `IAM_TABLE_TOO_LARGE`, plus one `console.error` |
| Development table/interpreter disagreement | `false` + `console.error` | `onError` |
| The adapter returns more than `maxRoles` roles or `maxPolicies` policies | `false` for every request until the cap is raised | `onError` with `IAM_ENGINE_ROW_CAP_EXCEEDED` |
| The subject holds a role that inherits another from more than 32 levels up | `false` for every request of that subject — a role list cut short would lose the denies on the role it misses | `onError` with `IAM_INHERITANCE_TOO_DEEP` |
| The request holds something else than text in `action`, `resource.type`, `resource.id`, `scope` or `subject.id` — the list a catch-all route gives, a number, an object | `false` — it equals no text, so a deny that names the value would be skipped. An id or a scope that is left out, or `null`, is none | `onError` with `IAM_VALIDATION_FAILED` |
| The request's `scope` or `resource.id` is not well-formed text: it holds half of a UTF-16 surrogate pair on its own. For a subject the engine did not load, also its `id`, a role, or the role or scope of a scoped role | `false` — a store keeps such text as U+FFFD, so a ban or a deny kept for the scope or the resource would be skipped | `onError` with `IAM_VALIDATION_FAILED` |
| The request's `scope` or `resource.id`, or the `id` of a subject the engine did not load, holds U+0000 or starts with U+FEFF or U+FFFE | `false` — `node:sqlite` reads such text only up to U+0000 and `bun:sqlite` drops a leading U+FEFF or U+FFFE, so an app's own lookup reads another row than the one a deny names | `onError` with `IAM_VALIDATION_FAILED` |
| The subject's roles are not a list of text: in `subject.roles`, in `subject.scopedRoles` when the request names a scope, or in what the adapter's `getSubjectRoles` returned | `false` — a deny that targets the role would be skipped | `onError` with `IAM_VALIDATION_FAILED` |
| `beforeEvaluate` returns such a request, or one without a `subject.roles` list | `false` — read as "no roles", it would skip every deny that targets a role | `onError` with `IAM_VALIDATION_FAILED` |

The Indeterminate contract is the load-bearing one. `voteOfThrown`
(`compiled.lookup.ts`) gives the vote a policy casts when it throws: deny when the
policy carries any deny rule, undecided otherwise. Never no vote. The deny check
is asked of the whole *policy*, not of the rules at hand: a cell holds only the
rules shaped for its action and resource, so a policy whose deny rule targets a
different cell would read as allow-only there. Asking anything narrower is what
once let production allow what development denied.

`engine-eval-error-fails-closed.test.ts` is the end-to-end guard: a deny rule
whose `matches` operator throws on an oversized user-agent header must still
deny, in both modes, *including on a fail-open engine* — which is the
discriminating case, since abstaining there would yield an allow.

The one deliberate exception is RBAC. `rbacVote` catches **per grant**, not
around the scan, because scoped/conditioned role grants are independent grants
from separate roles that only look like one policy because `rolesToPolicy` folds
them into a single allow-only `__rbac__`. Wrapping the whole loop let one
unreadable permission delete every unrelated grant in the cell, so production
denied what the interpreter allowed. Abstaining per grant is safe there
precisely because role permissions are allow-only — there is no deny to lose.

### 5.2 Throws

| Call | Throws when |
| --- | --- |
| `new IamEngine(...)` | Any of the config guards in §2.2 |
| `setInvalidator(x)` | `x` is neither `null` nor an object with `publish` **and** `subscribe` methods (`IAM_ENGINE_INVALIDATOR_SHAPE_INVALID`) |
| `explain()` | Engine is in production mode, `subjectId` is malformed, the request holds something else than text where text belongs (§5.1), the subject cannot be resolved, as for `getEffectiveRoles()` below (no catch on this path either), or the stored rows are ones the compiled table refuses: one it cannot read, or more than `IAM_MAX_TABLE_PAIRS` (§7.4) |
| `permissions()` | `subjectId` malformed, `checks.length > 1024`, or a check whose `action`, `resource`, `resourceId` or `scope` is not text, or is text longer than 1,024 characters |
| `getEffectiveRoles()` | `scope` is not text, the adapter read fails or does not answer with role ids, the subject holds a role with a chain of more than 32 levels or with an `inherits` that cannot be read, or a stored policy or role cannot be read or shares its id with another, as for `explain()`, or the checks' load passes `IAM_MAX_TABLE_PAIRS` (`IAM_TABLE_TOO_LARGE`) or `maxPolicies` (`IAM_ENGINE_ROW_CAP_EXCEEDED`) (no catch on this path) |
| `withTransaction(client)` | The adapter has no `withClient` |
| `engine.admin.*` | Input validation (see §9), validator rejection, adapter errors |
| `preload()` | The policy or role load fails, the table cannot be built, or `{ validator: true }` finds an invalid stored policy or role |

### 5.3 The fail-open signal

`lookup` and `evaluate` both thread a `signals: { failOpen?: boolean }` bag,
raised only when the verdict is **allow** and a vote for it came from the
`defaultEffect` fallback rather than a rule, or nothing voted at all. It is never
raised on a deny, and under `'allow-overrides'` it is not raised when a rule
allowed, since that allow decides on its own.

The value reaches `onMetrics` as `IMetricsEvent.failOpen`. Chart it: it is how
you detect silent policy-set breakage — a broken adapter, a mass deletion,
ReDoS-dropped rules — that the boolean verdict alone hides. Production carries
its own copy of the vote logic, where such a vote is the `UNDECIDED` bit, and
`failopen-metric-parity.test.ts` pins that the two modes report the same flag for
the same policy set.

### 5.4 A wedged adapter does not wedge the caller

`adapterTimeoutMs` bounds every adapter call the engine makes, on both sides of
the API. The decision path fails closed: `can()` answers `false`. `engine.admin`
rejects instead, with the call named — `admin.listPolicies timed out after
5000ms` — because an admin operation has no safe default answer and an operator
needs to know the call was not confirmed. Not that it did not land: see below.

Three consequences follow from the adapter contract.

A **read** takes `IReadOptions.signal`, so the abort reaches an adapter that
honours it and the query is cancelled. A **write** takes `opts.signal` too
(`IamAdapter.IWriteOptions`, since 6.1.0): a single admin write, and each row of
a batch written one at a time, gets the engine's signal combined with the
caller's own (`runWrite` in `engine.libs.ts`). Only the HTTP adapter honours it,
sending nothing once it aborted; elsewhere the timeout frees the caller while
the write runs on. Either way a rejection means "not confirmed", not "not
applied". Every admin write is idempotent by id, so a retry converges.

So a write's **cache invalidation runs whether the call resolves or throws.**
A write that timed out may be in the store already, and a cache kept over an
unknown outcome is the one failure that matters here: the store says the grant
is gone and the engine keeps answering `true` until the TTL expires. Dropping a
cache entry for a write that did not land costs one re-read; keeping one for a
write that did land is a revocation that never took effect. The batch paths
already worked this way — `settlePartialBatch` invalidates every requested row
after a batch throws part-way — and the single-row methods now do too.

That alone leaves a gap. A check that runs after the timeout and before the
write lands reads the old rows and caches them again, here and on every engine
that heard the invalidation, so a revoke that lands late was kept until the TTL.
So when an admin write that timed out settles after all, fulfilled or rejected,
the engine clears every cache again and publishes `{ kind: 'all' }` (the `late`
argument of `_withTimeout`, which `_adminCall` passes). An admin read,
`admin.get*` and `admin.list*` by its label, gets none, nor do the loaders and
`healthCheck`, as a read that lands late changes nothing in the store.
`whenSettledLate` attaches it outside `_withTimeout`, so the closures of a
loader's call hold no more than they did.

That still leaves the write the adapter gives up on itself. Its own timeout can
reject before the engine's runs out. On a write, the HTTP adapter's default
`timeoutMs` of 5,000 ties the default `adapterTimeoutMs`, whatever `retries`
says. When its first try goes out and `headers` is not a function, its timer is
set first, so it wins; a `headers` function is awaited before the timer is set,
and then the engine's fires first. Any shorter `timeoutMs` wins. The adapter
sends a write again only when it cannot have reached the server (`neverSent`: a
refused connection, a name that does not resolve), and never after a timeout or
an answer, so it gives up on a write `timeoutMs` after the try that may have
reached the server. The
engine then sees a plain failure, waits for nothing, and the server may still
apply the write. So a write that fails with no refusal, or that settles
late with one, is followed by one more clear, published, `lateWriteGraceMs`
later: twice `adapterTimeoutMs`, or 10 seconds when it is `0`. When the adapter
gives up first, the write went out at most `adapterTimeoutMs` before, so a store
still working on it may take three times what the operator allows one call. A
longer window would keep a write that did land in that time stale for longer,
and past `cacheTTL` a clear changes nothing. `refusedWrite` (`engine.libs.ts`)
decides what refused, from two lists: the codes an adapter raises before it
writes anything (`IAM_SCOPE_INVALID`, `IAM_ROLE_NOT_FOUND`, the assign-option and
id refusals, `IAM_HTTP_CIRCUIT_OPEN`), and the HTTP statuses that say the server
applied nothing (400, 401, 403, 404, 405, 409, 410, 412, 413, 415, 422, 428,
429). Anything else may have written: a timeout, an abort, a lost connection, a
5xx, a 408 or 499 from a proxy, or `IAM_HTTP_RESPONSE_TOO_LARGE` after a 2xx.
Each failure sets a timer of its own, unref'd, so it keeps no process
alive, and notes in `_lateClears` when it is due on `iamSteadyNow()`. Cloudflare
Workers drop a timer with the request that set it, so `_loaderDeps()` and
`_getCompiledTable()` call `_clearIfLate()`, which does the clear of every due
timer in its place, and the timer then finds its moment gone and does nothing.
`lateWriteGraceMs` is capped at 2,147,483,647, the longest delay `setTimeout`
waits for, and the constructor refuses an `adapterTimeoutMs` above half of it. So in an outage of the store each admin write that fails drops every
cache on every engine once more, and the checks after that read the store again,
denying while it is down. The HTTP adapter does not send a write again after a
timeout, whatever `retries` says, so its `timeoutMs` should exceed
`adapterTimeoutMs`: then the engine's timeout fires first, and its clear follows
the write's own answer instead of a guess.

The mutation event is deliberately **not** symmetric with this. `onMutation`
still fires only after a write resolves, because an audit seam that records
writes which may not have happened is worse than one that misses a write whose
fate the engine never learned. Invalidation is safe to perform speculatively;
claiming a fact is not.

The timer starts once the adapter's method has returned (`_withTimeout`), and a
method that throws before it returns a promise gives back a rejection instead
(`callAdapter`). So a method that throws at once, such as one that checks its
connection first, leaves no timer behind, and the reads started beside it in one
`Promise.all` are still held. Before, each left a promise that nothing held when
it failed, and Node ends the process on that by default. This holds for the
decision path's reads, the admin, and an admin in a transaction, whose `run`
calls `callAdapter` too. A `getSubjectGrantBoundary` that throws at once now
goes on as one that rejects: the check answers with the roles the same load
read, and the subject is not cached.

Inside a transaction the admin is unbounded on purpose. `createAdmin` takes
`withTimeout` as an option and `engine.withTransaction` does not pass it: aborting a
statement mid-transaction leaves the transaction for the caller to roll back,
and the transaction's own lifetime already bounds it.
`core/engine/__tests__/admin-adapter-timeout.test.ts` runs seventeen admin
operations (all but `updateAssignmentScope`) against an adapter that never
answers, and pins the exclusion so it stays a decision.

---

## 6. The caches

Six caches, five of them `IamLRUCache` instances built in the constructor
(`engine.ts`), plus the compiled table which is a plain field.

| Cache | Key | Capacity | Expires at | Filled by |
| --- | --- | --- | --- | --- |
| `_policyCache` | `'all'` | 1 | `now + cacheTTL` | `loadPolicies` |
| `_roleCache` | `'all'` | 1 | `now + cacheTTL` | `loadRoles` |
| `_rbacPolicyCache` | `'rbac'` | 1 | with the role list it was built from | `loadRbacPolicy`, for `explain()` and `'first-applicable'` |
| `_mergedPolicyCache` | `'merged'` | 1 | with the first of the role and policy lists to lapse | `loadAllPolicies`, for the same two |
| `_subjectCache` | `subjectId` | `maxCacheSize` | at the grant boundary, or with the role list it was resolved against | `resolveSubject` |
| `_compiledTable` | — | 1 | with the first of the role and policy lists to lapse | `_rebuildCompiledTable` |

```mermaid
flowchart LR
    ADAPTER["adapter"] --> PC["policyCache 'all'"]
    ADAPTER --> RC["roleCache 'all'"]
    ADAPTER --> SC["subjectCache subjectId<br/>notAfter = min(grantBoundary, expiryOf(roles))"]
    RC --> SC
    RC --> RBAC["rbacPolicyCache 'rbac'<br/>notAfter = expiryOf(roles)"]
    PC --> MERGED["mergedPolicyCache 'merged'<br/>notAfter = expiryOf(policies, rbacPolicy)"]
    RBAC --> MERGED
    PC --> TABLE["_compiledTable<br/>expiresAt = expiryOf(roles, policies)"]
    RC --> TABLE
    MERGED --> INTERP["explain() and 'first-applicable'"]
    TABLE --> LOOKUP["lookup(), and development's interpreter"]
```

`_rbacPolicyCache` and `_mergedPolicyCache` hold the roles turned into policy
rules, which only the interpreter reads. `explain()` and `'first-applicable'` are
the two that need them, and neither runs in production, so `stats.get()` reports
`rbacPolicy` and `mergedPolicies` as zero there. An ordinary development check
leaves them alone too: its interpreter reads the rows kept beside the table.

### 6.1 A derived cache is never fresher than its oldest input

This is the invariant that five separate fixes converge on. `IamLRUCache.set`
takes an optional `notAfter`:

```ts
setLoaded(key: string, value: V, notAfter: number | undefined, lapsesBy: number | undefined): void {
  this.delete(key)
  const now = Date.now()
  const steady = iamSteadyNow()
  let expiresAt = now + this._ttl
  let lapsesAt = steady + this._ttl
  if (notAfter !== undefined && Number.isFinite(notAfter) && notAfter < expiresAt) {
    if (notAfter <= now) return      // already past — store nothing at all
    expiresAt = notAfter
    lapsesAt = steady + (notAfter - now)
  }
  if (lapsesBy !== undefined && lapsesBy < lapsesAt) {
    if (lapsesBy <= steady) return
    lapsesAt = lapsesBy
  }
  …
}
```

`set(key, value, notAfter?)` is `setLoaded` with no `lapsesBy`. `notAfter` only
ever *shortens* an entry. A non-finite value is ignored; a value already in the
past stores nothing. `expiresAt(key)` reads a live entry's expiry without touching
LRU order or the hit/miss counters: it is bookkeeping about an entry, not a read of
it, and counting it would make the stats lie.

**Two clocks.** An entry lapses at `expiresAt` on the wall clock or at `lapsesAt`
on `iamSteadyNow()`, which is `performance.now()` and only moves forward, whichever
comes first. A wall clock that NTP or a VM's time sync sets back therefore cannot
keep an entry past its TTL, and a test that moves only `Date.now()` still ends one.
Up to 6.0.0 only the wall clock counted, so a step back of five minutes kept every
entry, and the table, five minutes longer. What is built from cached values carries
both numbers: `expiryOf` gives the wall one and `lapseOf` the steady one, and
`lapsesBy` caps a derived entry with it.

Whatever is built from a cached value asks `expiryOf` (`engine.loaders.ts`) when
that value lapses, and passes the answer on:

```ts
/** When each cached value lapses, in epoch ms and on {@link iamSteadyNow}. See {@link expiryOf}. */
const expiries = new WeakMap<object, number>()
const lapses = new WeakMap<object, number>()

export function expiryOf(source: object, other: object = source): number {
  return Math.min(expiries.get(source) ?? 0, expiries.get(other) ?? 0)
}
```

It takes two values, not a list, so a build allocates nothing to ask. `lapseOf` is
the same on `lapses`, with `-Infinity` for a value never cached.

The compiled table is a plain field and not a cache entry, so it keeps the same
two numbers as `expiresAt` and `lapsesAt`, and `_getCompiledTable` compares each with
its clock. The case
that shows why: `savePolicy`, `deletePolicy` and an inbound `{kind: 'policies'}`
event drop the table and leave `roleCache` alone, so the next table is built from a
role list that is already old. Dated from its own build, a table served a revoke
written at t=1s as an allow at t=111s, with `cacheTTL: 60`.

**`expiryOf` asks the value, not the cache.** While one list is being read, another
can lapse or be replaced. The cache then knows no expiry for the old list, or a later
one. Until 6.0.0 the cache was asked, and "no expiry" read as "fresh", so a table
built from a lapsed role list lasted a second full `cacheTTL`. A value that was never
cached, because an invalidation overtook its load, has expiry `0`, and so nothing
built from it is kept either.

`one-ttl-with-slow-reads.test.ts` runs both modes with slow and fast reads in every
order. `engine-compiled-table-ttl.test.ts` has the counterweight — a table built from
genuinely fresh inputs must keep its whole TTL.

The fourth consumer is the subject entry, and it is the one that reads least
like a derived cache. `resolveSubject` stores `{id, roles, scopedRoles,
attributes}`, and `attributes` really are the subject's own — but `roles` is
`resolveEffectiveRoles(assigned, snapshot)` and `scopedRoles` closes over
`inherits` the same way, so both halves are as old as the role snapshot they
were resolved against. Only the grant boundary used to cap the entry, and the
boundary describes the *assignment* rows, not the role graph. Each entry is
written at its own moment, so one written with ten seconds left on the snapshot
took a fresh sixty: measured at the default `cacheTTL`, a subject resolved at
t=50s still held a role's inherited permission at t=61s, eleven seconds after
the engine had already re-read the role graph without that edge and was
answering deny for every subject resolved since. Capping the entry at
`min(grantBoundary, expiryOf(allRoles))` costs nothing when the snapshot is fresh,
since the two caps are then the same instant.
`subject-cache-vs-role-snapshot.test.ts` covers it, including the counterweight
that the tighter grant boundary still wins.

The order of use is a linked list through the entries, beside the `Map` that finds
them. `get` moves an entry to the recent end by changing a few links, and a full
cache drops the entry at the other end. The `Map` alone could keep that order, by
deleting and adding a key on every read, and did until 6.0.0. But a `Map` leaves a
dead slot behind for every delete, and a later read of the same key walks over
them, so the busiest subjects were the slowest to check: over 30us a check with
10,000 subjects cached, against 0.4us now. `bun run bench people-count` measures it.

### 6.2 `entries()` and `get()` agree at the expiry millisecond

`expiresAt` is an exclusive upper bound everywhere in this package: a grant is
inactive at the exact millisecond it expires. Every reader asks the same
`_isLive(entry)`, which is `now < entry.expiresAt`. When `entries()` had its own
test, with `>` for `>=`, it yielded an entry that `get` could not then fetch — one
millisecond wide, and only visible to whoever trusted the iterator's "non-expired"
claim.

`entries()` yields in the order the entries were stored, not the order they were
read.

### 6.3 Time-boxed grants: `getSubjectGrantBoundary`

An adapter may implement the optional `getSubjectGrantBoundary(subjectId, opts)`
returning the next instant this subject's grants change, or `null`. The
drizzle adapter computes it as `min(startsAt, expiresAt)` over the future. The
HTTP adapter has it too, since 6.1.0: it reads `GET /subjects/{id}/scoped-roles`
a second time and answers the earliest bound strictly ahead of a clock read
before that request, every grant's bound counted, one that is not live included.
That is one more request per subject the engine loads. Under
`storesGrantWindows: false` it sends nothing and answers `null`, and the scoped
read then refuses a grant with a window (`'entry-window-undeclared'`), so a
server that keeps windows cannot leave the cache without a cap.

Without it, a 30-second break-glass grant under the default 60-second TTL kept
granting for 90 seconds — the store had dropped it, the cache had not. The
boundary rides along in the same `Promise.all` as the reads it describes
(`engine.loaders.ts`), because asking after the fact would add a round trip to
every cold subject.

It is **advisory**. Every way a store can get it wrong lands on "cache less",
never on "grant longer" and never on "the subject is now undecidable":

| Boundary returned | Effect |
| --- | --- |
| A finite instant before `now + cacheTTL` | Entry capped there |
| A finite instant after the TTL | Ignored — `cacheTTL` is still the ceiling |
| `null` | No cap of its own: `cacheTTL`, or until the role list it was resolved from lapses. Means "nothing changes for a while" |
| `NaN`, `±Infinity` | Ignored, as `null` |
| A bound already past (including `0`, the epoch) | Nothing is cached; next call re-reads |
| The method **throws** | Read as `0`, a bound long past: the subject is resolved but not cached at all, plus one `console.warn` naming the subject and the method |

The throw case is the one to internalise. A boundary the store could not produce
is not a boundary of `null` — treating it as one buys the entry a full TTL,
which is exactly the stale allow the boundary exists to prevent. The window is
still enforced by the read itself; only the caching is lost.
`grant-expiry-vs-cache.test.ts` covers all six rows plus the mirror case that
costs availability rather than safety: a scheduled grant cached as *absent* must
not stay absent past its `startsAt`.

### 6.4 Invalidation

The `cache` facet (`engine.ts`) is the public surface. Every method takes
`{ broadcast?: boolean }`.

| Call | Drops | Nulls the table | Publishes |
| --- | --- | --- | --- |
| `cache.invalidate()` | every cache + every in-flight slot | yes | `{kind:'all'}` |
| `cache.invalidatePolicies()` | `policyCache`, `mergedPolicyCache`, their slots | yes | `{kind:'policies'}` |
| `cache.invalidateRoles(roleId?)` | `roleCache`, `rbacPolicyCache`, `mergedPolicyCache`, the `roles` and `merged` slots, **all** subject in-flight slots, and either the whole `subjectCache` or just the subjects whose roles reach `roleId` | yes | `{kind:'roles', roleId}` |
| `cache.invalidateSubject(id)` | that subject's cache entry and in-flight slot | **no** | `{kind:'subject', subjectId}` |

Nulling the table also forgets the build in flight (§7.2). `invalidateSubject`
leaves the table alone on purpose: subject data is not compiled into it.

Two ids are validated softly. A `subjectId` that is not a sane string is
*ignored* rather than rejected, and an unusable `roleId` degrades to `undefined`
(clear-all) rather than throwing. This is a cache eviction, and the id may have
arrived from another process over the invalidator, where refusing it loudly would
be worse than doing nothing.

The `roleId` narrows the **local `subjectCache` sweep**: absent, the whole cache
is cleared; present, the sweep drops every subject whose `roles` or `scopedRoles`
name that role *or name a role whose `inherits` chain reaches it*, walked over
the cached role list read just before it is cleared. With no cached role list
there is nothing to walk, so the whole `subjectCache` goes. The published event
carries the `roleId` either way, so a replica makes the same choice this instance
did.

The inheritance half is not decoration. A cached subject's `roles` are the
inheritance **closure** of its assignments, and `resolveEffectiveRoles` drops an
inherited id with no definition. So saving a role that an assigned role inherits
— typically creating one that was dangling — adds it to closures that never
contained it, and a sweep matching on the role alone left those subjects on the
old answer for a full TTL: a grant that did not arrive, and, when the new role is
what a policy's `targets.roles` names, a deny that did not either
(`role-created-after-subject-cached.test.ts`).

The admin's own writes do not lean on that narrowing. A store whose id column
ignores case rewrites the role stored as `staff` for a save of `STAFF`, and a peer
narrowing on `STAFF` kept `editor` among what `getEffectiveRoles` named for a holder
of `staff`. So `saveRole` and `deleteRole` call `invalidateRoles()` with no id. A
write to a subject's grants or attributes, a grant, a revoke, their batches, a scope
move and `setAttributes`, calls `invalidateEverySubject`: every cached subject and
subject load in flight go, here, and on the peers through `{kind:'roles'}`, the one
event every version, 6.0.0 included, answers by dropping every subject and no
policy. A grant counts, as it can take access away through a deny that targets the
role, and so does `setAttributes`, through a policy that reads the attribute. That
engine keeps its role caches, as such a write changes no role; the peers read the
role list again. Only `invalidateSubjects(ids)` still clears the ids it is given
(`a-write-in-another-spelling.test.ts`).

**`invalidateRoles` clears every subject in-flight slot unconditionally**, even
in the narrowed branch. The narrowed `subjectCache` sweep can inspect a resolved
subject and skip it honestly; an in-flight load has no cache entry yet — that is
what "in flight" means — so the sweep could never reach one. A load that started
before a revoke resolved with the pre-revocation role set afterwards, passed
`runSingleFlightKeyed`'s identity check, and was written with a **full** TTL. The
revoked role stayed live for the whole window
(`invalidate-roles-inflight.test.ts`). The cost of the fix is one redundant
reload of subjects that were mid-flight at the moment of an invalidation.

### 6.5 `{ broadcast: false }`

Every invalidate method republishes to the invalidator unless
`opts.broadcast === false`. Two places pass it:

- **`applyInvalidateEvent`** (`engine.invalidation.ts`) — every branch passes it,
  including the fail-closed one, so a peer sending nonsense cannot amplify it.
  Republishing a received event would make each instance echo every other
  instance's evictions, and the traffic would grow with the square of the fleet.
- **The transaction-bound admin** (`engine.bound.ts`) — each write drops the
  entry from the transaction-local caches immediately (so a read-after-write
  inside the transaction is correct) while the shared caches only learn about it
  on `pending.flush()`. The local engine has no invalidator anyway; saying so at
  the call site is what makes the intent legible.

Pass it yourself when you are applying an invalidation you already know every
peer has seen. Otherwise leave it off.

**A publish that fails cannot fail the write.** `publish` is operator-supplied
code, it is allowed to return a promise, and it runs on the revocation path, so
it gets the same treatment every other advisory callback in this engine gets: a
synchronous throw is caught and a rejection is handled. Before, both escaped -
the rejection as an unhandled one, which ends the process under Node's default
`--unhandled-rejections=throw`, and the throw as a rejected `admin.revokeRole`
for a revoke that had already landed and already cleared the local caches. It
now runs inside a write's `finally`, where a throw would also have replaced the
real reason a failing write failed.

The failure is reported, never swallowed: one `console.warn` naming the event
kind and saying plainly that this instance is up to date while other instances
keep their caches until their own TTL expires. There is no budget on it, because
the shipped redis invalidator reports and absorbs its own publish failures and
never reaches this path - anything that does is an invalidator that chose not
to, and the engine says so every time.

Note what is *not* affected: the local caches are cleared before the publish, so
a fleet-wide transport failure degrades to per-instance TTL staleness rather
than to a local one.

### 6.6 The invalidator, and `setInvalidator`

```ts
interface IInvalidator<TRole extends string = string> {
  publish(event: IInvalidateEvent<TRole>): void | Promise<void>
  subscribe(handler: (event: IInvalidateEvent<TRole>) => void): () => void
  status?(): { readonly subscribed: boolean }   // read by healthCheck()
}
```

Delivery semantics are the implementation's own; at-least-once is enough,
because the invalidate methods are idempotent.

**What arrives is checked, not trusted.** The handler's parameter is typed, but
the value crossed a transport an operator wrote, so `applyInvalidateEvent`
shape-checks it the same way the redis invalidator shape-checks what it decodes:
`kind` must be one of the four, `subject` must carry a non-empty string
`subjectId`, and `roles` may carry a non-empty string `roleId` or none.

Anything that fails that check is **applied as `{kind:'all'}`** - every local
cache and the compiled table dropped - and reported once per distinct reason.
Fail closed: the sender is telling this engine that something it holds is stale,
and an event it cannot place is not a reason to keep serving the old answer.
That covers an unrecognised `kind` from a newer peer in a rolling deploy, an id
the event cannot be applied with, a value that is not an object at all, and a
value that cannot even be inspected - a throwing getter or a revoked proxy come
back as a reason rather than as a throw into the transport's listener, which on
an EventEmitter is an uncaught exception.

The cost is worth naming: a transport that delivers garbage on every message now
drops every cache on every message, where before it did nothing at all. That is
the trade - loud and slow over quiet and stale - and the warning names the
reason so the transport gets fixed. There is no fleet amplification, because
every applied branch passes `broadcast: false`.

The shipped redis invalidator never reaches that path: it validates each decoded
event and drops what fails, with its own reporting. This check exists because
every *other* invalidator is code the engine has never seen.

`IConfig.invalidator` is constructor-only, but engines are commonly built at
module import time — before any request-scoped or replica-specific Redis client
exists. `setInvalidator(invalidator | null)` (`engine.ts`) closes that gap:

```ts
const engine = new IamEngine({ adapter })   // at import time
// …later, once the client exists
engine.setInvalidator(
  createIamRedisInvalidator({ client: redis, secret: process.env.IAM_INVALIDATE_SECRET }),
)
```

`createIamRedisInvalidator` takes **one config object**
(`IamRedisInvalidator.IConfig`, `invalidators/redis/index.ts`), never
positional arguments: `client` is required and is anything implementing
`publish(channel, message)` / `subscribe(channel, handler)`, with an optional
`unsubscribe(channel)`; `channel` (defaults to `'duck-iam:invalidate'`),
`tenantId`, `secret`, `onPublishError`, `onSubscribeError`, `onMessageDropped`
and `acceptLegacyUnboundEnvelopes` are optional. `tenantId` is the supported way to get a
per-tenant channel — it appends `:tenant:<id>` and shape-validates the slug
against `/^[A-Za-z0-9_-]{1,64}$/`. Without `secret` the invalidator falls back
to unsigned envelopes and warns once at construction; anyone with PUBLISH
rights on the channel can then wipe caches.

Four guarantees:

1. **Validated, not trusted.** `isInvalidatorLike` checks for callable `publish`
   and `subscribe` and throws `IAM_ENGINE_INVALIDATOR_SHAPE_INVALID` otherwise. A
   malformed one would fail later, at the first mutation, as a lost broadcast
   rather than as a bad argument.
2. **At most one subscription, ever.** The previous unsubscribe runs first and
   unconditionally, so an exception from the new `subscribe` cannot leave the old
   subscription attached to an invalidator this engine no longer considers
   current.
3. **Never attached in one direction only.** The invalidator is stored *after*
   `subscribe` returns. Before, it was stored first, so a `subscribe` that threw
   left an engine that publishes its own revocations and applies nobody else's -
   stale for as long as the process lives, with `healthCheck()` reporting
   nothing about it. The engine is now left fully detached and the error reaches
   the caller. This matters for a third-party transport; the shipped redis
   invalidator catches its own synchronous subscribe failures.
4. **`null` detaches** and goes back to local-only invalidation.

The constructor routes `config.invalidator` through this same setter, so the
constructor path and the late-attach path validate and subscribe identically. A
`withTransaction` view deliberately has no invalidator of its own and is
unaffected; its buffered invalidations broadcast through the parent on
`pending.flush()`, picking up whatever is attached at flush time.

`dispose()` releases the subscription **and detaches the invalidator**, for the
same reason: an engine that has stopped receiving but still broadcasts is the
worse half of the pair to keep.

Two things `subscribe` can hand back are reported rather than absorbed. A return
value that is not a function means the subscription can never be released - it
keeps delivering after `dispose()` and after another invalidator replaces it -
so nothing callable is stored and a warning says exactly that. A teardown that
*throws* is caught, because it must not mask the reason for shutting down, but
it is warned about: the subscription may still be delivering into an engine that
was already released.

### 6.7 Single-flight

Three single-slot flights (`policies`, `roles`, `merged`) plus a keyed map
for subjects. The RBAC policy has no slot: it is built from the role list, whose
load is the one in flight. `runSingleFlight` / `runSingleFlightKeyed` (`engine.libs.ts`)
share one pattern: identity-compare the slot against the pending promise
before writing the cache, so an `invalidate*()` that nulls the slot mid-await
prevents the late resolver from repopulating what was just cleared — and does
not clobber a *newer* in-flight promise for the same key.

`runSingleFlight` notes when each load began, on `iamSteadyNow()`, and hands that
to the cache write, so the entry lapses one TTL after the load began, however late
the answer came. Up to 6.0.0 the TTL ran from the answer, so a store that answered
late, or a process frozen while it waited, kept an old answer for up to
`adapterTimeoutMs` past the promised `cacheTTL`.

Only the call that starts a load arms `adapterTimeoutMs`. A caller that finds a
load in flight joins it through `joinInFlight`, which waits no longer than what is
left of `adapterTimeoutMs` from when the load began, then rejects with `... timed
out after ...ms, joined while in flight`, and the check denies. A load that began
`adapterTimeoutMs` ago or more is not joined: the caller starts it again, and the
old one, no longer in the slot, caches nothing when it settles. A subject's load
gets twice `adapterTimeoutMs`, as it reads twice in a row, and a subject load past
that stops counting against `maxConcurrentSubjectLoads` once the cap is reached.
With `adapterTimeoutMs: 0` a joiner waits as long as the load takes. Up to 6.0.0 a
joiner waited on the shared promise alone. On Cloudflare Workers the starter's
timer goes with the request that set it, so a read that request left behind never
settled, and every later check and `healthCheck()` in the isolate hung on it.

### 6.8 `iamFlushSharedCaches()`

```ts
export function iamFlushSharedCaches(): void {
  iamClearSharedCaches()
}
```

Clears the **process-global** regex and dot-path caches of every copy of the
package the process loaded: the ESM and the CommonJS build each have their own,
and so does a second version. `conditions.libs.ts` and `resolve.ts` register
their clear with `iamRegisterSharedCache` (`src/shared/shared-caches.ts`), which
keeps one `Set` on `globalThis` under `Symbol.for('@gentleduck/iam:shared-caches')`.
A clear that throws is reported with `console.error`, and the rest still run.
Should that key hold something that is not a `Set`, a copy keeps its own and the
flush reaches that copy alone. A copy from before 6.1.0 does not register
(`a-flush-across-builds.test.ts`). These caches are the fallbacks used by
direct `evaluate()`, `explainEvaluation()` and operator calls. Every `can()` path
and `engine.explain()` use the engine's own per-instance `_caches` (`engine.ts`),
which this does not touch; up to 6.0.0 `engine.explain()` read the shared ones,
and compiled again what its engine had kept. It is therefore **not** a multi-tenancy mitigation and needs no periodic
schedule. Multi-tenant deployments instantiate one engine per tenant; each owns
its own regex and path maps and cannot be evicted by hostile-tenant pattern
flooding.

---

## 7. Compile: when, what triggers a rebuild, what a stale table costs

### 7.1 When

`_getCompiledTable()` is the single read path. It is reached from
`_evaluateOnce` (so: every `authorize`, `can`, `check`, and every `permissions`
check), from `preload()`, and from `healthCheck()`.

```ts
private async _getCompiledTable(): Promise<IBuiltTable | null> {
  if (this._policyCombine === 'first-applicable') return null
  if (this._lateClears.length !== 0) this._clearIfLate()
  const built = this._compiledTable
  if (built !== null && Date.now() < built.expiresAt && iamSteadyNow() < built.lapsesAt) return built
  return this._rebuildCompiledTable()
}
```

An `IBuiltTable` is the table, the moment it lapses (§6.1), and in development the
policies and role rules it was built from, for the interpreter that double-checks
it. In production that last list is empty.

`null` means one thing: `policyCombine: 'first-applicable'`. `lookup()` needs one
allow for `'allow-overrides'` and no deny for everything else, so
first-applicable would arrive there as plain `'and'`. The constructor refuses that
combine in production. Development accepts it and hands it to the interpreter,
which implements it. So production always has a table, or an error.

Any number of roles compiles, and a check costs the same however many there are.
A table that cannot be built throws, and so denies. A malformed policy or role is
a bug, and answering it with a slower correct path would hide it.

### 7.2 What triggers a rebuild

| Trigger | Mechanism |
| --- | --- |
| First request / `preload()` / `healthCheck()` | `_compiledTable === null` |
| The first of the lists it was built from lapses | `Date.now() >= expiresAt` or `iamSteadyNow() >= lapsesAt` |
| `cache.invalidate()` / `invalidatePolicies()` / `invalidateRoles()` | `_dropCompiledTable()`: the table and the build in flight are both nulled |
| An inbound `{kind:'all'\|'policies'\|'roles'}` invalidator event | `_applyInvalidateEvent` does the same |
| An inbound event the engine cannot apply | applied as `all`, so the table is dropped too |
| Any `engine.admin` policy or role write | those go through the `cache` facet |

`cache.invalidateSubject()` does **not** trigger one.

The rebuild is single-flighted (`_rebuildCompiledTable`), with the same
`runSingleFlight` and the same identity check as the loaders (§6.7). Callers that
arrive during a build share it, each for no longer than `adapterTimeoutMs` from
when the build began, and one that arrives later starts another. An invalidation clears the slot, so a build it
overtakes still answers the callers already waiting on it but is not kept, and the
next caller starts a fresh one. An invalidation that lands mid-build wins.

The build reads `loadRoles()` and `loadPolicies()` — deliberately **not**
`_loadAllPolicies()`. `compileTable` derives its own RBAC representation from
`roles` and would double-count a pre-merged `__rbac__` policy.
`compiled/compiled.compile` is pulled in with a dynamic `import()`, so the bake
lands in its own chunk.

### 7.3 What a stale table costs

Up to `cacheTTL` of answers computed from the model as it was when the table's
oldest input was read. With no invalidator wired — the default — that is the
*only* convergence window for a write made by another process against the same
store. Production used to opt out of it silently: the table was cleared only by
an explicit invalidation, so a revocation made anywhere else never took effect
until restart, while development converged in `cacheTTL` seconds against the
identical adapter. The two modes are meant to differ in speed, not in
consistency.

The other direction of the same cost: **`cacheTTL: 0` rebuilds the table on
every request**. `IamLRUCache` keeps nothing at `0`, so neither list has an expiry
and the table built from them has lapsed by the time it is done. Every request
therefore re-reads `listRoles` and `listPolicies` and re-runs `compileTable`. That
is correct and very slow. Use it in tests, not in production.

### 7.4 Compile failures

`compileTable` refuses one more thing before it makes a cell: more than
`IAM_MAX_TABLE_PAIRS` (`compiled.types.ts`, 1,000,000) pairs of an action and a
resource, counted over every role's permissions but its wildcard ones and every rule
of a policy the flat model reads. A policy it leaves out is read through
`indexPolicy`, whose entries `indexEntriesOf` (`evaluate.libs.ts`) counts: each
rule, each action or resource it files a rule under, and each pair of them. Each
counts as `IAM_INDEX_ENTRY_COST` (12) pairs, since an entry takes up to about 265
bytes. It throws `IAM_TABLE_TOO_LARGE` with the three counts.
Each pair is a cell of about 21 bytes in every process that checks, and the pairs grow
with the square of the names: a 130 KB policy that named 5,000 of each took half a
gigabyte, and one of 671 KB within every limit of `validatePolicy` could ask for
about twenty gigabytes.
`tableSizeOf` counts the same for the admin, leaving out a row the compiler could
not read.

`assertReadableRows` (`compiled.compile.ts`) goes over every row before the compiler
walks any of them, and throws `IAM_POLICY_COMPILE_FAILED` for the first one it could
not read:

| Row | Refused when |
| --- | --- |
| a policy | it is not an object; `rules` is not an array; `targets` is there and is not an object; `targets.actions`, `targets.resources` or `targets.roles` is there and is not a list of strings; its `id` is `IAM_RBAC_POLICY_ID`, which `firstApplicableOrder` and the interpreter's abstain-on-throw read as the policy built from the roles (`storedPolicyProblem` in `evaluate.libs.ts`; the evaluators that run without an engine take that policy, so they check the shape alone) |
| a rule | it is not an object; `actions` or `resources` is not a list of strings |
| a role | it is not an object; `id` is not a string; `permissions` is not an array; `inherits` is there and is not a list of strings |
| a permission | it is not an object; `action` or `resource` is not a string |

`null` in an optional field counts as left out. `conditions` are not on the list:
those that cannot be read cost a role one permission (§5.1) and make a policy
Indeterminate.

The same pass refuses a row with text that is not well-formed where a store
compares it: the `id`, `targets` and the `conditions` of each rule of a policy,
and the `id`, `scope`, `inherits`, and the `scope` and `conditions` of each
permission of a role (`illFormedComparedTextProblem` in
`src/shared/well-formed.ts`). A store keeps a text column, a key or a hash field
as UTF-8, where half of a surrogate pair becomes U+FFFD, while a JSON column can
keep the half. On SQLite a policy that targets `r\uD800` kept it, while the role
and its grants were kept as `r\uFFFD`, so the deny reached none of its holders.
The detail names where the text is, as in `` `targets.roles[0]` is
"r\ud800" ``, and says to save the row again. Names, descriptions, metadata,
rule ids, and the actions and resources of rules and permissions are compared
with nothing a store keeps, so a row 6.0.0 stored with such text there still
loads. A write refuses it anywhere in the row, as the admin section says.
The pass runs once per load. Measured on 2,000 roles and 200 policies, in 20
pairs of processes against the build before it, it adds about 1 ms to a preload
of about 18 ms, and a check, cached or not, takes as long as it did.

The types already claim all of this, and that claim does not survive a row from an
adapter, a database or a hand-written config. Few of these shapes throw by
themselves. Most match nothing, or too much: a rule whose `actions` is `[null]` is a
deny that never applies, `targets: 'editors'` read as "no targets" is a policy for
everyone, and text in `inherits` can be walked like a list, one parent per letter, so
that a role with a one-letter id lends its permissions. Refusing the row keeps
production, development and the author's intent from being three different answers.

The detail says what is wrong and where, as in ``rule "no-drafts": `actions[1]` is
not a string``. A role is reported under `__rbac__`, the id of the policy the
interpreter turns roles into, and the detail names the role. A row without an `id` is
named by its place in the list.

Once every row reads, two policies with one id, or two roles with one id, are refused
as well (`refuseSharedIds` in `evaluate.libs.ts`): `two stored policies have this
id` under the policy's id, or `role "<id>": two stored roles have this id` under
`__rbac__`. The engine holds one role per id, the last, so a role block copied under a
new key or hash field that kept the id it came from stood in for the original for
everyone who held it, and a copied policy went on deciding after the policy was
deleted by its id. Only the store can say which of the two was meant. The file and
Redis adapters refuse a row whose `id` is not its key or field; this catches what they
cannot see, such as a server that sends a row twice, or a custom adapter.

The compiler runs before the checks for rules that can never match (§8.1), so a row
nobody can read is named as such and does not break one of those first.

`explain()` and `'first-applicable'` build no table, and read what `loadAllPolicies`
merges. It runs the same checks first, `assertReadableRows` and the size count
`assertTableFits` makes from `tableSizeOf`, because the interpreter is no better at
these rows: it passes over a deny whose action is not text, and it has no limit of its
own, so it would answer for rows the table refuses.

`_readOrReport` wraps both, and routes the two cases apart:

| Error | Reported how | Verdict |
| --- | --- | --- |
| `IamError` code `IAM_POLICY_COMPILE_FAILED`, with `onPolicyError` set | forwarded to it with the `policyId`, every time they are read, then rethrown | total deny until fixed |
| The same without that hook, or anything else | one `console.error`: "the stored policies and roles cannot be used; every request will be denied until this is fixed", with the policy id and the detail or the error's own text. Then rethrown | total deny until fixed |

The console line is printed once, and again only if the rows break after they have
worked. Every denied request reaches `onError` either way.

A throwing `onPolicyError` hook cannot replace the compile error — the forward
is wrapped in a bare try/catch, since `_safeHookCall` is async and this path is
sync. `compile-failure-is-reported.test.ts` pins the whole matrix.

### 7.5 What the table looks like

Not repeated here. [`compiled-engine-explained.md`](../compiled-engine-explained.md)
covers the wildcard buckets (§4), the three kinds of role grant and how any
number of roles fits (§5), and every `CompiledTable` field (§6). [`engine-rewrite.md`](../engine-rewrite.md) has the design history,
the benchmark log, and the two scope mechanisms.

The one invariant to carry over into any reading of the engine: **RBAC's three
sources — `allow`, `rbacDynamic` and `rbacWildcard` — are OR'd into a single vote
by `rbacVote()`.** Treating them as three independent voters makes an
`'and'`-combined table double-count RBAC and spuriously veto every request the
other sources have no rule for.

---

## 8. Hooks

```ts
interface IHooks<TAction, TResource, TScope, TRole> {
  beforeEvaluate?(req): req | Promise<req>
  afterEvaluate?(req, decision): void | Promise<void>
  onDeny?(req, decision): void | Promise<void>
  onError?(error, req): void | Promise<void>
  onPolicyError?(error, policyId: string): void
  onMetrics?(event: IMetricsEvent): void
  onMutation?(event: IMutationEvent): void | Promise<void>
}
```

| Hook | Fires | Can it change the decision? |
| --- | --- | --- |
| `beforeEvaluate` | before evaluation, in `authorize`, each `permissions` check, and `explain` | **yes** — it returns the request that is evaluated |
| `afterEvaluate` | after every verdict, both modes, evaluated or not — except the deny `authorize` answers when evaluation throws (§5.1) | no |
| `onDeny` | after `afterEvaluate`, only when denied, both modes | no |
| `onError` | on the fail-closed error paths | no |
| `onPolicyError` | when one policy throws, a policy or a role fails to compile, a policy's targets make it unreachable, a rule can never match, or a subject holds a role nothing defines | no |
| `onMetrics` | once per verdict (per check in a batch, unless `telemetry: false`) | no |
| `onMutation` | after every `engine.admin` write lands and caches are invalidated | no |

Everything except `beforeEvaluate` is an observer: the decision is already made
by the time one runs. `afterEvaluate`, `onDeny`, `onError` and `onMutation` go
through `safeHookCall` (`engine.hooks.ts`). It awaits the callback for at most
`hookTimeoutMs` — a promise still unsettled then is logged and left running, and
a rejection arriving later is logged rather than left unhandled. It swallows
both sync throws and rejections and logs them to `console.error`, and the log
write is itself wrapped, because `console.error` can throw (closed stdout in a
daemon, a broken pipe, a user-replaced `Console`).

`onMetrics` and `onPolicyError` are called synchronously. A throw is swallowed
and logged, but a returned promise is neither awaited nor caught, so do not pass
an async function there.

### 8.1 The denies that were never evaluated

Not every deny comes out of the evaluator. `can()` and `check()` refuse a
malformed `subjectId` before they resolve anything, and both deny when the
adapter will not answer; `permissions()` returns an all-`false` map when the
batch's subject or policy load fails, and a `false` per check that throws
mid-evaluation. These are the fail-closed denies, and they are the ones an
operator most needs to see.

They fire the observer hooks like any other verdict, with
`decision.failure` naming the path:

| Path | `decision.failure` | `onError` too |
| --- | --- | --- |
| `can` / `check` with a malformed `subjectId` | `'input'` | no — it is input, not a fault |
| `can` / `check` when the subject load throws | `'resolution'` | yes |
| `permissions` when the batch load throws | `'resolution'`, once per map entry | yes, once |
| `permissions` when a policy or role does not compile | `'evaluation'`, once per map entry | yes, once |
| `permissions` when one check throws | `'evaluation'` | yes |

One hook fire per map entry, because there is one verdict per map entry.
`permissions({ telemetry: false })` still reports the deny to `afterEvaluate`
and `onDeny`; only the metric is skipped, as on the evaluated path.

This matters for what a dashboard shows during an outage. If a fail-closed deny
emitted nothing, `iamCreateMetricsAggregator().snapshot()` would hold `total`
and `deny` flat while every request was being refused — an authorization
failure that reads as a traffic drop. Now the deny rate goes to 100%.

`onPolicyError` takes the policy **id**, a string — not the policy object the
evaluator's own handler receives. There are three `onPolicyError` shapes in this
package and they are not interchangeable; an inline arrow is contextually typed
and compiles against all of them, a named function is not.

The offending policy stays **applicable** and votes Indeterminate. It is not
treated as NotApplicable: skipping a policy that could have denied is what
turns a throw into an allow under `policyCombine: 'and'`.

The hook carries six advisory reports as well, and they are the only ones
that are not about a throw. `targets.roles` is matched by equality against the request's
effective roles and against nothing else — there is no catalogue lookup — so an
entry naming a role no stored row defines matches only a subject still assigned
that very id, and a policy whose list holds nothing else is skipped for everyone
else. A typo does it; so does deleting the role
the policy was written for, since `deleteRole` sweeps the grants and the
`inherits` edges but cannot sweep this carrier: emptying `targets.roles` would
*widen* the policy to every subject rather than narrow it to none. For a deny
policy the result is a deny that silently never fires, which is the one outcome
this engine otherwise refuses to be quiet about, so the engine reports the pair
instead. Both evaluator paths carry the check — the compiled-table build and
`loadAllPolicies` — because either can be the only one that runs, and the report
is de-duplicated per `(policyId, roleId)` for the engine's lifetime, which is
what keeps development mode (where both paths run) from reporting twice. With no
`onPolicyError` installed it is one `console.warn`. It changes no verdict.

The same silence has a sibling one dimension over. `targets.actions` and
`targets.resources` are matched against the request through `matchesAction` /
`matchesResource`, so a misspelled entry admits nothing and the policy is
skipped exactly as an unreachable role target is. There is no catalogue to check
those against — the engine is never handed the declared vocabulary, which lives
on `createIam` and reaches only its `validateRoles` and `validatePolicy` — but
none is needed, since
a policy's own rules are the vocabulary that matters. If no pattern in any rule
could match a request the targets admit, the policy cannot fire for any input,
whatever the catalogue says. That is what is reported, once per policy and
dimension. Pattern intersection follows the matchers: `*` intersects anything, a
prefix form keeps its separator, so `post:*` and `post.*` are disjoint the same
way `matchesResource` treats them. A policy with one live rule among dead ones
is reachable and stays quiet.

The second advisory is the same silence approached from the grant side.
`resolveEffectiveRoles` keeps a directly assigned id that no stored role
defines — dropping it would let a deleted role's id be re-added by a phantom —
but it cannot walk what that id inherits, because there is no row to read
`inherits` from. So the subject keeps a role that matches an ABAC rule naming it
while quietly holding none of the roles it conferred, and a deny targeting one
of *those* stops applying. Round 58's check does not see this: the role the
policy targets is stored and perfectly healthy; it is the intermediate row that
is missing. The shipped adapters refuse a malformed role row rather than dropping
it, so there this state means the definition was deleted by something other than
`deleteRole`; a custom adapter that skips rows it cannot read produces it too.
It is de-duplicated per role id rather than per `(subject, role)` pair, since
the absent definition is the thing to repair and every holder shares it, and
that also keeps the set bounded by the catalogue rather than by traffic. With no
`onPolicyError` installed it is one `console.warn`, and it changes no verdict.

The target check has a mirror image. Reporting only when *no* rule matches the
targets leaves the case where the policy is reachable and one rule inside it is
not: the policy fires, so nothing looks wrong, while the rule it excludes can
never fire for any request. A deny sitting in that rule is as gone as one in a
policy that never applies, and it is better hidden, because the policy around it
demonstrably works. So each excluded rule is reported on its own — but only when
the policy is reachable, since a policy whose rules are *all* excluded is
already reported once above and the per-rule lines would only repeat it. With no
`targets` on the policy there is nothing to judge a rule against, and nothing is
said.

The fourth advisory moves the same question down a level, from the policy's
targets to a rule's conditions. `resolve` answers `null` for a path whose root
is not `subject`, `resource` or `environment`, and for one carrying a prototype
key at any segment — on every request, for every input. A condition on such a
path gives every request the same answer. With `eq` or `in` it never holds, so a
deny written that way never fires; with `neq`, `nin`, `not_contains` or
`not_exists` it always holds, so an allow written that way is open to everyone.
`user.banned` where `subject.attributes.banned` was meant is enough to cause
either. The oracle
already existed: `isResolvablePath` is exported for the validator and kept in
parity with `resolve` by `resolvable-path-parity.test.ts`; what was missing was
a caller on the load path, since `validatePolicy` is invoked by users, not by
the engine.

The line this check does **not** cross is the one that separates a dead path
from an absent attribute. `subject.attributes.bannd` has a legal root and a
resolvable shape; whether that key exists is a fact about the request, not about
the policy, and attributes are open-ended by design. Only paths that are dead
for every possible input are reported.

A `$`-prefixed *value* operand is a path too, and is deliberately left alone:
`evalCondition` already reports it and answers **Indeterminate** rather than
false, which is the stronger of the two treatments. That a dead `field` gives one
fixed answer while a dead operand answers Indeterminate is a real asymmetry in the
verdict, not just in the reporting, and closing it would change decisions for
existing policies — so it is reported and left as it is.

The four advisories above all work by comparison: a policy against the role
catalogue, a policy against its own rules, a rule against its policy's targets,
a path against `resolve`'s contract. The last one needs no second thing at all.
A rule can be unreachable from its own contents, and then there is nothing to
compare it with and nothing above would say so.

Three shapes are unconditionally dead, and each is reported once per policy and
rule. An empty `actions` or `resources` list matches nothing, because both are
`.some()` over the list. An empty `any` group is `false` — `[].some()` is —
where an empty `all`, an empty `none` and `{}` are all `true`, so the one
spelling that reads like "no conditions" is the one that retires the rule. And
`in` against an empty list can hold for no value, since nothing is a member of
the empty set. To these is added the mirror case, a `none` group holding an item
true for every request, which makes the group false for every request;
`matchesUnconditionally` is the oracle for it, and `nin` against an empty list
is the flat condition that qualifies.

Only falsity that reaches the rule is reported, so the walk descends `all`
chains and stops at the other two keys: under `any` a false item is a dead
disjunct and the rule still fires through its siblings, and under `none` a false
item *helps* the rule apply. A `subset_of` or `superset_of` against an empty
list is not reported either — both hold for an empty array field, which is a
fact about the request rather than the policy, the same line the dead-path check
draws at an absent attribute.

`validatePolicy` already rejects the empty `actions` and `resources` lists, and
that is exactly why the engine now checks them too: nothing validates a memory
adapter seed or a custom adapter's row, so either carries them straight past it.
The two condition shapes are not rejected even at write
time. A rule with an empty list inside a policy that *has* targets used to be
reported by the check above, which named the targets — a misdiagnosis, since the
rule is dead whatever the targets say; that case now belongs to this check
alone, and is reported once.

All four checks report through `reportFew` (`engine.libs.ts`): per policy and
kind, the first `FINDINGS_IN_FULL` (5) new findings in full, and one line that
counts the rest. Every finding's key goes into the engine's set either way, so a
rebuild from the same rows says nothing again. A message is built only for a
finding reported in full, and quotes at most `QUOTED_ENTRIES` (5) entries of a
list and `QUOTED_CHARS` (200) characters of a text, through `quoted`: the ids,
the path, a condition's field and the effect alike. The report of a subject who
holds a role nothing defines quotes its ids the same way. One stored policy with many
excluded rules, each report quoting its whole `targets` list, wrote tens of MB a
build before (`a-policy-that-floods-the-log.test.ts`).

`onMutation` is the audit seam, and the only evidence a revocation happened —
the assignment row is hard-deleted. It fires after the adapter write resolves and
after invalidation, so an event is never emitted for a write that threw. Under
`withTransaction`, events buffer alongside the invalidations and drain on
`pending.flush()`; a rollback discards them. Batch writes emit one event per row,
so wiring it makes a large `assignRoles` proportionally more expensive — the
whole bus is skipped when the hook is unset. `IAttributesSetEvent` carries key
*names*, never values, because attribute bags routinely hold personal data and
an event a consumer will likely write to a durable log is the wrong place to copy
it to.

---

## 9. Subject resolution and scoped-role enrichment

Deep RBAC mechanics — `resolveEffectiveRoles`, `rolesToPolicy`, the inheritance
closure — belong to [`core-rbac.md`](./core-rbac.md). What follows is only what
the engine itself does.

### 9.1 `resolveSubject`

`engine.loaders.ts`. Cache → in-flight join, for at most twice
`adapterTimeoutMs` from when the load began → load-shed check → keyed
single-flight. The load issues four reads concurrently: `getSubjectRoles`,
`getSubjectAttributes`, `loadRoles` (for the inheritance graph, which cannot be
expanded from a subject's directly assigned ids alone), and the optional
`getSubjectGrantBoundary`. `getSubjectScopedRoles`, when the adapter has it, runs
after, because it needs `allRoles`.

Scoped assignments are closed over `inherits` too, so a check at the
inherited-into scope can see them. The retagging rule is precise and easy to get
backwards:

```ts
// Each grant read once into a plain one, then the rows in their places and what each inherits after them.
const scopedRoles = grants && (closedScopedRows(deps, allRoles, byId, grants) ?? grants)
```

The **directly assigned** role keeps the scope it was actually assigned at — never
the role's own declared default. Retagging it would silently grant authority at a
scope the assignment never recorded. Only the roles reached *through*
inheritance get retagged with their own `IRole.scope`, falling back to the row's
scope when the inherited role declares none, or `'*'`, which means the same.
An inherited role is also held wherever a permission it passes on reaches
through a role above it, so a deny that targets it applies there (`placesOf`, and
core-rbac.md §3.4). `engine-cross-scope-inheritance.test.ts` pins all four
corners of this. `closedSubject` applies the same rule, through the same
`closedScopedRows`, to the scoped roles of a subject `authorize()` is given, so
both paths lay the roles out alike: the rows in their places, then what each
inherits.

### 9.2 Load shedding

```ts
if (deps.maxConcurrentSubjectLoads > 0 && deps.inFlight.subjects.size >= deps.maxConcurrentSubjectLoads) {
  throwIamError('IAM_ENGINE_SUBJECT_LOAD_SHED', { subjectId, inFlight: deps.inFlight.subjects.size, cap: deps.maxConcurrentSubjectLoads })
}
```

Only a **distinct, never-before-cached** subject counts: a cache hit does not,
and a request joining an already-in-flight load for the same subject does not.
The rejection surfaces through `can`/`check`/`authorize`'s existing fail-closed
handling — resolved `false` plus `onError`, never a throw at the call site. No
separate wiring is needed. Shedding is a denial of legitimate traffic, so `512`
is deliberately generous: a node with 512 different cold subjects resolving
simultaneously is in a herd, not serving traffic normally.

### 9.3 `enrichSubjectWithScopedRoles`

`engine.libs.ts`. Applied by `authorize` only when the request carries a
`scope` **and** the subject has non-empty `scopedRoles`; by `permissions` per
check on the same terms (memoised per scope); by `explain` on the same terms;
and by `getEffectiveRoles` unconditionally. It returns the **original subject
object** when `scope` is absent or `''`, when `scopedRoles` is empty, and when
nothing matches — which is what lets `authorize` skip the request-object rebuild.

| `scopeMode` | `scopeCombine` | Which grants merge in |
| --- | --- | --- |
| `'flat'` (default) | ignored | exact `sr.scope === scope` only |
| `'hierarchical'` | `'union'` (default) | every level in `scopeAncestors(scope)` that has a grant |
| `'hierarchical'` | `'override'` | only the most specific level that has any grant |

```ts
scopeAncestors('org-1.team-2.repo-3')  // ['org-1.team-2.repo-3', 'org-1.team-2', 'org-1']
```

Merged roles are de-duplicated against the base assignment. A scoped row an
adapter loads with **no** `scope` (`undefined` or `null`) refuses the subject with
`IAM_VALIDATION_FAILED` (`storedScopedGrants`), so every check of that subject
denies, and `getEffectiveRoles` rejects, until the row moves to
`getSubjectRoles()`: a global grant belongs there, and a ban written as such a
row was lost when it was read as none. The shipped adapters cannot produce such
a row. An entry the caller hands `authorize()` in `subject.scopedRoles` with no
scope is not refused: it never matches a request scope in any mode, and under
`'override'` it does not shadow a real ancestor grant either.

A role assigned at `''` is held nowhere. The adapters refuse to store one, so a
stored one is a scope that went missing, and an empty request scope most often is
one too: two such mistakes must not add up to a grant. The function returns early
for a request scope `''`, and `scopeAncestors` stops before an empty level, so in
`'hierarchical'` mode `''` is the ancestor of neither `.x` nor `.`.

A row held nowhere, at `''`, or an entry handed to `authorize()` with no scope or a
`null` one, also holds nothing it inherits (`placesOf`). Up to 6.0.0 such a row
still held each inherited role that declares its own scope at that scope, and
under `'hierarchical'` with `'override'` that role lifted a real ban there.

### 9.4 `scopeCovers`, and why it is exported

The other kind of scope — the one a *role or permission declares* — is matched
by `scopeCovers`, which `rbacVote` calls per `RbacGrant`:

```ts
export function scopeCovers(declared: string, requestScope: string | undefined, scopeMode: 'flat' | 'hierarchical'): boolean {
  if (matchesScope(declared, requestScope)) return true
  if (typeof requestScope !== 'string') return false
  return scopeMode === 'hierarchical' && declared !== '' && requestScope.startsWith(`${declared}.`)
}
```

A declared `''` covers `''` alone. `scopeAncestors` stops before an empty level,
so a role assigned at `''` is held nowhere below it, and a permission declared
there must not reach `.x` either. `rolesToPolicy` emits the exact condition alone
for `''`, so development's interpreter agrees with the table.

The exact-match arm routes through `matchesScope` rather than reimplementing
`===`. That matters: `matchesScope` had documented `'*'` as global for as long as
it existed, and the `===` it replaced said no. The scope contract was documented
in `resolve.ts`, contract-tested, and *called by nothing* — three expressions,
one contract, truth tables already drifted apart.

Both functions are exported from the package root as `iamScopeCovers` and
`iamScopeAncestors`, `iam`-prefixed because the root is one flat namespace
assembled from `export *`. They are the engine's own functions, not copies:
`scope-covers-contract.test.ts` asserts `pkg.iamScopeCovers === scopeCovers` and
cross-checks the flat axis against `matchesScope` over a 5×7 matrix.

Beyond what `matchesScope` already grants — exact equality, and `'*'` as a
global that covers even an absent request scope — the hierarchical arm covers a
descendant (`org-1` → `org-1.team-a`) and nothing else: not a prefix-sharing
sibling (`org-1` → `org-10` is false, because the test is
`requestScope.startsWith('org-1.')`), never upward, and never on an absent
request scope. `''` is an ordinary scope value, never a wildcard.

---

## 10. Everything else on the class

### `admin`

`engine.admin` is lazily built on first access (`engine.ts`) by
`createAdmin` (`engine.libs.ts`). It is the write surface: policies, roles,
assignments, attributes, `export`/`import`. Every write validates its input
first, calls the adapter, invalidates the matching cache, and only then emits its
`onMutation` event — in that order, so a write that threw emits nothing and a
consumer reacting to an event never reads a cache of this engine holding the
old answer. That holds for the writing engine and for engines in the same
process that share its invalidator. An engine on another node drops its cache
when the bus delivers the message, or at `cacheTTL` if the bus is down, so a
consumer that needs the new answer asks the engine that wrote. The
mutations sink is left off entirely when `hooks.onMutation` is unset, so an
unobserved install allocates no events at all.

Points where the admin layer is load-bearing for the engine's own guarantees:

- **Batch writes pre-validate every row** before writing any. A caller who fixes
  a malformed row and retries would otherwise double-apply every row that had
  already landed.
- **A batch is whole to a check, or refused.** `runRoleBatch` writes through
  the adapter's `assignRoleMany` or `revokeRoleMany` where it has one, which
  must be all or nothing to a reader. Without one, outside `withTransaction`
  (`transactional`), a batch that gives one subject more than one role
  (`iamSubjectWithManyRoles`, which compares subjects with `iamFoldedId`) is
  refused before any write with `IAM_ENGINE_BATCH_NOT_ATOMIC`
  (`meta: { subjectId, constraint }`): written row by row, a check between two
  rows saw a grant without the ban beside it. Drizzle refuses such a batch
  itself where it opens no transaction, and Prisma where `$transaction` runs no
  interactive one.
- **A batch that throws part-way still settles.** `settlePartialBatch` drops
  every cached subject (the set-based adapters cannot say how far they got, and
  dropping a cache entry that did not need it costs one reload where keeping one
  costs a wrong answer) and emits events only for rows known to have landed.
- **A move the engine makes itself adds before it removes.** With no
  `updateAssignmentScope`, `moveRoleScopes` reads and checks every move first
  (`prepareMove`: the grant boundary, the held grant, `assertWritableGrant` of
  both ends), then `runMoves` writes every grant at its new scope, then takes
  every old one, then reads each moved grant at its new scope and writes it
  again where missing (`confirmNew`). A subject holds the role at one scope or
  both all along. Outside a transaction a batch that moves more than one role
  of a subject, and a move between two spellings of one scope (`scopesAlike`),
  are refused with `IAM_ENGINE_SCOPE_MOVE_FAILED` and `reason: 'not-atomic'`.
  A failed add takes back the adds before it: `'restored'` when the store
  refused it before writing and all were taken back, else `'unsettled'`. After
  a failure past the adds nothing more is written: `settledAfterFailure` only
  reads, and `meta.unsettled` lists every move not done, `heldAtNeither: true`
  on one read as held at neither scope. `emitProgress` sends an event for each
  write that landed. `'lost'` is no longer thrown.
- **Saves are last-writer-wins.** `savePolicy` and `saveRole` replace the row
  with no version check, so a stale copy saved puts back what another admin
  removed. `deleteRole` takes the role from every holder and every `inherits`,
  for good: no save or import brings the grants back.
- **`setAttributes` caps the merged bag.** It reads the stored bag and refuses,
  with `too-many-keys`, a call that would take it past 256 keys; a call that adds
  no key still lands, and a bag the store reads as corrupt counts as empty.
- **`'*'` is refused as an assignment scope** on the grant direction and accepted
  on the lookup direction — a revoke addresses a row that already exists, and an
  operator holding `'*'` rows written before the guard has to be able to delete
  them. `updateAssignmentScope` therefore checks `fromScope` as `'lookup'` and
  `toScope` as `'grant'`.
- **`import` checks the whole snapshot before its first write.** Every row goes
  through the validator and `assertStorableRow`, every id and row through the
  adapter's `assertWritableId` and `assertWritableRow` where it has them, each
  awaited (the HTTP adapter's refuses an id it cannot put in a URL; drizzle and
  prisma refuse a value longer than its column), the stale ids too in `replace`
  mode, and the result
  through `assertStoreFits`. A snapshot any of them refuses leaves the store as
  it was. A refusal names the row by its place, as `policies[37].name`. Then
  `assertIdsApart` asks the adapter's `idsKeptAsOne`, once a kind with each id at
  its last row, and refuses ids the store keeps as one with `IAM_ENGINE_PARAM_INVALID`
  (`reason: 'collides'`, `with` the other row's place or `'stored'`).
  Interleaving meant an invalid row halfway through left the store
  half-applied, and in `replace` mode the deletions had already landed, so deny
  policies could be gone with nothing written back.
- **`import` orders its writes so a store that fails partway allows no more
  than the old rows or the snapshot, when at most one write can do both.** A
  lost connection or a timeout still leaves the rows before it. The writes are
  planned before the first one, by
  `IMPORT_STEP` (`engine.libs.ts`): what can only take access away first (a
  policy that only denies, the delete of a stale policy that only allows, a row
  saved as it is stored, by `votesAlike` and `grantsAlike`), what can only add
  it last (a policy that only allows, then the delete of a stale policy that
  only denies), and in between the policies that can do both, those that keep
  all the stored policy denied (`keepsWhatItDenied`) first, then the roles, the
  stale roles' deletes and the stale policies that can do both. `votesOf` counts
  an allow with a condition as both, since where its condition fails the
  policy votes the default, deny, and under the default combine that denies the
  request. A role is both: under that combine its permissions deny whoever does
  not hold it. When at most one write can do both, no failure leaves the store
  allowing what neither the old rows nor the snapshot allow: a failure up to
  that write leaves the old rows narrowed, one after it the snapshot not yet
  widened. `import-validates-before-write.test.ts` fails the n-th write for
  every n, over named cases and 240 drawn at random. With two or more, a failure
  between them can, as in 6.0.0. A role save or delete can carry the
  replacement of a deny a policy rewrite drops: moving a policy's deny on
  reading `secret` into a permission of `reader` saves the policy at `both` and
  the role at `roleSave`, and a failure between them lets whoever lacks `reader`
  read it. So can a permission moved from one role to another, or two rewritten
  policies that each drop a deny the other brings. Inside `withTransaction` any
  failure rolls the import back on a driver whose transaction awaits its
  callback: Drizzle's node-postgres, postgres-js and mysql2 sessions do.
  better-sqlite3 and `bun:sqlite` run the callback synchronously, so the import
  runs outside the transaction: better-sqlite3 throws `Transaction function
  cannot return a promise` and rolls back at once, and `bun:sqlite` commits at
  once. Prisma's D1 adapter, and a drizzle `sqlite-proxy` that keeps no
  connection per transaction, take a transaction and roll nothing back. A
  snapshot id held twice is written once, as its last row (`lastOfEachId`), so
  the reorder cannot put an allow-only version after a deny of the same id; the
  counts and events count it once. The policy steps need the stored policies:
  without them an allow-only save has no step that fits, since over a row that
  only allowed it can take access away and over none it only adds. So a merge
  stops at a policy list the adapter cannot read (`storedRowsToMerge`), with the
  adapter's own error, as `replace` does; 6.0.0 merged on. A role list it cannot
  read does not stop a merge: every role save is planned at `roleSave` whatever
  was stored, and only an unchanged role, a no-op, would go earlier. Under
  `policyCombine: 'first-applicable'` the engine passes `orderedPolicies`, and
  every policy save goes in the snapshot's order at one step, since there the
  order of the policy list decides and an adapter like memory lists rows in the
  order they were written. In `replace` mode a stored policy that stands out of
  the snapshot's order is deleted just before it is saved again
  (`outOfPlace`), since a save keeps a stored row's place; the longest start of
  the snapshot already stored in order stays put. Between the two the policy is
  missing, and the policies after it and the synthetic RBAC policy decide what
  it denied, which no order of the writes avoids. So the move runs only in the
  admin of `withTransaction` (`transactional`), whose rollback puts the row
  back in its place; outside one `assertOrderKept` throws
  `IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION` before any write, naming the
  first policy it would move by its place. Where the driver's rollback undoes
  nothing, `movePolicy` saves the stored policy back when the delete or the
  save after it fails, so the deny is not lost. `keepOrder: true` asks for the
  snapshot's order under any combine, in either mode. Outside a transaction it
  keeps the safe steps, and refuses a snapshot they cannot keep: a move, or a
  new policy listed before one with a lower step, such as an allow before a
  deny. In a transaction it writes the snapshot's order, moves included.
  Without it, an engine on another combine keeps a stored policy's place and
  puts a new id last, so a new deny can land behind a stored allow, and a
  first-applicable engine reading the store allows. Import such a store with
  that engine, or with `keepOrder: true`, in `withTransaction`.
- **Text that is not well-formed is refused where a store would keep it as other
  text.** `assignRole`, `assignRoles`, `updateAssignmentScope` and
  `moveRoleScopes` refuse such a subject id, role id or scope to grant, and
  `setAttributes` and `getAttributes` such a subject id, with
  `IAM_VALIDATION_FAILED` before the adapter is asked (`assertWellFormedId`).
  `revokeRole`, `revokeRoles`, `deleteRole` and `deletePolicy`
  take such ids, so what 6.0.0 stored under them can still be removed. A store
  that keeps text as UTF-8 looks the id up as U+FFFD, so such a revoke also takes
  the grant away from the U+FFFD form of the id. On Prisma 6 the query engine
  refuses the half itself: such a revoke, delete or move throws
  `PrismaClientUnknownRequestError` and removes nothing, so pass the U+FFFD form
  there. `invalidateSubject` and `invalidateRoles` drop the cached
  checks of that form too and publish both forms, so no engine serves the grant
  or the role the store took until `cacheTTL` ends.
- **A write refuses a row that a store would refuse or keep as other values.**
  `savePolicy`, `saveRole` and every row of `import` go through
  `assertStorableRow` (`src/shared/storable.ts`), and every adapter's own save
  does too, through `iamAssertSavablePolicy` and `iamAssertSavableRole`. It
  refuses half of a surrogate pair on its own and U+0000 in any text or key of
  the row: a text column keeps the first as U+FFFD, Postgres `jsonb` and MySQL
  `JSON` refuse it, and Postgres refuses U+0000 in both. It refuses a `version`
  that is not a whole number from 1 to 2147483647, a `name`, or a role's
  `scope`, without a character other than white space, which the SQL schemas'
  checks refuse, and `NaN` or `Infinity` anywhere, which JSON keeps as `null`: a
  deny on `level lt Infinity` read back as `lt null` would never apply. Each
  issue is `IAM_VALIDATION_FAILED` at the path, never quoting the text. A load
  still reads such a row, and refuses only what a store compares, as the load
  section says, so a row 6.0.0 stored that way stays readable. It does not know
  a schema's column sizes: MySQL refuses an id or a name over 191 characters, a
  description over 1,024, and JSON nested deeper than 100.
- **The validator is lazily imported** (~15 KB gzipped) and memoised, so only the
  first admin write waits for it.
- **`savePolicy`, `saveRole` and `import` refuse a write the engine would not load.**
  `assertStoreFits` reads the stored rows, puts the written ones over those of
  their ids (`rowsAfterWrite`), and counts them against the engine's `maxPolicies`
  and `maxRoles` (`rowCaps`, which the transaction view passes as well), then the
  table's pairs and the index's entries with `tableSizeOf`. Past any of them it throws
  `IAM_VALIDATION_FAILED` with `LIMIT_EXCEEDED`. Refused at `compileTable` instead, the write would deny
  every check, the admin's own with them. Two writes at once can pass it together;
  the table's own refusal then holds. The read costs each write one listing of
  the store, so a loop of thousands of saves is slower than one `import`. A list
  that throws `IAM_UNREADABLE_POLICY` or `IAM_UNREADABLE_ROLE` counts as empty
  (`storedRowsToCount`, `readableOrNone`): the broken row already denies every
  check, and a write is how an admin repairs it. `import` in `replace` mode reads
  the store with `storedRows` instead, since it deletes what it lists, and stops
  at such a row as it did before; in `merge` mode `storedRowsToMerge` stops at a
  policy it cannot read and goes on over a role.

### `withTransaction(client)`

```ts
try {
  const pending = await db.transaction(async (tx) => {
    const perms = iam.withTransaction(tx)
    await perms.admin.assignRole(userId, 'admin', orgId)
    await tx.insert(members).values({ userId, orgId })
    return perms.pending
  })
  await pending.flush()   // invalidate + broadcast only after the commit
} catch (err) {
  iam.cache.invalidate()   // the COMMIT may have landed: clear every cache, here and on the peers
  throw err
}
```

A failed `COMMIT` is an unknown outcome, not a rollback: the writes may have
landed, and the callback never hands back `pending`. The `catch` clears every
cache and publishes `{ kind: 'all' }`; after a real rollback that costs a
reload. better-sqlite3 and `bun:sqlite` cannot hold this async callback:
better-sqlite3 throws `Transaction function cannot return a promise` and the
writes go on outside the transaction, and `bun:sqlite` commits each write at
once. On those drivers write through `engine.admin` without a transaction.

Throws when the adapter has no `withClient`, rather than silently leaving the
writes outside the caller's transaction.

The returned `Bound.IamEngine` re-declares each read method explicitly rather
than spreading, so the bound surface stays reviewable against the unbound one.
Reads run on a private engine built from the same config with the adapter swapped
and **caches of its own**. They start empty, so the first bound read reaches the
transaction-bound adapter and sees the transaction's own uncommitted writes, and
uncommitted data never enters the shared caches. Later reads come from the
transaction's own caches, which every `perms.admin` write clears; a row written
with `tx` itself after a read is not seen. The
invalidator is dropped from the bound config: a bound engine must never broadcast
mid-transaction, and must not subscribe either, or a facade built per transaction
leaks a subscription each time. A rollback needs no cleanup — drop the facade, or
call `pending.discard()` to say so explicitly — unless the shared engine reads on
the transaction's connection, as on one SQLite connection. There it may have cached
a row the rollback undid, so call `discard()`: it clears, on this engine alone,
what the transaction's writes touched (`ISharedTarget.rolledBack` in
`engine.bound.ts`). `flush()` goes through `ISharedTarget.committed`, which clears
and publishes and resolves once every publish has; a publish that throws or
rejects fails the entry, so `flush()` keeps it for a retry. On one connection
shared by the process an open transaction takes in every statement the process
sends, from other requests too: its rollback undoes their writes, a ban that
already resolved included, `discard()` cannot mend that, and their reads see its
middle state. Give each transaction a connection of its own, make other
statements wait while one is open, or do not use `withTransaction` there.

A nested transaction, `perms.engine.withTransaction(sp)`, is built over the same
shared engine, not over `perms.engine`. Each of its writes also reaches the outer
admin's sink, clearing the outer view and recording into the outer `pending`, so
the outer flush after the commit clears the shared caches for the nested
writes whether or not the nested `pending` was flushed. Before 6.1.0 the nested
writes cleared only `perms.engine` and never reached the shared engine or its
peers. Only the outermost flush, after the real commit, clears the shared
caches, publishes and sends events. A nested flush, once its savepoint is
released, hands its events to the outer `pending`; a nested discard, after a
rollback to the savepoint, drops them and takes back what an earlier flush
handed up. The outer flush sends no event of a nested `pending` neither flushed
nor discarded, and logs that it found one.

The constructor reads each option once, by name, wherever the config holds it
(`readEngineConfig`), so a config built from a class with getters or from
`Object.create(defaults)` keeps every option, and refuses a key it does not
read with `IAM_ENGINE_INVALID_CONFIG`. `withTransaction` builds from that copy,
so a field changed on the caller's object afterwards, `mode` say, reaches
neither. The `hooks` object is
shared by reference, as the engine reads it in place
(`a-transaction-and-the-shared-engine.test.ts`).

### `preload(opts?)`

Loads the policies and roles and builds the compiled table, so the first request
pays for neither. `'first-applicable'` has no table, so there it warms
`mergedPolicyCache` instead.

A table that cannot be built makes `preload()` throw, so a broken policy or role
shows up at boot and not as denied requests.

#### `{ validator: true }` — a check on rows the adapter did not check

`engine.admin` validates every policy and role it writes; all six adapters call
the same gate. The file, redis, http, prisma and drizzle adapters run it again on
every row they read and refuse a bad one with `IAM_UNREADABLE_POLICY` or
`IAM_UNREADABLE_ROLE`, which denies every check. A memory adapter seed and a
custom adapter's row are not checked: they are loaded and evaluated exactly as
stored.

That is not a theoretical risk, because the two failure modes differ:

| Invalid row | Evaluation |
| --- | --- |
| A condition the evaluator refuses (`eq` against an array) | Indeterminate: a deny if the policy has any deny rule, else its `defaultEffect`. Loud: `onPolicyError` hears of it. |
| A rule that merely never matches (`actions: ["read\n"]`, an unreachable resource pattern) | The rule misses. A **deny** in that shape silently never fires. |

`preload({ validator: true })` loads the validate chunk and runs
`validatePolicy` / `validateRole` over every stored policy and role, then throws
`IAM_ENGINE_PRELOAD_VALIDATION_FAILED` once. `meta.count` is the exact number of
offending rows, and `meta.problems` names up to ten of them, such as
`policy "planted-0": Action must not contain control characters`, or
`role at index 2` for a row without a text `id`.

The validators have their say before the table: `preloadEngine` starts the table
build, waits for it to settle, runs the validators, and only then rethrows the
build's error. A row the table cannot be built from is then named among the
others, instead of `IAM_POLICY_COMPILE_FAILED` for the first one alone.

Only `type: 'error'` issues count; a `BROAD_ALLOW` warning is not a boot failure.
Without the flag `preload()` runs no validator, so the cost is opt-in — but so is
ever finding out.

### `healthCheck()`

One timed-out `listPolicies()` round trip plus `_getCompiledTable()`, then a
stats snapshot. Cheap enough for a `/healthz` route.

```ts
interface IHealth {
  ok: boolean
  adapter: 'ok' | 'fail'
  cacheHitRate: number      // pooled across all five caches; 0, not NaN, with no traffic
  adapterLatencyMs: number
  lastError?: string
  invalidator?: { subscribed: false }  // present only when invalidations are known not to arrive
}
```

The probe never throws: a health endpoint that throws tells a load balancer
nothing it can act on. An engine whose table cannot be built answers no check,
so the probe includes the table build and goes red for it.

### `stats`

```ts
engine.stats.get()    // { policies, roles, rbacPolicy, mergedPolicies, subjects } × { hits, misses, size }
engine.stats.reset()  // zero the counters, keep the entries
```

Counters accumulate from construction. `reset()` deliberately does not clear
contents: an operator sampling a rate wants the window reset, not a cold cache
and the latency spike that follows.

---

## 11. Things that will bite you

- **Naming `TMode` does not set `mode`.** Pass `mode` explicitly, always. §2.3.
- **`cacheTTL: 0` rebuilds the table on every request.** Fine in tests,
  catastrophic in production.
- **`getEffectiveRoles` and `explain` reject on adapter failure** while
  `can`/`check`/`permissions` fail closed. Wrap them.
- **`permissions()` and `explain()` throw on a malformed `subjectId`**;
  `can()`/`check()` return a deny. Two contracts, deliberately.
- **`can()` with an invalid `subjectId` does not reach `onError`.** A dashboard
  built on that hook will not see it. `afterEvaluate`, `onDeny` and `onMetrics` do
  (§8.1).
- **`afterEvaluate` / `onDeny` do not fire when `authorize` catches an error**, in
  either mode. Only `onError` and `onMetrics` do. That is a deliberate choice, not
  an oversight. The other denies in §8.1 do reach them.
- **Production's `IDecision` has no `policy` or `rule`.** Do not build an audit
  log that depends on them and then switch modes.
- **`policyCombine: 'first-applicable'` silently costs you the compiled table**
  in development and is refused outright in production.
- **More than `maxRoles` roles (10,000 by default) denies everything.** The role
  load throws `IAM_ENGINE_ROW_CAP_EXCEEDED` before any table is built. Raise
  `maxRoles` before the catalog gets there.
- **`defaultEffect: 'allow'` needs `allowFailOpen: true` in *both* modes.** Since
  commit `8a2f5146` the same opt-in also gates the public `iamEvaluatePolicy` /
  `iamEvaluatePolicyFast` exports, which used to absorb a throwing rule into a
  permit on their own regardless.
- **An adapter that implements `getSubjectGrantBoundary` and lets it throw, at
  once or by rejecting, disables subject caching for that subject** — correct,
  but it will show up as adapter load, not as a wrong answer. The check answers
  with the roles the same load read, so it grants nothing the store does not.
  Watch for the `console.warn`.
- **`cache.invalidateSubject` does not rebuild the compiled table.** It does not
  need to; but if you were relying on a subject invalidation to pick up a
  *policy* change, it will not.
