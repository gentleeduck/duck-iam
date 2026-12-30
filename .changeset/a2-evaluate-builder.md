---
'@gentleduck/iam': patch
---

**A `.when()` callback that returns a `When` of another copy of the package keeps its conditions.** This is a security
weakness that 6.0.0 has. An app can load the ESM and the CJS build at once, or two versions, and each holds its own
`When` class. A `.when()`, `whenAny()` or `grantWhen()` callback, or a nested `and`, `or` or `not`, that returned the
other copy's `When` was taken for nothing returned, so the rule or role permission built with no conditions and
granted everyone. Now every copy marks its `When` with a `Symbol.for` brand and reads a marked one through its own
build methods. A callback that returns anything else, such as a built group, a rule builder, `null` or a `When` of a
copy older than 6.1.0, throws `IAM_BUILDER_WHEN_CALLBACK_INVALID`. Returning nothing still means the builder passed in.

**A nested condition callback cannot reach the builder it is nested in.** This is a security weakness that 6.0.0 has.
`w.not(() => w.isOwner())` drops its argument and chains onto the outer builder, so it built "A and not A" and a deny
written that way never fired. While a nested callback runs, every builder around it is now in use, and returning one or
calling a method on one throws `IAM_BUILDER_WHEN_CALLBACK_INVALID` with reason `builder-in-use`. A shared group built
elsewhere is still taken.

**A scope or role id that starts with `$` is compared as text in the builder.** This is a security weakness that 6.0.0
has. `forScope` with one scope, `When.scope` and `When.role` read such an id as a reference to the request, so a rule
for the tenant named `$scope` held in every scope. They now write it the way `rolesToPolicy` does, so it is never
resolved. Every other id is written as before.

**The builder refuses a scope that is no text, and `resourceType('*')`.** `RoleBuilder.scope(undefined)` and
`grantScoped(undefined, ...)` built a role held in every scope, and `forScope(null)` and `When.scope(null)` built
`scope eq null`, which holds for every request that names no scope. `When.resourceType('*')` matched only a resource
whose type is the text `*`, so a deny written with it never fired. These now throw `IAM_BUILDER_ARGUMENT_INVALID`, with
reason `not-text` or `wildcard`, and with declared resources `resourceType('*')` no longer compiles. `grant()` with no
scope still means global. To mean any type, leave the `resourceType` condition out.

**The rule builder refuses a rule whose conditions hold for everyone.** `RuleBuilder.build()` refuses a rule that
configured nothing, since its defaults allow everything on everything. A `when()` whose group held only empty nested
groups, as `w.and(a => a)` from a claims list that came out empty, or only a condition such as `nin []` that holds for
every request, passed that refusal and built allow `*` on `*`. Now `when()` and `whenAny()` count only a group that does
not hold for every request. An empty `any`, or `in []`, still counts, since it holds for no one.

**Only the boolean `true` opts in to `defaultEffect: 'allow'`.** This is a security weakness that 6.0.0 has. The engine
and the public evaluators took any truthy `allowFailOpen`, so the text `'false'` from an env var turned on the widest
allow. `explainEvaluation` took no opt-in at all. Now the engine's constructor, `iamEvaluate`, `iamEvaluatePolicy`,
`iamEvaluatePolicyFast` and `explainEvaluation` share one gate. An `allowFailOpen` that is no boolean, or a
`defaultEffect` other than `'allow'` or `'deny'`, throws `IAM_ENGINE_INVALID_CONFIG`. If you call `explainEvaluation`
with `'allow'`, pass `true` as its new last argument.

**The public evaluators refuse what the engine refuses, and read the clock as it does.** This is a security weakness
that 6.0.0 has. `iamEvaluate`, `iamEvaluatePolicy` and `iamEvaluatePolicyFast` evaluated the reserved refusal token, so a
`'*'` grant allowed `GET /posts/../admin`, which `iamDefaultResource` maps to it. They took a policy holding half of a
surrogate pair, which the engine refuses. And they gave a request no clock, so a deny on `environment.now after <date>`
was skipped where the engine denied. Now they deny the token with the engine's own decision (`false` from
`iamEvaluatePolicyFast`), refuse such a policy with `IAM_POLICY_COMPILE_FAILED`, and fill in `environment.now` when it
is missing. `environment: { now: null }` now counts as no clock, in the engine too; it counted as a pinned clock, which
skipped the same deny. `explainEvaluation` does all of this as well.

**`iamEvaluatePolicyFast` answers from the rules the policy holds now.** This is a security weakness that 6.0.0 has. It
cached a policy's rule index per rules array and rebuilt it only when the length or the algorithm changed, so a deny
put in place of an allow by index, a splice that kept the length or a reorder went on allowing. Now the public wrappers
drop the index when the array holds other rules than at the last call. `iamIndexPolicy` now returns a new index each
call. Do not edit a rule object in place: give a new rule or a new rules array.

**A table build takes time linear in a policy's `targets`, and a repeated name is filed once.** This is a security
weakness that 6.0.0 has. Each pair of a rule was tested against the whole of `targets.actions` and `targets.resources`,
so a policy with 20,000 entries took about 10 seconds to build and blocked the process on every rebuild, and the report
of dead targets did the same. A rule that named one action or resource twice ran its conditions once per repeat, up to
992 times a check. Now the table reads the targets as sets, files each distinct name once, and the report gives the
same answers in about the length of each pattern.

**A request whose attributes or environment is no object is refused.** A `resource.attributes`, `environment`,
`subject.attributes` or subject that was a promise (an async loader not awaited), a `Map`, a `Set`, a list or text read
as empty, so a deny on it was skipped. The request check now refuses it with `IAM_VALIDATION_FAILED`, and the engine
denies the check and reports it to `onError`. An instance of a class is still an object, and `null` or a missing bag is
none.

**A policy whose `targets` hold an unknown key or a `null` list is Indeterminate.** Every evaluator read
`targets: { role: ['admin'] }`, or `roles: null` from a custom adapter or a memory seed, as no targets, so the policy
applied to everyone. Now such a policy votes deny if it carries a deny rule and grants nothing otherwise, and
`onPolicyError` gets `IAM_EVALUATE_POLICY_TARGETS_UNREADABLE`. A stored one still loads, so one bad row does not fail
every check, and `validatePolicy` already refuses both on the write path.

**`iamEvaluatePolicyFast` skips a throwing role grant, as the other evaluators do.** On `rolesToPolicy` output a
condition that met a request field of the wrong type threw from the fast path, while `iamEvaluate` and
`iamEvaluatePolicy` skipped that one grant and answered from the rest. All three now skip it.

**`asIamError` keeps an `IamError` of another copy of the package.** It rewrapped one under the fallback code, so an
error handler answered 500 for an `IAM_ROLE_NOT_FOUND` or an `IAM_VALIDATION_FAILED` from the other build. It now keeps
any `Error` named `IamError` whose code is one of the package's own.

**`onPolicyError` names the role whose permission cannot be evaluated.** A throwing role permission was reported under
`__rbac__` alone, so with many roles nobody could tell which to fix. When the error is an `IamError`, the hook now gets
a copy with the same code, the role that lists the permission in `meta.roleId`, the permission in `meta.permission`,
and the original on `cause`. The policy id is still `__rbac__`.

**A decision from a policy that could not be evaluated names that policy.** In development `authorize()` returns it,
and it named no policy, while `explain()` did. It now carries `policy`.

**`onMetrics` no longer reports `failOpen` under `allow-overrides` when a rule gave the allow.** Such an allow decides
whatever `defaultEffect` says, yet the table raised `failOpen` whenever another vote fell back to the default, and the
interpreter did when that vote came first. Both now raise it only when no rule allowed. Under `'and'` nothing changes.
If you alert on the fail-open rate with `allow-overrides`, expect it to drop.
