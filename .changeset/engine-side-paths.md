---
'@gentleduck/iam': patch
---

**`authorize()` now matches roles reached through `inherits` in `targets.roles`, for allows and denies alike, as `can()` always did.**
It took the subject you built as it was, so a policy that targets a role, or a condition on `subject.roles`, saw only
the roles you listed. A deny on `viewer` did not stop a subject you gave `['editor']`, where `editor` inherits
`viewer`. This affects any app that builds the subject itself, such as one that projects a session into it as the
duck-auth guide does, and that has a policy on a role another role inherits. `authorize()` now adds every role the
given ones inherit, from the role list the engine loads, and with a scope it does the same for each of
`subject.scopedRoles`, each inherited role held at its own declared scope, as `can()` does. So an inherited role that
declares a scope of its own is held at that scope even when none of the scoped roles you passed is in it, and its
permissions and the policies that target it apply there. Say `editor` inherits `org2-admin`, declared at `org-2`, and
you pass `editor` in `org-1` only: a check in `org-2` now gets what `org2-admin` grants. Look for roles that inherit a
role scoped elsewhere. Under `scopeCombine: 'override'` an inherited role held at a scope narrower than the grant that
confers it displaces that grant there, as in `can()`, so a deny that targets the conferring role no longer applies there
in `authorize()` either. The roles you gave keep their places and the inherited ones come after them, and
`beforeEvaluate` sees them. Roles that are not a list of text are still left for `beforeEvaluate` to repair, and what it
returns gets the inherited roles too. With no `beforeEvaluate`, a subject whose roles inherit nothing is passed on as it
was. Check your allow policies too: one that targets an inherited role applies now, as it does in `can()`. A subject
holding a role more than 32 levels below another is denied, and `onError` gets `IAM_INHERITANCE_TOO_DEEP`. If you closed
the roles yourself with `resolveEffectiveRoles`, you may stop. A production check still allocates no more than in 6.0.0,
and most allocate less, as the engine no longer calls the step that fires `afterEvaluate`, `onDeny` and `onMetrics` when
none of them is wired. In `authorize()` a subject whose roles inherit others gets a new role list, and with a scope new
scoped roles. For a scoped role that inherits another, a production `authorize()` still allocates a little less than in
6.0.0, 3,690 bytes against 3,850, and takes about a sixth longer, as it holds the inherited role that 6.0.0 dropped.
With nothing cached, as at `cacheTTL: 0`, `authorize()` reads the role list once, as 6.0.0 did, and closes the subject
over it. It then allocates about an eighth more than in 6.0.0 and takes about a tenth longer, as it checks the lists it
loads and works out every place an inherited role is held. With `beforeEvaluate` wired too, it reads the list before the
hook, to close the roles the hook sees, and again after it, so a write that lands while the hook runs applies to the
check. It then allocates about three fifths more than in 6.0.0 and takes about seven tenths longer.

**`explain()` and `policyCombine: 'first-applicable'` refuse a role and policy set too large for the table.** Past a
million action and resource pairs, building the compiled table throws `IAM_TABLE_TOO_LARGE` and every check is
denied. `explain()` builds no table, so it answered such a set anyway and could report as allowed what every check
denied. So did each check under `'first-applicable'`, which has no table. Only development is affected, and only rows
written outside `engine.admin` get there. `explain()` now throws `IAM_TABLE_TOO_LARGE`, and `'first-applicable'`
denies every check with it and reports it once, as the table build does.

**In development, a write to a decision no longer changes later checks.** The `rule` on the decision that `check()` and
`authorize()` return, and that `afterEvaluate` and `onDeny` get, was the cached policy's own rule, and so were the rules
in an `explain()` trace. A hook or a caller that wrote to it, such as one that redacts condition values before logging
them, changed every later verdict for every subject until the policies were loaded again. A hook that wrote
`decision.allowed` also changed what `check()` and `can()` returned. Now the caller gets a copy, and the hooks share one
of their own. A rule, a group or a condition that your adapter made of a class, such as an ORM's model, is copied into a
plain object too: its own fields, and those the engine reads of it, also through the getters of its class. Its methods
are not on the copy, so a hook that called one must read the field instead. An object of a class in `metadata` is kept,
unless a condition holds it too. The verdict, and whether `onDeny` fires, come from the engine's own result. So in both
modes `onDeny` now fires on every deny, also when an `afterEvaluate` hook wrote `allowed`, where production used to skip
it. Production returns what it returned before. The caller's copy is made as part of the evaluation. A rule that cannot
be copied, such as one whose adapter reads a column in a getter that throws, makes `check()` and `authorize()` deny with
`failure: 'evaluation'`, and `onError` gets the error. 6.0.0 made no copy, so such a rule decided as any other.
`explain()` throws the error. `can()` copies nothing for itself, so it answers from the verdict, and `permissions()`
does the same. There such a rule fails only the hooks' copy: neither hook fires, and `onError` gets the error once per
check.

**A subject the hooks cannot copy is reported to `onError`.** A subject whose adapter reads an attribute in a getter
that throws cannot be copied for the hooks. The copy that `onError` was to get then threw inside the hook's wrapper, so
`onError` was never called and the console blamed it, and `permissions()` rejected with the getter's error. 6.0.0 did
the same. Now `onError` gets the error with a subject that holds the id and the roles alone, for that check's other
errors too, and `permissions()` resolves. A check that was evaluated keeps its verdict, and neither `afterEvaluate` nor
`onDeny` fires for it. With `beforeEvaluate` wired the check is denied, as before, since the hook's copy is what gets
evaluated.

**A role scoped to a value that starts with `$` covers what is below it at any length.** In `'hierarchical'` mode,
`rolesToPolicy` tested what is below such a scope with a `matches` pattern, and a pattern is refused past 128
characters, as is an input past 2,048. The table compares the text and allowed. So in development such a check was
denied with `IAM_ENGINE_INTERPRETER_DISAGREEMENT`, and `explain()` reported a deny, for an 88-character `$` scope or a
request scope over 2,048 characters. Production was right. The test now compares text, with a value marked in memory
as not a reference. A copy of the generated policy made through JSON or `structuredClone` loses that mark and reads
the value as a reference again. That value is the scope and a `.`, a path with an empty segment, which now resolves to
nothing (see below). So such a copy denies below the scope, where the pattern 6.0.0 wrote allowed. If you store what
`rolesToPolicy()` returns, build it again from the roles when you load it.

**A `$` reference with an empty segment resolves to nothing.** This holds for every condition, as for the copy above. A
value such as `$resource.attributes.tenant.` or `$subject..id` read the field named `''`, and now makes its condition
Indeterminate, so a policy with a deny rule denies and `onPolicyError` is called. `resolveConditionValue` returns `null`
for one. A presence test (`exists`, `not_exists`) reads no value and is unchanged. `validatePolicy` now warns about such
a reference with `UNRESOLVABLE_VALUE`. Look for a condition value that starts with `$` and ends with `.` or holds `..`.

**A condition field with an empty segment is Indeterminate too.** A field such as `resource.attributes.tenant.` read the
key named `''`, which the request supplies. So `deny if resource.attributes.tenant. neq 'acme'` let a resource with
`tenant: { '': 'acme' }` through. 6.0.0 did the same. Now such a field reads nothing, as such a reference does, and its
condition throws `IAM_CONDITION_OPERAND_TYPE` for every operator, presence tests included, in the table and in the
interpreter alike. So a policy with a deny rule denies, any other votes its `defaultEffect`, and `onPolicyError` is
called. `resolve()` returns `null` for such a path. `validatePolicy` warns about such a field with `UNRESOLVABLE_FIELD`,
and the engine reports it once when it loads the policy. Both now say that the condition is Indeterminate. Look for a
condition field that starts or ends with `.` or holds `..`.

**An adapter method that throws before it returns a promise no longer leaves a rejection that nothing handles.** The
engine started the `adapterTimeoutMs` timer before it called the adapter. When a method of an adapter of your own threw
at once, such as one that checks its connection first, the check still failed closed, but the timer ran on, and when it
ran out it rejected a promise that nothing held. Node ends the process on that by default, so an outage of the store
could end the app a few seconds later. 6.0.0 did the same. The timer now starts once the call has returned, and a method
that throws at once gives back a rejection, so it leaves no timer behind. The reads started beside it in the same load
are held now too: one that then failed was a rejection nothing handled as well, and ended the process. A
`getSubjectGrantBoundary` that throws at once now goes on as one that rejects: the check answers with the roles the load
read, and the subject is not cached.

**An admin write that lands after `adapterTimeoutMs` no longer leaves the old answer cached.** The engine clears its
caches and publishes when the call times out, but the write can still land later. A check run in between cached the old
rows again, on this engine and on every engine that heard the event, so a revoke that landed late kept its grant until
`cacheTTL` ended. 6.0.0 did the same. When an admin write that timed out settles after all, fulfilled or rejected, the
engine now clears every cache again and publishes `{ kind: 'all' }`. So each admin write that times out, as in an outage
of the store, also drops every cache on every engine once it settles. An admin read gets no such clear.

**An admin write that the adapter gave up on itself no longer leaves the old answer cached either.** An adapter with a
timeout of its own can reject before `adapterTimeoutMs` runs out. On a write, the HTTP adapter's default `timeoutMs` of
5,000 ties the default `adapterTimeoutMs`, whatever `retries` says, and wins when its first try goes out and `headers`
is not a function. Any shorter `timeoutMs` wins. The engine then saw a plain failure and had nothing to wait for, and
when the server applied the write
afterwards, a revoked grant stayed cached on every engine until `cacheTTL` ended. 6.0.0 did the same. Now a write that
fails with no coded refusal, or that settles late with one, is followed by one more clear of every cache, published,
twice `adapterTimeoutMs` later, or 10 seconds when it is `0`. So in an outage of the store, each admin write that fails
also drops every cache on every engine once more, and the checks after that read the store again. When the adapter gives
up first, the write went out at most `adapterTimeoutMs` before, so a store still working on it may take three times what
you allow one call. A coded refusal, such as `IAM_ROLE_NOT_FOUND` or a 4xx answer, applied nothing and gets no such
clear, but an HTTP 5xx answer does, as a gateway that gave up may still see its store apply the write. Keep an
adapter's own timeout for a write above `adapterTimeoutMs`. `IamHttpAdapter` sends a write again only when it cannot
have reached the server, after a refused connection or a name that does not resolve, and never after a timeout or an
answer, so for it that is `timeoutMs`, whatever `retries` says. Then the engine's timeout fires first, and its clear
follows the write's own answer.
The admin docs now say what to do after a write times out, and that a grant that timed out can land after a newer revoke
and win in the store, which the caches then follow.
