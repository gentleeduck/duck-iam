---
'@gentleduck/iam': patch
---

**With a hook wired that is handed the request, the engine reads one plain copy of it, made at the call, with every
key it holds.** This is a security weakness that 6.0.0 has. The copy a hook was handed, and the one `explain()` and the
development interpreter read, left out a key that is not enumerable, as `Object.defineProperty` makes one, so a deny
that read such a key never fired. With no hook wired, `authorize()` also dropped such a `scope` or environment key when
it set the clock, and in development mode a role permission's condition with such a key was read without it, so the
check was denied as a disagreement between the table and the interpreter. And the engine copied the request only for
`beforeEvaluate`. The other hooks were handed the caller's own objects, so a hook that redacted the request in place
changed the caller's objects and the next check that reused them. `permissions()` handed the caller's environment and
attributes to the hooks when the subject could not be loaded, read the clock and spread the environment once per check,
and handed a `beforeEvaluate` wired during the batch the cached subject. Now, with `beforeEvaluate`, `afterEvaluate`,
`onDeny` or `onError` wired, `authorize()`, `can()`, `check()` and `permissions()` copy the request before their first
await, each field read once and every own key kept, and every hook is handed that copy or one of its own. `explain()`
always copies. The copy keeps a field of a list other than its items, as `tags.owner`. A list of a class, as a subclass
of `Array` makes, or one from another realm, is copied into a new list with what its getters answer, so a deny on one
applies and a hook's write to it reaches neither the caller nor the cached subject. Such a list whose class holds a
field that is a value, which a condition cannot read, is refused with `IAM_VALIDATION_FAILED`. A list with holes is
copied by the items it holds, where one of length `2 ** 32 - 1` cost seconds with a hook wired. A request whose
environment or attributes are nested more than 1,024 levels deep, or hold a getter that throws, is refused with
`IAM_VALIDATION_FAILED` where the copy ran out of stack. The copy does not call a getter named `then`, as an extractor's
answer may hold, which would read it once more after the code that awaited the answer read it; a condition that reads
such a `then` is refused with `IAM_VALIDATION_FAILED`, so the check is denied. A batch reads one clock. An app that
relied on a hook writing to its own request objects must return the changed request from `beforeEvaluate` instead.

**A check reads what decides it as it was at the call.** This is a security weakness that 6.0.0 has. With no hook
wired, the engine copied nothing, and read the subject that `authorize()` was handed, the resource that `can()` and
`check()` were handed, and the environment and attributes of every check, after its first await. An app that reuses one
request object for its checks, as a session's cached subject, and changes it for the next check while one runs, had the
one under way checked with the other's roles, grants, id or attributes, so it could be allowed what only the other may
do. Now each check copies them one level deep at the call, also with no hook wired: the subject's id, its list of roles,
its scoped roles and each grant in them, and its attributes, the resource's type, id and attributes, and the
environment, each with every own key it holds. A subject or a resource of a class is read through, as before, but for
these fields, which are read once. The engine sets its clock on its own copy of the environment, never on the caller's.
A value nested deeper than that, as an object inside the attributes, is read when the conditions run, as 6.0.0 read it,
so an app must not change it until the check has answered. No app needs to change.

**What `beforeEvaluate` leaves out of the request it returns takes nothing away.** This is a security weakness that
6.0.0 has for the subject's fields, and a weakness 6.0.0 does not have for the scope. A request returned without a
`scope` was checked unscoped, so a ban held at the scope no longer applied, and one without an `environment` lifted a
deny on it. A subject with the id it was handed but without `scopedRoles` merged the grants it was handed into its
roles, yet a condition on a grant, as `subject.scopedRoles.0.attributes.suspended`, read none, and one without
`attributes` lifted a deny on a field of them. Now each of these is the one the hook was handed; set it to `undefined`
to drop it. A hook that returns nothing, or a request without a subject, is refused with `IAM_VALIDATION_FAILED` that
names the hook, where it threw a bare `TypeError`.

**A `beforeEvaluate` hook that takes a scoped grant's role out of `subject.roles`, but leaves the grant in place, is
refused.** This is a security weakness that 6.0.0 has. A hook that set the roles from elsewhere, as from a session,
dropped a ban the engine merged from a grant at the scope, while the grant it left in place still held it, so the
banned user was allowed. Such a check is now denied with `IAM_VALIDATION_FAILED`, which names the role. Start from
`req.subject.roles`, or return `subject.scopedRoles` without the grant to drop it.

**A scoped grant at `''` or at no scope holds none of the roles it inherits.** This is a security weakness that 6.0.0
has for a stored `''` row, and a weakness 6.0.0 does not have for a grant handed to `authorize()` with no scope or a
`null` one. The engine holds such a row nowhere, yet each role it inherits that declares its own scope was held there,
and under `scopeCombine: 'override'` that role took a ban held above it away. No app needs to change: such a row
granted nothing on its own.

**A deny on a role of an `inherits` cycle holds where the cycle carries the assigned role's own permissions.** This is
a security weakness that 6.0.0 has. A role granted at a scope, in a cycle with a role that declares another scope, has
its own permissions passed back to it by that role, which grants them by its own rules. The engine did not hold that
role where they answered, nor the assigned role where they came back, so a deny on either missed there and the
permission was allowed. Both are now held there. This grants nothing more, as each role of the cycle carries the
other's permissions already. `getEffectiveRoles()` now lists both roles of such a cycle at those scopes. No app needs to
change.

**A scoped grant whose roles reach one another only past 32 levels of `inherits` is refused.** This is a security
weakness that 6.0.0 does not have. A role inherits the permissions of the roles at most 32 levels below it alone, but
the engine held a role further down wherever a role above it was held, and that role then granted there by its own
rules. Such a grant is now refused with `IAM_INHERITANCE_TOO_DEEP`, so its checks are denied, as for a grant of a role
whose own chain is too deep. An app with such a catalog must shorten the chain.

**Loading a subject with many scoped grants walks each role's place in the catalog once.** This is a weakness that
6.0.0 does not have. The engine walked the roles below each role, and the scopes their permissions are gated at, once
for every grant it loaded, so a subject with many grants of a large layered catalog took most of a second to load, or
seconds, on each cold load and on each `authorize()` of a subject the caller built. That walk is now kept per role list.
No app needs to change.

**`explain()` reads the `matches` patterns its engine compiled for the checks.** This is a weakness that 6.0.0 has. It
compiled each pattern again on every call, and the checks between compiled them again after it, so in development a
policy of many patterns cost a large part of a second on each call. No app needs to change.

**`onMetrics` is called for a check refused for its resource.** This is a weakness that 6.0.0 has. A check with no
resource, or one that is no object, was denied, but the engine read the resource's type to report it and threw, so
`onMetrics` never ran and an error tracker wired there never heard of the check. Such a check now reports the resource
as `''`. No app needs to change.

**The engine times its hooks where the runtime has no `performance` global.** This is a weakness that 6.0.0 has. The
edge middleware of Next 14.0.0 to 14.1.2 has none, so an engine with `afterEvaluate`, `onDeny` or `onMetrics` wired
threw on every check there: production answered with an error and development denied. The engine now falls back to
`Date.now()`. No app needs to change.

**`permissions()` refuses a check whose action, resource, resource id or scope is longer than 1,024 characters.** This
is a weakness that 6.0.0 has. The answer map is keyed by that text, and past 16,383 characters Node files every such
key in one hash bucket, so one request of about 500 checks with a long scope cost seconds of CPU and held up every
other request. Such a batch now throws `IAM_VALIDATION_FAILED`, which names the check, as a request's scope and id are
held to 1,024 characters. Each check is read once, so the text keyed is the text checked. An app that passes longer
text must shorten it.

**The engine reports a condition on `subject.roles` that names a role no stored role defines.** This is a security
weakness that 6.0.0 has. `When.role('banned ')` or `When.roles('Banned')` builds a condition that never holds, so a
ban written that way let every banned user through, and the load-time report read `targets.roles` alone. Such a
condition is now reported to `onPolicyError`, or logged, once per policy, rule and role, when the store holds roles.
The report for a target that names no stored role no longer says to drop it: a policy whose targets name no role
applies to every subject, so it says to fix the id, and to drop the entry only from a deny or beside one that names a
stored role. No app needs to change; an app that reads the old message must read the new one.

**`onPolicyError` and `onMetrics` given as methods of a class instance keep `this`, and an `onPolicyError` that throws
is logged.** This is a weakness that 6.0.0 has. The engine took these hooks off the hooks object and called them bare,
so a method that read its own fields threw, and at the engine's own report sites the throw was swallowed with no log.
They are now called as methods of the hooks object, and a throwing `onPolicyError` is logged once per hook, as
`hooks.mdx` says. No app needs to change.

**A hook's promise is settled by the `then` the engine read from it once.** This is a weakness that 6.0.0 has. A
`beforeEvaluate` result whose `then` appeared only when `await` read it a second time was adopted as a promise that
never settled, past `hookTimeoutMs`, so the check hung. A hook promise whose `constructor` getter threw escaped the
hook wrapper and rejected the check it belonged to. Both are now read once, inside the wrapper. No app needs to change.

**An adapter's answer is settled by the `then` the engine read from it once.** This is a weakness that 6.0.0 has. The
race against `adapterTimeoutMs` took an answer whose `then` was not there yet as a value, and the `await` after it
adopted the `then` that appeared, which never settled, so the check hung and the timeout could no longer reject. Such
an answer is now refused, and the check denied. No app needs to change; a custom adapter must answer a promise or a
value, not a value that turns into a promise.

**A grant boundary that names no moment no longer buys a full `cacheTTL`.** This is a security weakness that 6.0.0
has. When `getSubjectGrantBoundary` answered `NaN`, `-Infinity`, an ISO string or anything else that is no number,
the engine read it as no boundary and cached the subject for the full `cacheTTL`, so a grant that ended kept granting
and a ban that started stayed off. Such an answer is now read as a failed one: the engine warns and does not cache the
subject. A `Date` still names its moment, and `Infinity` still means never. The warning quotes the subject id and the
error's message, so a line break in either can no longer forge a log line. A custom adapter must answer a number, a
`Date` or `null`.

**A scoped grant whose `attributes` an adapter answers as a `Map`, a list or anything else that is no plain object is
refused.** This is a security weakness that 6.0.0 has. Such a bag holds no key a condition reads, so a per-grant deny,
as on `subject.scopedRoles.0.attributes.suspended`, stopped applying with no error. The subject's checks are now
denied with `IAM_VALIDATION_FAILED`, as for its own attributes. A custom adapter must answer a plain object.

**Two hints the engine prints no longer point at a fix that widens access.** This is a weakness that 6.0.0 has for the
first. For a subject that holds a role no stored role defines, as after a role row was renamed in the store, it said
"Restore the role or revoke the grant", though revoking lifts a ban the old id still applies; it now says the grant is
in force while a rule names the id, to restore the role or move its grants, and to revoke only a grant meant to end.
For a scoped grant a custom adapter answered without its scope, it said such a grant belongs in `getSubjectRoles()`,
which would make it global; it now says a scoped grant needs its scope back. No app needs to change; an app that reads
the old text must read the new one.

**A subject load the engine gave up on counts against `maxConcurrentSubjectLoads` until the store answers it.** This is
a weakness that 6.0.0 does not have. A load whose reads ran past `adapterTimeoutMs` stopped counting, so when the store
stopped answering, each window of that timeout started as many new loads again. An adapter that does not heed the
abort signal holds each such read, as a socket or a place in its queue, and those grew until the process ran out of
memory. Now such a load holds its place until the store answers its reads, so a frozen store holds at most
`maxConcurrentSubjectLoads` of them, and a new load past that is shed and denied, as at the cap. A load past its time
whose timeout never ran, as on Cloudflare Workers, where a timer goes with the request that set it, still stops
counting, as it will never settle. An invalidation that drops the loads in flight no longer lets more start either. No
app needs to change.

**The compiled table reads a policy row of a class as the interpreter does.** This is a security weakness that 6.0.0
has. A policy that holds a wildcard is copied for the table's second pass, and the copy was a spread, which keeps a
row's own enumerable fields alone. A policy handed over as an ORM's model, whose fields are getters of its class, or
with a field that is not enumerable, lost its `targets` there, so an allow meant for one role applied to every subject
in production. It now reads each field of the policy by name, through the row. No app needs to change.

**A `permissions()` batch waits `hookTimeoutMs` on its hooks in all.** This is a weakness that 6.0.0 has. The timeout
was for each hook call, so a batch whose `afterEvaluate`, `onDeny` or `onError` returned a promise that never settled
waited it once per check and hook, and one request of 1,024 checks held its caller for hours. The batch now has one
deadline, `hookTimeoutMs` after the first hook it waits on. Each hook is still called for each check, and once the
deadline has passed it runs on without the batch waiting for it. A single check is unchanged.

**A typo in a server helper's action, resource or scope fails to compile again on a typed engine.** This is a weakness
that 6.0.0 has. `explain()`'s receiver let TypeScript widen the engine's unions with the literal a helper was given, so
`iamGuard(engine, 'delte', 'post')`, a `checkIamAccess`, a Next middleware rule or a `generateIamPermissionMap` row with
a typo compiled, and the misspelt guard never matched. `explain()` now has a second signature typed on the engine's own
parameters, and those calls are refused as before 6.0.0. A production engine still has no `explain()`, and one whose
mode follows NODE_ENV still has one.

**A deep request scope no longer costs seconds on Bun.** This is a weakness that 6.0.0 has. Under `scopeMode:
'hierarchical'` with the default union, the engine made every ancestor of the request scope a string and put them in a
set, which on Bun costs the square of the scope's length: one scope of 300,000 levels took 4 seconds. Each grant is now
tested against the request scope instead, with the same answer.

**A stored policy with a long rule name no longer slows every load on Bun.** The load-time report of targets no rule
can match tried each separator of a rule's action or resource as the end of a prefix target, a new string each time,
which on Bun costs the square of the name's length. It now tries only the lengths the policy's prefix targets have.

**A subject holding many roles no stored role defines no longer warns for each on every check.** Past 1,024 such ids
the engine forgot every one it had reported, so a subject handed to `authorize()` with more than that warned once per
id on every call. Past the bound it now says once that it lists no more. The ids a caller hands to `authorize()` are
counted apart from those of the subjects the engine loads, so a caller cannot use up the bound and silence a role a
stored grant holds.

**A request the engine cannot read is denied with `failure: 'input'`.** An action, type, id or scope that is not text,
roles that are no list, or a request `beforeEvaluate` returned that way was denied with `failure: 'evaluation'` and the
reason "Evaluation error", which reads as a fault of the engine. A development decision now says `'input'` and
"invalid request", in `check()`, `authorize()` and the decisions a `permissions()` batch hands its hooks. The hooks that
fire are the same as before.

**`iamScopeCovers` refuses a scope mode it does not know.** A misspelt `'Hierarchical'` was read as flat, without an
error. It now throws `IAM_ENGINE_INVALID_CONFIG`, as the engine's config does. Its JSDoc also says it reads a scope a
role or a permission declares, not a grant: the engine holds a grant stored at `'*'` at the scope `'*'` alone, and one
at `''` nowhere, so an app's own reach check for a grant should not use it.

**A check that comes in after a grant ends no longer takes the answer of a load begun before.** This is a weakness that
6.0.0 has. A check joined a subject load already in flight, and took its answer even when it came in after the moment
the store said a grant changes, so a grant that had ended kept granting, and a ban that had started stayed off, for as
long as the load took: up to twice `adapterTimeoutMs`, or without end at `0`. Such a check now loads the subject again
when the load it joined began before a change the store named, at or before the check came in, or when the store could
not name one. It takes that answer when its load began after the check came in, or read nothing older, and is denied
otherwise. A load is also joined only while both the steady clock and the wall clock say it is on time, so one begun
before the host slept is not joined after it.

**`can()` lays out a subject's roles as `authorize()` does when one role held is also inherited.** A subject granted
`member`, `suspended` and `viewer`, with `member` inheriting `viewer`, was evaluated by `can()` as `member`, `viewer`,
`suspended`, and by `authorize()` in the order given, so a deny on `subject.roles.1` fired in one and not the other.
Both now keep each role granted in its place.

**A clock pinned in seconds is reported.** An `environment.now` in seconds compiled and ran, and compared with dates in
milliseconds it reads as 1970, so a deny on a date before the clock never fired and an expired share link still
opened. The engine now warns once when a `now` it is given is below `1e11`, which no clock in milliseconds reads. The
check still runs with the clock as given.

**A deny aimed at a role between a grant and a role that declares its own scope holds at that scope.** This is a
weakness that 6.0.0 has. A role held through `inherits` that declares a scope is held there, and the roles above it,
the one granted among them, are not. So a freeze aimed at the granted role, or at a role between, missed at that
scope, and the permission of the role below was granted, on every path. A check that allows is now evaluated again with
those roles held there too, and a deny it then answers stands, also for a condition that names one of them. They grant
nothing there: their own permissions, and a policy aimed at them, still answer only where they are held. Under
`scopeCombine: 'override'` a deny aimed at the granted role now also holds at the narrower scope a role it inherits
declares, where that role displaces it.
