---
'@gentleduck/iam': patch
---

**A deny on an inherited role applies wherever a permission it passes on answers.** This is a security weakness that
6.0.0 has. A role held through `inherits` was held at its own declared scope, else at the grant's. But `rolesToPolicy`
gives each role the permissions of the roles below it, so those permissions also answer at every scope a role above it
is held at. There a deny that targets the inherited role missed, and every path agreed on the allow: through a middle
role that declares a scope, through a permission scoped `'*'`, and through one granted at a scope of its own. The
diamond on the scoped roles page had the same hole. Now the inherited role, and each role between, is held wherever a
permission it passes on answers. In hierarchical mode a permission scoped below a scope where a role above is held holds
it at the permission's scope, or at the scope above under `scopeCombine: 'override'`. A grant stored at `'*'` is the
scope `'*'` alone, and in a cycle of `inherits` the roles between are held where the roles above pass the permissions
on. No grant is lost. A policy or condition that selects on an inherited role now sees it in more places. A role that
declares its own scope is held there alone, but a deny aimed at the role granted, or at a role between it and that
role, counts there too; see the entry on such a deny below.

**`can()` and `authorize()` lay a subject's roles out alike.** `can()` put each role's inherited roles right after it,
and `authorize()` keeps the roles given in their places and adds what they inherit after them. A condition that reads a
role or a grant by its place, as `subject.roles.1`, answered one way in each. Both now use the `authorize()` layout.

**The roles a check evaluates are closed over `inherits` after `beforeEvaluate`, against the rows it reads.** This is a
security weakness that 6.0.0 has. The roles were closed before the hook ran, against the rows read then. So an
`inherits` edge removed while the hook ran, or while the rows loaded, still granted. A role the hook pushed got the
permissions of the roles it inherits, but not the denies aimed at them. And a hook that set the scope, as from the
host, was evaluated with the scoped roles of the scope the call named. Now the roles are closed once more after the
last read, from what the subject held before the engine closed it. A role the hook adds gets what it inherits, and the
scoped roles are merged at the scope the hook returns. The scope is read once for the merge and the evaluation, so a
getter that answers another each time cannot split them.

What the hook writes is read as written, and what it leaves out takes nothing away. A `scope`, an `environment`, or
the `attributes` or `scopedRoles` of a subject with the id it was handed, that it leaves out is the one it was handed;
see the entry on what `beforeEvaluate` leaves out below. A role it takes out of `subject.roles` stays out, unless a role
still held inherits it, and a check where only a scoped grant it left in place holds that role is refused. A
`subject.scopedRoles` it leaves out keeps the grants given, so a scoped ban still applies to a subject the hook builds
again. A list it returns drops the grants it leaves out, unless their role is still in `subject.roles` at the scope
where it was merged. A `subject.scopedRoles` that is no
list is refused. A subject it returns with another id keeps none of the roles the engine added for the one it was
handed, unless the hook made it a new list of roles, and the scoped roles it holds are merged.

**`beforeEvaluate` gets a copy of the request.** This is a security weakness that 6.0.0 has. In `authorize()` the hook
got the caller's own subject, so a role a break-glass hook pushed stayed on it for every later check. What a hook wrote
to the environment or to the resource stayed too, also from one check of a `permissions()` batch to the next. Now the
hook gets a copy of the subject, the environment and the resource, and of the lists and objects they hold, made at the
call. Every hook that is handed the request gets such a copy, and with none wired a check still copies what decides it
one level deep; see the entries on the copy below. Objects of a class are kept as they are. A value nested more than
1,024 levels deep cannot be copied, and with such a hook wired its check is denied with `IAM_VALIDATION_FAILED`. A
check of `permissions()` that fails is reported with an empty environment when it cannot be copied, so its report
cannot throw.

**`explain()` shows the roles the decision used.** Its trace listed the roles from before `beforeEvaluate`, so a role
the hook added was evaluated but not shown. `subject.roles` and `scopedRolesApplied` now come from after the hook,
closed over `inherits`.

**A `permissions()` key that two checks share is `true` only when both are allowed.** This is a security weakness that
6.0.0 has. The key leaves out a check's attributes, so two checks that differ only in them shared one key, and the last
one won. A denied check followed by an allowed one answered `true`. Now the key holds `true` only when every check
behind it is allowed.

**A role nothing defines is reported on a subject handed to `authorize()` too.** Such a role confers nothing it
inherits, so a deny aimed at one of those is lost. `onPolicyError`, or the console with no such hook, heard of it for a
subject the engine loads, not for one handed to `authorize()`. Now it does, for its roles and its scoped roles. The ids
come from the caller, so the engine remembers at most 1,024 ids it reported, and past that reports each again when seen.

**The admin refuses a scoped grant on an adapter that cannot read one back.** This is a security weakness that 6.0.0
has. An adapter with no `getSubjectScopedRoles` never shows a check a scoped grant. The skeleton in
`adapters-runtime.md` stored a scope and had no such method, so a scoped suspension written through it never applied.
Now `assignRole`, `assignRoles`, `updateAssignmentScope` and `moveRoleScopes` refuse a grant in a scope there with
`IAM_ASSIGN_OPTIONS_UNSUPPORTED`, before any row is written. The skeleton reads its scoped grants back.

**An adapter answer of the wrong shape is refused.** This is a security weakness that 6.0.0 has. Subject attributes
that were `null`, text, a list, a number or a `Map` read as no attributes. A scoped-role answer of `null`, or rows with
no scope, read as no scoped roles. Either way a deny that reads what went missing stopped applying, and the subject was
cached so. Now the engine refuses such an answer with `IAM_VALIDATION_FAILED` before it caches the subject, and its
checks deny. `listPolicies()` or `listRoles()` answering something that is not a list is refused too, where it read as
an empty store. A list holding rows the load refuses is no longer cached, so a store that answers right again is read
at once, and no check is closed over a list that was refused. A row that only the evaluation refuses, for an algorithm,
effect, operator, group key or pattern it does not know, is still cached with its list, and its checks deny until
`cacheTTL` ends or `engine.cache.invalidate()` runs, also once the store answers right. A scoped grant made of a class
is held as it was checked. `core-schema.md` now says that a scoped-role entry handed to `authorize()` with no scope is
held nowhere.

**Development mode freezes a copy of a role's conditions.** It deep-froze the condition objects a custom adapter
returned, so an adapter that keeps its rows could no longer edit them. Now each rule holds a copy.

**A scope declared as `''` covers `''` alone in hierarchical mode.** A permission or role declared at `''` covered every
request scope that starts with a dot, such as `.x`. Only a memory seed or a custom adapter that skips `parseRoleRow`
can hold such a row.

**The roles pages say where another role narrows access.** They said another role can only grant more, and that with
roles alone `override` never grants what `union` would not. A role whose own condition reads `subject.roles` breaks
both, and the pages now say so.
