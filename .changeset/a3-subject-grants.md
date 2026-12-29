---
'@gentleduck/iam': minor
---

**A condition reads the grants held at the request's scope through the new `subject.grants`.** This is a security
weakness that 6.0.0 has. The only way to read a grant's own attributes was by its place, as
`subject.scopedRoles.0.attributes.risk`, and `subject.scopedRoles` lists every grant the subject holds, in every
tenant, in the order its store answers them. So the same rule read another tenant's grant: a deny on a flagged grant
was skipped when an older grant elsewhere came first, and applied in a tenant where the grant was clean. Every path
gave the same wrong answer, `can()`, `check()`, `permissions()`, `explain()` and `authorize()` alike. Now the engine
sets `subject.grants` on every check, before the conditions run, to the grants whose roles it merges at the request's
scope, in their order in `subject.scopedRoles`: those at the scope under `scopeMode: 'flat'`, those at it or above it
under `'hierarchical'`, and those of the nearest level that holds one under `scopeCombine: 'override'`. A role a grant
passes on through `inherits` comes after them, with the grant's attributes, as in `subject.scopedRoles`. With no scope,
or no grant held there, it is an empty list. `subject.scopedRoles` is as it was. An app that reads a grant by its place
should read it as `subject.grants.0.attributes.risk`. With more than one grant held at a scope, the place still follows
the store's order, so a condition that must see every grant held there needs one condition per place it allows.

**What a caller or a hook puts in `subject.grants` is replaced.** The engine sets it from the grants the check reads,
also on a subject handed to `authorize()` and on one `beforeEvaluate` returns, so it cannot be forged. When
`beforeEvaluate` returns `subject.scopedRoles`, each grant held keeps its place in `subject.grants` and takes the
attributes of the grant the hook returned of the same role and scope, so a hook that marks a grant suspended is read
the same way through both lists. The hook must return each grant held at the scope once, changed or not: one more or
one fewer of a role and scope held there, or attributes nobody can read, is refused with `IAM_VALIDATION_FAILED`, so
a hook 6.0.0 ran may now be refused: it should map the list it was handed, one grant for one. A grant it adds of a
role and scope not held there merges no role, so it is not in `subject.grants`. All of a role and scope it leaves out,
while it keeps the role, are still merged, so they are listed as given. An app that kept a field of its own named
`grants` on the subject should move it into `subject.attributes`. Hooks now see the extra field on the subject they
are handed.

**What `afterEvaluate` writes to a grant it is handed reaches no later check.** 6.0.0 does not have this; it came with
the change in this release that keeps the grants `beforeEvaluate` leaves out. When the hook returned a subject without
`scopedRoles`, the engine kept the grants it had handed over, and the hooks after it were handed the engine's own
cached rows. A hook that cleared a flag on one cleared it for every later check of that person until the cache entry
ended. They now get a copy. Nothing changes for an app.

**The role permissions a check holds share the pattern budget of the check.** This is a security weakness that 6.0.0
has. Each role is held to the step limit of one `matches` pattern when it is saved, but a check ran the patterns of
every role permission it held, so a subject holding two roles each just under the limit cost twice what one check may
spend, and the policies after them were charged as if the roles cost nothing. Now the compiled table and the
interpreter both count the patterns of the role permissions the request holds, for its action and resource, of the
roles the subject holds, at a scope where they hold, each once however many held roles pass it on, before the policies.
Past the budget, every held role permission whose conditions hold a pattern abstains, which can only lose access, and
`onPolicyError` is told once with `IAM_POLICY_COMPILE_FAILED` for `__rbac__`. A grant without a pattern still allows.
`explain()` leaves those permissions out too, each with the refusal as its `conditionError`, where it showed them
matching. A permission charged once also runs once a check: the interpreter ran an inherited permission's patterns
once for each held role that passes it on, and the table ran a conditions object two permissions share once for each.
Only roles whose patterns come near the limit together see a change; an app that sees the error should give such a
permission a narrower pattern.
