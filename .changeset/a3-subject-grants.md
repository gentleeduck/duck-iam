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
also on a subject handed to `authorize()` and on one `beforeEvaluate` returns, so it cannot be forged. A grant the
hook returns in `subject.scopedRoles` is read as it returned it, with its attributes and in its order, so a hook that
marks a grant suspended is read the same way through both lists; a grant given is paired with the first the hook
returned of its role and scope. A grant a hook adds merges no role, so it is not in `subject.grants`; one it leaves out
while it keeps the role is merged, so it is, after the others. An app that kept a field of its own named `grants` on
the subject should move it into `subject.attributes`. Hooks now see the extra field on the subject they are handed.

**What `afterEvaluate` writes to a grant it is handed reaches no later check.** 6.0.0 does not have this; it came with
the change in this release that keeps the grants `beforeEvaluate` leaves out. When the hook returned a subject without
`scopedRoles`, the engine kept the grants it had handed over, and the hooks after it were handed the engine's own
cached rows. A hook that cleared a flag on one cleared it for every later check of that person until the cache entry
ended. They now get a copy. Nothing changes for an app.
