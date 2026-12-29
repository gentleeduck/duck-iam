---
'@gentleduck/iam': patch
---

**The adapter compliance suite checks grant windows and attributes on every grant path.** This is a security weakness
that 6.0.0 has. The window clauses granted with no scope only, and no scope move or batch grant ever carried a window or
attributes. A custom adapter that filtered windows on its unscoped read alone, moved a grant as a delete and an insert
of the bare triple, or wrote a batch without each row's options passed both suites. An ended scoped grant then kept
granting, and a moved or batch-granted grant came back permanent and without its attributes. The window and attribute
clauses now run unscoped and at a scope. A move must keep the grant's window and attributes, and `assignRoleMany` and
`admin.assignRoles` must honour each row's options or refuse the batch by name. The `IamAdapter` JSDoc now says both
subject reads answer only grants live at a clock read before the query, and that a move keeps the window and
attributes. The shipped adapters already pass. An app with its own adapter must copy `compliance.ts`,
`engine-capability.ts` and `optional-support.ts` again and run them; `engine-capability.ts` now imports
`./compliance`, so keep that import relative.

**A revoke with no scope removes the role at every scope, and the contract says so.** This is a security weakness that
6.0.0 has. The JSDoc of `revokeRole` and `revokeRoleMany`, which the skill points an author to, never said it, and the
suite's `revokeRoleMany` and `admin.revokeRoles` clauses revoked with no scope only from a subject who held the role
unscoped. An adapter that took only the unscoped row passed, and an offboarding revoke left every org grant while it
reported the row applied. Both JSDocs now state the rule, and both clauses give the subject the role at a scope too
and expect it gone.

**The suite reads roles and policies back whole after a second write, and checks that a deleted role stays deleted.**
This is a security weakness that 6.0.0 has. The upsert clause compared only the name, and the delete clauses read only
the adapter's own `getRole` and grants. An adapter whose second save kept the old inherits, permissions or rules, whose
rules table was keyed on the rule id alone, whose role list still held a deleted role, whose lists sat behind a cache
its writes never cleared, or that hid a deleted role's grants with a join instead of deleting them, passed. Taking
access away then did nothing, and saving a deleted role's id again gave it back to every former holder. A new clause
compares `getRole`, `getPolicy`, `listRoles` and `listPolicies` whole after each save and delete, and another saves a
deleted role again and expects nobody to hold it.

**The suite lists more than one page of policies and roles.** This is a security weakness that 6.0.0 has. Its stores
never held more than three rows, so an adapter that read only the first page of a driver that pages by 1,000, as
PostgREST does by default, passed, and a deny saved after the thousandth policy was dropped without an error. A new
clause saves 1,001 policies and 1,001 roles and expects every id back. Against a remote store it makes 2,002 writes.

**The suite uses ids that share a prefix.** This is a security weakness that 6.0.0 has. No two ids began with one
another, so a scoped revoke or a subject read that matched by prefix passed, and lifting a ban at `org-1` lifted it at
`org-10` too. The scoped revoke clause now also holds the grant at `org-10` and expects it kept, and the isolation
clauses use `user-1` and `user-10`.

**The suite checks that an attribute write replaces a list or a record whole.** This is a security weakness that 6.0.0
has. Its merge clauses wrote plain values only, so an adapter that merged deeply, as lodash `merge` or a dotted MongoDB
`$set` path does, passed, and taking a group out of a list attribute kept it.

**The suite checks that a grant at the `'*'` scope is refused.** 6.0.0's suite has the same gap. The custom adapter
page said the suite asserts all six refusals, but no clause granted at `'*'`, so an adapter that stored such a grant and
reported success passed. `engine.admin` refuses `'*'` itself, so only a direct adapter write got there. A new clause
expects `IAM_SCOPE_INVALID` with reason `wildcard-on-grant`, and no grant stored.

**The suite can run each write against a store that fails.** This is a security weakness that 6.0.0 has. No clause
could make the store fail, so an adapter whose revoke caught the store's error and resolved passed, and
`admin.revokeRole` reported the grant revoked while it kept working. `runAdapterCompliance` takes a new `failingStore`
option, a factory for an adapter whose store fails one named write, and then expects each write to reject there and
resolve on a working store. An app with its own adapter should pass it.

The `IamAdapter` JSDoc also says that a batch row's window and attributes go under `opts`, that a move onto a grant
held on other terms throws `IAM_ASSIGN_GRANT_HELD`, and that the grant boundary names a bound that passed just before
the clock. Nothing to change for these.
