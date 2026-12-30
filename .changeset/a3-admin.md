---
'@gentleduck/iam': patch
---

**A batch that gives one subject more than one role is written whole, or refused.** This is a security weakness that
6.0.0 has. Where the adapter has no one-statement batch form, `assignRoles`, `revokeRoles` and `moveRoleScopes` wrote
one row after another, and a check between two rows saw the batch half done: a grant written before the ban beside it,
or a ban revoked before the grant beside it, allowed what neither end allows. Outside `withTransaction`, such a batch is
now refused before any write with `IAM_ENGINE_BATCH_NOT_ATOMIC` naming the subject, or, for `moveRoleScopes`, with
`IAM_ENGINE_SCOPE_MOVE_FAILED` and reason `'not-atomic'`. Subjects are compared without case or accents, so `alice` and
`ALICE` count as one. Rows for different subjects, and one role at several scopes, are written as before. Drizzle now
runs `assignRoleMany` and `revokeRoleMany` in one transaction of its own, a savepoint inside yours; on SQLite and on
drivers that open none, such as neon-http and the Postgres proxy, it refuses such a batch in more than one statement,
and on MySQL with no transaction it refuses any batch of more than one row. Prisma refuses such a batch where it cannot
open an interactive transaction. If you send such batches, run them in `withTransaction`, or make one call per role.

**Drizzle's grant batch, now in a transaction of its own, keeps no grant of a role deleted while it ran.** 6.0.0 reads
the roles again after its writes, and this keeps that. Inside its own transaction the batch now reads each role with `FOR SHARE` on Postgres and `FOR
UPDATE` on MySQL, so a concurrent `deleteRole` waits for the commit and takes the batch's grants, and it reads the roles
again after the commit. On MySQL two batches over one role now wait for each other. On MySQL, a batch refused after its
commit can leave its grants of roles still stored, as MySQL cannot tell them from another writer's.

**The engine's own scope move grants at the new scope before it revokes the old one.** This is a security weakness that
6.0.0 has. For an adapter with no `updateAssignmentScope`, a move revoked first, so a ban was held at neither scope for a
moment, and a revoke that landed but timed out threw before the grant was written. Every new grant is now written
first, then every old one taken. A move between two spellings of one scope, which a store that ignores case may take
for one row, is refused outside `withTransaction` with reason `'not-atomic'`. A failed add takes back the adds before it
(`'restored'`). After any other failure nothing more is written, and the error's `unsettled` lists every move not done,
one held at neither scope with `heldAtNeither: true`: give that grant again by hand. A move batch whose role is not
stored is refused before any row moves, on Redis too.

**A batch row, a grant option or a revoke option the engine cannot read is refused.** This is a security weakness that
6.0.0 has. A window beside the triple instead of under `opts`, or a misspelt `expireAt`, was dropped and the grant never
expired; a misspelt `toScope` moved a grant to no scope, and a misspelt revoke `scope` took the role at every scope.
These now throw `IAM_VALIDATION_FAILED` before any write, naming the field. A `null` row throws `IAM_ENGINE_PARAM_INVALID`
instead of a `TypeError`, and `invalidateSubjects('alice')` with a bare string is refused, where it cleared `a`, `l`, `i`,
`c` and `e`. Fix any batch that puts `startsAt`, `expiresAt` or `attributes` beside the triple.

**A grant whose end has already passed is refused.** This is a security weakness that 6.0.0 has. Drizzle stored it and
reported it assigned, so a ban given with a past `expiresAt` did nothing. It now throws `IAM_ASSIGN_OPTIONS_UNSUPPORTED`
naming `expiresAt` on every adapter.

**An import reads its options and the store's answers before it writes.** This is a security weakness that 6.0.0 has.
A mode such as `'Replace'` ran as a merge and kept every row the snapshot dropped, and a `listRoles` answered as `null`
read as an empty store, so a replace deleted nothing. Both now stop the import before any write. A merge with
`keepOrder: true` that would move a stored policy is refused outside `withTransaction` with
`IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION`, where it neither moved it nor refused. A moved policy whose delete fails is
saved back, so a deny cannot vanish. Each import event carries the time its write completed. The `keepOrder` docs now
say a store a first-applicable engine reads must be imported by that engine, or with `keepOrder: true`, in a
transaction.

**The adapter's write checks are bounded by `adapterTimeoutMs`.** This is a weakness that 6.0.0 has: an
`assertWritableId`, `assertWritableRow` or `assertWritableGrant` that never answered hung the admin write.

**`onMutation` is read when an event is sent, and a nested transaction's events reach it.** This is a weakness that
6.0.0 has. A hook added after the first read of `engine.admin` never heard a direct write, a hook that is a class method
lost its `this`, and a nested `withTransaction` kept its events where only its own flush sent them. A nested
transaction now hands its events, cache clears and publishes to the one it is in, and only the outermost flush, after
your commit, sends them; a nested discard takes them back, and an outer flush logs a nested pending left unresolved.
The transaction engine's `explain` works when taken off its object.

**A revoke's event says whether it removed a grant, where the adapter can tell.** This is a weakness that 6.0.0 has. A
revoke that removed nothing sent `role.revoked` as if it had. Where the adapter has `revokeRoleMany`, `revokeRole` now
goes through it, and the event carries `changed`.

**A subject's attribute bag is capped after the merge.** This is a weakness that 6.0.0 has. The 256-key cap counted one
call, and calls of new keys grew the bag without bound. A call that adds keys past 256 to the stored bag is now refused;
writes and clears of keys the bag holds always land, and a bag the store reads as corrupt can be written over. This
costs one read per `setAttributes`.

**`withTransaction` warns that one shared connection takes in other requests.** On one shared SQLite connection,
another request's rollback undoes your writes and other reads see the open transaction. The JSDoc now says so; give each
transaction a connection of its own.

The adapter interface now says a batch method and `updateAssignmentScope` must be all or nothing to a reader, and that
an adapter that cannot promise that leaves the method out or refuses such a batch.
