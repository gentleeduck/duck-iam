---
'@gentleduck/iam': patch
---

**Deleting a role on Redis takes it from every holder, behind an ioredis `keyPrefix` and on a Redis Cluster too.**
`deleteRole` found the role's grants with `KEYS` through the client. ioredis does not add its own `keyPrefix` to a `KEYS`
pattern, so with `new Redis(url, { keyPrefix })` the sweep found no grant at all. On a `Cluster`, ioredis sends `KEYS` to
one master, so only the grants stored there went. Nothing was reported. Every holder it missed kept the role id: a policy
that targets the id kept allowing them, and a role saved again under the id gave them its permissions. An app on one
Redis server without a client `keyPrefix` was not affected.

The sweep now lists the sets with `SCAN`, which does not hold the server the way `KEYS` does. It puts the client's
`keyPrefix` in the pattern and takes it off the keys it finds, and on a `Cluster` it scans every master. When it cannot be
sure it saw every set, for example when some slot belongs to a master the client has lost, it sweeps what it can reach
and reports through `onPolicyError`. If one master's `SCAN` fails, the others are still swept, and `deleteRole` then
rejects with that error. The stored keys are the same as in 6.0.0. A wrapper of your own is still asked through its
`keys`, which must answer every matching key on every node, named as its other methods take them. node-redis's cluster
client is not supported, and the docs now say so.

On ioredis, `deleteRole` now sends `SCAN` on each master instead of `KEYS`, so the Redis user needs `+scan`. If
`deleteRole` rejected with `NOPERM`, grant that permission and call `deleteRole` again.

**On a Cluster that reads from replicas, the reads a write depends on go to the master.** With `scaleReads` set to
`'slave'`, `'all'` or a function, ioredis sent the adapter's reads to a replica, and a replica can be behind. So
`deleteRole` missed the grants a replica had not received yet, `assignRole` could grant a role deleted a moment before,
the `inherits` rewrite and `setSubjectAttributes` could write an older version back, and `revokeRole` without a scope
could leave a grant given just before it. Nothing was reported. These reads now go to the master as a one-line Lua
script through `EVAL`, so such a client needs `eval` and the Redis user needs `+eval`. If `deleteRole` rejected with
`NOPERM` there, grant `+eval` and call `deleteRole` again. Checks and the engine's admin reads still follow
`scaleReads`. Keep it at `'master'` unless stale reads there are acceptable: a check can still allow, until the replica
catches up, a grant revoked a moment ago. `updateAssignmentScope` runs on the master, as one script.

**A role row that cannot be read no longer keeps a deleted role's grants on Redis.** This is a weakness of 6.0.0.
`deleteRole` removed the role, then rewrote the `inherits` of the other roles, and only then swept the grants. The
rewrite throws `IAM_UNREADABLE_ROLE` on a role row it cannot read, such as a corrupt or foreign entry in the roles hash,
so it stopped there and the sweep never ran. The call rejected, but every holder kept the role id, and a role saved
again under the id gave them its permissions. The roles after that row kept their `inherits` edge to the id too, so
their holders got it as well. This affected any app on the Redis adapter that deleted a role while such a row was
stored. The sweep now runs whatever the rewrite did, and the rewrite reports such a row and goes on with the others. The
edges still go before the grants, so that no role saved again under the id while the sweep runs reaches anyone through
them. `deleteRole` still rejects with `IAM_UNREADABLE_ROLE`, so fix or delete the row and call it again.

**One set the Redis sweep cannot read no longer stops it.** This is a weakness of 6.0.0. The sweep stopped at the first
assignment set it could not read or write, and every set after it kept its grants of the deleted role. On a server the
adapter shares with another app and no `keyPrefix`, one string key of that app such as `assignments:2026-q1` was enough:
it answers `WRONGTYPE`, so every `deleteRole` stopped there. On a Cluster, one closed connection was enough. A `SCAN`
that failed part way dropped the sets its earlier pages had found, and either error skipped the reports of what the
sweep could not be sure of. The sweep now goes on past such a set, sweeps what a failed `SCAN` had found, and reports
each cause through `onPolicyError`, naming up to ten sets it could not sweep. `deleteRole` still rejects with the first
error. On a server shared with another app, give the adapter a `keyPrefix` of its own.

**A role saved while `deleteRole` runs on Redis is no longer written back as it was before.** This is a weakness of
6.0.0. The `inherits` rewrite read every role row once and wrote the changed copies back. A `saveRole` that landed
meanwhile on a role that inherited the deleted one was undone, a permission it took away included, and a role deleted
meanwhile was stored again. Each role is now written back only over the row that was read. On a client with `eval`,
ioredis included, that is one Lua script, which closes the races once the Redis user has `+eval`. Without `eval`, or
when the server refuses the script, the adapter reads the row again just before it writes, and a save that lands between
those two commands is still lost. A delete of that role that lands there is undone by the write, which stores the role
again for a moment: the adapter sees that from the `HSET` answer, removes the role again unless it changed since, and
reports it through `onPolicyError`. A save of that role that lands just before that removal is removed with it. So a
wrapper of your own must answer `hset` as Redis does, 1 only when it created the field. A refused script does not make
`deleteRole` reject, so it needs no new permission for this: the adapter warns once through `console.warn`,
`[@gentleduck/iam:redis] the server refused EVAL (...)`, and goes on. Grant `+eval` to close those races. With `eval`, a
role row that is not UTF-8, written by another client, cannot be compared with what was read, so `deleteRole` reports it
and rejects: save that role again, then call `deleteRole` again. A write that fails for another reason, such as Valkey's
`ERR ACL failure in script` for a user who may not run `HSET`, is reported through `onPolicyError`, and `deleteRole`
rejects once the grants are swept: fix the cause and call it again.

**A Redis sweep that could not finish is no longer logged as a malformed row.** With no `onPolicyError`, the reports of
a `deleteRole` that may have left grants behind went to `console.warn` as
`[@gentleduck/iam:redis] malformed row "roles:<id>"`, though no row was malformed. 6.0.0 logged its report for a client
without `keys` that way too. They now read `[@gentleduck/iam:redis] unfinished sweep "roles:<id>": <message>`.
`onPolicyError` gets the same arguments as before, and every other report keeps its wording. If a log alert looks for
`malformed row "roles:`, change it to look for `unfinished sweep "roles:`.

**Check after the upgrade.** If you deleted a role on 6.0.0 with an ioredis `keyPrefix`, on a Cluster, or with replica
reads, or a `deleteRole` there rejected with `IAM_UNREADABLE_ROLE`, `WRONGTYPE` or a connection error, and no role has
been saved under its id since, call `deleteRole` again: it removes the grants the first call missed. If one has been
saved since, its former holders hold the new role too. To find them, run `SCAN` with
`MATCH '<client keyPrefix><keyPrefix>assignments:*'` on every master, read each set's members, and look for a member
that is the role id, or starts with the role id and a NUL byte. The Redis adapter page has the code. Revoke the grants
they should not have. After an `IAM_UNREADABLE_ROLE`, also check the roles that still inherit the id, whatever the
setup: 6.0.0 stopped the `inherits` rewrite at the row it could not read, and the holders of a role that still inherits
the id hold a role saved again under it. Fix or delete that row, then call `deleteRole` again, which takes those edges
away too. Check as well that a role saved while a `deleteRole` ran still holds what was saved. With replica reads, also
check the roles that inherited a deleted role, and the grants and attributes changed while the replicas were behind.
