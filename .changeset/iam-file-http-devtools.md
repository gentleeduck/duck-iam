---
'@gentleduck/iam': patch
---

**The HTTP adapter no longer sends a write again after a 5xx, which could bring a revoked grant back.** This is a
security fix for 6.0.0, which sent a write that got a 5xx again, as it does a read. A gateway in front of your IAM
server answers 502 or 504 when it gives up waiting, often after the server has applied the write. The adapter then sent
the write again after its backoff, so a revoke made in between was undone, and the subject had the role again. Any app
that writes through the HTTP adapter can hit this when a grant and a revoke for one subject come close together. A
write is now sent once. It goes out again only when it cannot have reached the server: a refused connection, or a name
that does not resolve. After any status, a 5xx included, and after a cut connection or a timeout, it rejects with the
error it gave once the retries ran out, `IAM_HTTP_RESPONSE_ERROR` with the status for a 5xx. The same holds when the
body is cut off or stalls after the status. Reads are still retried. A write that rejects may have been applied, so read
the state back before you send it again. One case still sends a write twice, as 6.0.0 did: a custom `fetch` that
retries by itself, whose first try is applied and whose second is refused, which the adapter reads as a request that
never left, so such a `fetch` must not retry writes. A write that timed out is sent once, but it can still land on the
server later, so a read right after the timeout can miss it. To see whether this hit you, look in your server's logs for a grant answered
with a 5xx and received again after a revoke of the same role, and check that subject's roles.

**The Redis adapter refuses a row with text that is not well-formed, which in 6.0.0 could let a denied request
through.** This is a security fix for 6.0.0. Redis keeps a hash field and a grant as UTF-8, where a lone surrogate (half
of a UTF-16 pair) becomes U+FFFD, while the row's JSON keeps the surrogate. 6.0.0 saved a role id with one, and its
grants came back with U+FFFD, so nobody held the role. A deny that named it, in `targets.roles` or in a condition,
reached none of its holders, while their other roles still allowed. The adapter now refuses a policy or role row that
holds such text where Redis compares it, in its id, targets, scopes, `inherits` or conditions, as it refuses a row kept
under another field, so every check denies until the row is fixed. A name, a description or metadata with such text is
read as it is. `saveRole` and `savePolicy` refuse such text anywhere in a row with `IAM_VALIDATION_FAILED`, and `assignRole` refuses
such a role or scope with `IAM_REDIS_ASSIGNMENT_ENCODING_INVALID`. `revokeRole` and `deleteRole` still take such a
grant away, and `deleteRole` by the U+FFFD form of an id also takes the edge out of the roles that inherit it.
`getRole` and `getPolicy` with such an id answer `null` when Redis gives back the well-formed row of its U+FFFD form. A subject id
is part of the keys of its grants and attributes, so `x\uD800`, `x\uDBFF` and `x\uFFFD` were one subject in 6.0.0, and
each read the roles and attributes of the others. The adapter now refuses such a subject id with `IAM_VALIDATION_FAILED`
when it reads or writes them, so a check for it denies, and `revokeRole` still takes its grants away.

**A 6.0.0 Redis store that holds such a row denies every check after the upgrade, until the row is saved again.** Before
you upgrade, read each row of the `policies` and `roles` hashes with `HSCAN` and parse it. A row is affected when its
id, targets, scopes, `inherits` or conditions hold a lone surrogate, which `JSON.parse` gives back from an escape between
`\ud800` and `\udfff`. The Redis adapter page has a script that does this. Save such a row again with well-formed text,
under a well-formed id when the id is what is wrong, grant the new role to whoever held the old one, and then delete the
old row with `deleteRole` or `deletePolicy`. A 6.0.0 store can also hold grants and attributes written for such a
subject id under the key of its U+FFFD form, which that form still reads, and `revokeRole` with the original id also
changes what the U+FFFD form holds. Grants in such a scope are kept as U+FFFD too, so a ban granted in `org\uD800`
missed requests in `org\uD800`. The engine now refuses such a request, as the next paragraph says. The Redis adapter
page shows how to list, with `SSCAN`, the grants whose subject, role or scope holds U+FFFD.

**The engine refuses a subject id, role id or scope that is not well-formed text, which in 6.0.0 let one subject
read another's grants on a SQL store.** This is a security fix for 6.0.0. node-postgres, mysql2, `node:sqlite` and
better-sqlite3 write half of a UTF-16 surrogate pair on its own, such as `'\uD800'`, to a text column as U+FFFD, and
look such text up the same way. So on the Drizzle and Prisma adapters, `x\uD800`, `x\uDBFF` and `x\uFFFD` were one
subject: a check for `x\uD800` read the roles, scoped roles and attributes of `x\uFFFD`, and allowed what they allow.
Saving the policy `p\uDBFF` replaced the policy `p\uD800`, so a deny could be lost. On SQLite, which keeps such text in
its JSON columns, a deny that targets the role `r\uD800` reached none of its holders, because the role and its grants
were kept as `r\uFFFD`. Postgres `jsonb` and MySQL `JSON` refuse such text, so there that policy failed at save. The
engine now refuses such text for every adapter. A check for such a subject id denies with `IAM_VALIDATION_FAILED`,
reported to `onError`, before the adapter is asked. A check whose scope or resource id holds such text denies the
same way, as does a subject handed to `authorize` with such text in its id, roles or scoped roles. These reads make a
cached `can()` or `check()` about 13 ns slower, out of about 370, and a cached `authorize()`, which also reads the
subject it is given, about 26 ns. The `iamEvaluate` functions read the subject they are given too, about 30 ns a call,
so `iamEvaluatePolicyFast()` on a policy of two rules takes about 85 ns against 55. In 6.0.0 Dave, banned in
`org\uFFFD`, was denied there and allowed in `org\uD800`, which the app's own SQL read as `org\uFFFD`. The scope is
refused before the roles held in it are merged, so a `beforeEvaluate` that turns such a scope into its U+FFFD form
cannot skip them. `engine.admin` refuses such an id or scope on a grant and on `setAttributes`, and a policy or role
with such text anywhere in it, as a later paragraph says. Revokes and deletes still take such ids.
On the Drizzle and Prisma adapters, `deleteRole('r\uD800')` deletes the role kept as `r\uFFFD`, and now also the
`inherits` edges that name it in either form. 6.0.0 left those edges, so a role saved again as `r\uFFFD` was inherited
again by the roles that had inherited the deleted one. Such a revoke or delete now also ends the cached checks of the
U+FFFD form, on this engine and on every peer the invalidator reaches. In 6.0.0 the store took the grant or the role of
that form, and the checks cached for it went on allowing until `cacheTTL` ended.

**A save or an import refuses a row a store would refuse, which in 6.0.0 could leave an import with its allows written
and its denies not.** This is a security fix for 6.0.0. `import` writes row after row. On Postgres and MySQL a row with
half of a surrogate pair in a description, a rule id or metadata, which `jsonb` and `JSON` refuse, failed at its write,
after the rows before it had landed: in merge and in replace mode, a snapshot's allow-all was written, its deny was not,
and a user it denies was allowed. Prisma on Postgres uses the same `jsonb` columns. `savePolicy`, `saveRole` and every
row of `import` now refuse such text anywhere in the row, keys included, and U+0000, which Postgres refuses in text and
`jsonb`, before the first write. They also refuse a `version` that is not a whole number from 1 to 2147483647, a name or
a role's scope with no character other than white space, which the SQL schemas refuse, and `NaN` or `Infinity`, which
JSON keeps as `null`, so a deny on `level lt Infinity` read back as `lt null` would never apply. Every adapter's own
`savePolicy` and `saveRole` refuse the same rows. A read still takes a row 6.0.0 stored with such text where no store
compares it. This check does not know MySQL's column sizes. On Drizzle, a save, a grant, a scope move and
`setSubjectAttributes` refuse an id, a scope or an actor longer than its column, 191 characters on MySQL, with
`reason: 'too-long'` before they write. A name over 191 characters, a description over 1,024, JSON nested deeper than
100, and on Prisma any value longer than its column are refused by MySQL at the write, in strict mode, its default.

**An import that fails partway no longer allows what both the old rows and the snapshot deny, when at most one of its
writes can both add access and take it away.** This is a security fix for 6.0.0, where `replace` deleted the stale rows
first and both modes wrote the snapshot in its own order. A store that failed partway, on a lost connection or a
timeout, kept what was written before: with `deny-old` deleted and `deny-new` not yet written, a user both deny was
allowed. The import now plans its writes before the first one. What can only take access away goes first, such as a
policy that only denies. What can only add it goes last, such as a policy that only allows, and after it the delete of a
stale policy that only denies. An allow with a condition can take access away too, since where its condition fails it
denies, and so can a role, whose permissions deny whoever does not hold it, so these go in between. When at most one
write goes in between, a failure leaves a store that allows no more than the old rows or the snapshot. A role save that
changes the role's permissions, parents or scope is such a write. With two or more, a failure between them can still let
through what both sides deny, as in 6.0.0. A merge that moves a policy's deny on reading `secret` into a permission of
the role `reader` saves the policy first, so a failure at the role save lets users without `reader` read the secret.
Moving a permission from one role to another is the same: between the two role saves no role holds it, so a policy that
allows it to everyone lets everyone do it. If an import fails, run it again until it succeeds, or run it in a
transaction. On Drizzle with node-postgres, postgres-js or mysql2, an import through `engine.withTransaction(tx)` inside
`db.transaction(async (tx) => ...)` is rolled back on any failure. better-sqlite3 and `bun:sqlite` run transactions
synchronously and cannot hold it: better-sqlite3 throws `Transaction function cannot return a promise`, and on both the
import goes on outside the transaction. The import also asks the adapter about every id
before its first write, through the new optional `IAdapter.assertWritableId`. The HTTP adapter's refuses an id it
cannot put in a URL, such as `team/a`, with `IAM_HTTP_ID_INVALID`. In 6.0.0 a `replace` import had deleted `deny-old` by
then, and wrote nothing. The import's mutation events follow the new order of its writes. Under
`policyCombine: 'first-applicable'`, where the order of the policy list decides, the policies are still saved in the
snapshot's order. A snapshot that holds one id twice is written as its last row, once, as the last one stayed in 6.0.0
too. `policiesAdded`, `rolesAdded` and the mutation events now count such an id once, where 6.0.0 counted every row.
An import in merge mode now stops before any write when the adapter cannot read a stored policy, as replace mode
already did. The order of its writes depends on what each save replaces, so without the stored policies a failure
partway could drop a deny before what takes its place landed. 6.0.0 went on and counted such a list as empty. The
error is the adapter's `IAM_UNREADABLE_POLICY`, whose `meta.policyId` names the row. Repair it with
`admin.savePolicy` or delete it with `admin.deletePolicy`, which still work while it is stored, and import again. A
role the adapter cannot read still does not stop a merge.

**A 6.0.0 store can hold rows written that way.** Grants and attributes written for such a subject id are kept under
its U+FFFD form, which now reads them, and a revoke with the original id also takes a grant away from the U+FFFD form.
Grants in such a scope are kept the same way. A request in the original scope missed them, a ban included, and is now
refused. Look for
U+FFFD in the id and scope columns of your IAM tables: the Drizzle adapter page has a query for each database. A store
that keeps such text as it was written, such as SQLite's JSON columns or the file adapter, can also hold a policy or
role with it in a target, a scope, an `inherits` edge or a condition. Every check denies after the upgrade until such a
row is saved again with well-formed text, and `onPolicyError` names it. When a role's id is what is wrong, save the role
again under a well-formed id, grant that id to every holder of the old one and point the policies at it, and only then
delete the old row, since deleting it takes its grants, a ban's included. The engine reads every stored policy and role
for such text when it builds its table, so the first check of an engine, and the first after a policy or role changes,
takes longer: about 25 microseconds more for 100 roles with conditions, 95 against 71 in `bun run bench role-count`, and
about a quarter of a millisecond more for 1,000.

**The file adapter keeps the store's file mode and group.** A write renames a temp file over the store, and the temp
file got the process default mode and the process's group. Under the usual umask of 022, a store kept at `0600` became
`0644` after the first admin write, so every local user could read its policies, roles and subject attributes, and a
store kept at `0640` for a small group of readers moved to another group. A write now creates the temp file with the
owner's bits alone, gives it the store's group, and its owner when the process runs as root, and then the store's mode.
When the group cannot be kept, because the process is not in it or the driver cannot change it, the store loses its
group bits instead. A new store is created `0600`. ACLs and extended attributes are still not kept. This needs a driver
with `stat` and `chmod`, which `node:fs/promises` has. A driver without them works as before. A 6.0.0 process that
writes the file still widens them, so check the mode and group of your store file once the last 6.0.0 process using it
has stopped: if an earlier write widened them, set them back with `chmod` and `chgrp`, and the adapter keeps them from
then on.

**What changes for a custom file driver.** `IFS` gains optional `stat`, `chmod` and `chown`, and a driver with none of
them works as it did. One that adds `stat` and `chmod` takes on a few things with them. Its `writeFile` gets
`{ encoding: 'utf8', mode }` instead of `'utf8'` for a file the adapter creates. An error from `stat` other than
`ENOENT`, or from `chmod`, fails the write. The temp file is only as narrow as that `writeFile` makes it until the
`chmod`. A `stat` that reports no `gid` makes every write clear the store's group bits, since the adapter cannot tell
whether the group changed. `chown` is optional even then.

**The file adapter refuses a row whose id is not its key.** It reads policies and roles back by their key, and never
compared the key with the `id` inside the row. A role copied under a new key that kept the old `id` replaced the
original, so everyone who held that role got the copy's permissions. Such a row is now refused like a row that does
not parse. `onPolicyError` names its key, the read throws `IAM_UNREADABLE_POLICY` or `IAM_UNREADABLE_ROLE`, and every
check denies until the file is fixed. The adapter always writes a row under its own id, so only a hand edit can be
affected. Before you upgrade, check that each key under `policies` and `roles` in your store file equals the `id`
inside it.

**The Redis adapter refuses a row whose id is not its hash field**, in the same way: `onPolicyError` names the field,
and `listPolicies`, `getPolicy`, `listRoles` and `getRole` throw `IAM_UNREADABLE_POLICY` or `IAM_UNREADABLE_ROLE`. A role
block copied with `HSET` under a new field that kept the old id stood in for the original, and a copied policy went on
deciding after `deletePolicy`. The adapter always writes a row under its own id, so only a hand edit can be affected.
Before you upgrade, check that each field of the `policies` and `roles` hashes equals the `id` inside it.

**The engine refuses two stored policies, or two stored roles, with one id.** It held one role per id, the last, so the
same copied role got through any adapter that cannot see it, such as HTTP. The engine now treats the pair like a row it
cannot read: it reports `IAM_POLICY_COMPILE_FAILED` through `onPolicyError`, with `meta.detail` saying
`two stored policies have this id` or naming the role, or prints its one line, and denies every check until the store
is fixed. An HTTP server that returns a row twice, from a join for example, now denies everything: make it return each
id once.

**`getEffectiveRoles()` rejects where every check denies on a stored row**, as `explain()` does: a policy or role that
cannot be read, or two with one id. It rejects with `IAM_POLICY_COMPILE_FAILED`, and `onPolicyError` names the row. It
used to answer with roles that the checks refuse, such as an `admin` that a copy of `viewer` inherits. It also rejects
where the checks' load stops at a cap and every check denies: with `IAM_TABLE_TOO_LARGE` past `IAM_MAX_TABLE_PAIRS`,
and with `IAM_ENGINE_ROW_CAP_EXCEEDED` past `maxPolicies`. 6.0.0 read no policies in `getEffectiveRoles` and returned
the roles in both cases. If you show its list in a UI, its catch now also sees a broken store.

**The HTTP adapter's `timeoutMs` covers the body.** It used to stop at the headers. A server that sent its headers and
then stalled held the check until the engine's `adapterTimeoutMs`, 5 seconds by default, and the read was not retried.
The timeout now runs until the body is read, so such a read is aborted at `timeoutMs`, retried like a request that got
no answer, and counted as a failure by the circuit breaker. A 4xx, or a body that is not JSON, is still an answer and is
not retried. The adapter enforces both timeouts itself rather than leave them to `fetch`, because Node's own `fetch`
can lose the signal of a request whose body is being read once a garbage collection runs, and such a read went on past
both. A call whose signal has already aborted now rejects at once, even with a `fetch` that ignores the signal. If your
`timeoutMs` is close to the time a large `listPolicies` takes to download, raise it, and keep the engine's
`adapterTimeoutMs` above it, since that one ends the whole call, retries included.

**The HTTP adapter stops a call the engine gave up on.** When `adapterTimeoutMs` ends a call, the adapter no longer
tries again against the aborted signal. The circuit breaker counts that call as a failure when no status had come
back, and as an answer when one had, so checks the engine gives up on while a slow body arrives do not open the
circuit.

**The HTTP adapter refuses an id or a scope that is not well-formed text with its own code.** Half of a surrogate
pair, such as `'x\uD800'`, has no UTF-8 form for a URL, so every call that puts such an id in its path, and
`revokeRole` with such a scope, threw a bare `URIError`, as in 6.0.0. They now throw `IAM_HTTP_ID_INVALID` with
`reason: 'not-well-formed'` and send nothing, and `assignRole` refuses such a scope the same way. Revokes and deletes
are refused too: the SQL and Redis adapters look such an id up as its U+FFFD form, and this adapter does not send that
form, since it names another id. Fix such a row or grant on the server, in its own store. When that store keeps it
under its U+FFFD form, as a SQL or Redis store does, send that form.

**A blocked `IamMetricsPanel` reads nothing.** Without a development signal it rendered nothing, but it still called
`engine.stats.get()` and `metrics.snapshot()` once to fill its first render. It now checks first, as the other panels
do.
