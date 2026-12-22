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
the state back before you send it again. To see whether this hit you, look in your server's logs for a grant answered
with a 5xx and received again after a revoke of the same role, and check that subject's roles.

**The file adapter keeps the store's file mode and group.** A write renames a temp file over the store, and the temp
file got the process default mode and the process's group. Under the usual umask of 022, a store kept at `0600` became
`0644` after the first admin write, so every local user could read its policies, roles and subject attributes, and a
store kept at `0640` for a small group of readers moved to another group. A write now creates the temp file with the
owner's bits alone, gives it the store's group, and its owner when the process runs as root, and then the store's mode.
When the group cannot be kept, because the process is not in it or the driver cannot change it, the store loses its
group bits instead. A new store is created `0600`. ACLs and extended attributes are still not kept. This needs a driver
with `stat` and `chmod`, which `node:fs/promises` has. A driver without them works as before. Check the mode and group
of your store file after you upgrade: if an earlier write widened them, set them back with `chmod` and `chgrp`, and the
adapter keeps them from then on.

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

Redis keeps a field as UTF-8, where a lone surrogate (half of a UTF-16 pair) becomes U+FFFD, while the row keeps it. So a
field that is the `id` with U+FFFD in place of each lone surrogate counts as that id, and a row 6.0.0 saved under such an
id reads as before. `saveRole` and `savePolicy` now refuse an id with a lone surrogate, with `IAM_VALIDATION_FAILED`.
Nobody holds a role 6.0.0 saved that way, since its grants come back with U+FFFD as well, and a deny that names it
reaches nobody. Look for U+FFFD in the fields of the `roles` and `policies` hashes, and rename such a role, with the
policies and grants that name it, to well-formed text.

**The engine refuses two stored policies, or two stored roles, with one id.** It held one role per id, the last, so the
same copied role got through any adapter that cannot see it, such as HTTP. The engine now treats the pair like a row it
cannot read: it reports `IAM_POLICY_COMPILE_FAILED` through `onPolicyError`, with `meta.detail` saying
`two stored policies have this id` or naming the role, or prints its one line, and denies every check until the store
is fixed. An HTTP server that returns a row twice, from a join for example, now denies everything: make it return each
id once.

**`getEffectiveRoles()` rejects where every check denies on a stored row**, as `explain()` does: a policy or role that
cannot be read, or two with one id. It rejects with `IAM_POLICY_COMPILE_FAILED`, and `onPolicyError` names the row. It
used to answer with roles that the checks refuse, such as an `admin` that a copy of `viewer` inherits. If you show its
list in a UI, its catch now also sees a broken store.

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

**A blocked `IamMetricsPanel` reads nothing.** Without a development signal it rendered nothing, but it still called
`engine.stats.get()` and `metrics.snapshot()` once to fill its first render. It now checks first, as the other panels
do.
