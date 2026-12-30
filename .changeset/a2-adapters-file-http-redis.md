---
'@gentleduck/iam': patch
---

**A file store sees another process's writes, and a write never undoes one.** This is a security weakness that 6.0.0
has. The file adapter read its file once and then answered from its own copy until the process ended, so a revoke
made by another process was honored with no time limit, through `cacheTTL`, an invalidator and
`engine.cache.invalidate()` alike. A Next app holds one adapter per bundle, so the same happened inside one process,
and a write through one copy put the revoked grant back on disk. Now every adapter call stats the file and reads it
again when its inode, size or modification time changed. Adapters over one file in one process share one state
through a registry on `globalThis`, and every read of the file and every write go through one queue, so reads and
writes in one process wait for each other. A write starts from the file as it is, checks it again before its rename,
starts over when another write landed meanwhile, and throws the new `IAM_FILE_STORE_CHANGED` after five tries. A read
sees a write only once it is on disk. A driver whose `stat` reports no size or modification time reads the file once
per adapter, as before. `IAM_FILE_STATE_DISCARDED` is no longer thrown. An adapter built without `fs` now throws a
`TypeError` that says so, where 6.0.0 built it and failed every check. The stat costs a little on each adapter call: a
check with `cacheTTL: 0` takes about three times as long as before; a check the engine's cache answers costs the same.
A 6.0.0 process still writes its old copy back, which undoes a ban or a revoke a 6.0.1 process wrote, so stop every
6.0.0 process that uses the file before the first 6.0.1 process writes to it.

**One engine per Next process.** Each Next bundle built an engine of its own, with its own caches. The Next setup now
keeps one engine on `globalThis` on the nodejs runtime, and says Edge middleware needs a short `cacheTTL` or an
invalidator. The caching page says every cache is per engine.

**The file adapter's first write stays inside `rootDir`.** This is a security weakness that 6.0.0 has. When the
store's folder was missing, the containment check skipped itself, so a link inside `rootDir` that pointed out of it
took the new folder and the first write. A link with no target, as the store or on the way to it, passed the check the
same way. The check now resolves the folder above, runs again once the folder is made, and refuses such a link with
reason `dangling-symlink` when the driver has an `lstat`. A driver without one that writes in place creates a new store
with flag `wx`. A folder named `..data` inside the root is now accepted.

**The file and Redis adapters list policies in the order they were saved.** This is a security weakness that 6.0.0
has. Under `policyCombine: 'first-applicable'` the first policy that applies decides, and both listed a whole-number id
such as `2024` first, so an allow saved after a deny listed before it and won. A policy saved again keeps its place.
The file keeps the order as a top-level `policyOrder` list when the keys alone would not. Redis keeps each policy's
place in a new `<keyPrefix>policy-order` hash; with `eval`, `savePolicy` and `deletePolicy` write the row and its place
in one script on the master. With more than one writer, first-applicable on Redis needs `eval`, and on a Cluster a hash
tag in `keyPrefix`, such as `{iam}:`. Data written by 6.0.0 lists as 6.0.0 listed it.

**The HTTP adapter works on Cloudflare Workers and past Next's Data Cache.** This is a security weakness that 6.0.0
has. It sent `redirect: 'error'`, which workerd refuses, so every check was denied there, and no `cache` option, so
Next's Data Cache under `fetchCache` `'default-cache'` or `'force-cache'` kept the store's answers past restarts and a
revoke never reached the checks. Every request now goes out with `redirect: 'manual'` and `cache: 'no-store'`, and a
redirect is refused with the new `IAM_HTTP_REDIRECT_REFUSED`. Do not run the engine inside `unstable_cache` or
`"use cache"`, which keep a decision for their cache life.

**An HTTP grant moves in one request.** This is a security weakness that 6.0.0 has. The engine moved a grant over HTTP
as a DELETE and then a POST, so a ban was lifted between the two, and for good when the POST failed. The HTTP adapter
now sends one `PATCH /subjects/{id}/roles/{roleId}` with `fromScope` and `toScope`; your server needs that route, and
one without it answers 404 with nothing written. Adapters get an optional `assertWritableGrant`, which the engine asks
of both ends of a move it makes as a revoke and a grant, and of every row of a batch it writes one at a time, before the
first write.

**Other HTTP adapter fixes.** A `headers()` that never answers now ends at `timeoutMs`, where it held the breaker's
half-open probe for good. A user and password in `baseUrl` are kept out of every error, causes included, where Node's
fetch quoted them to `onError` and `healthCheck()`. A grant whose revoke URL would pass 8 KiB is refused before it is
given, with `IAM_HTTP_ID_INVALID` reason `'url-too-long'`, since a server would refuse to revoke it.

**Redis invalidators on one connection keep hearing.** The invalidator page's ioredis wrapper unsubscribed the whole
connection when one engine was disposed, so the others on it went deaf and still reported themselves subscribed, and
after a retried subscribe each message was handled twice. The invalidator now passes `unsubscribe` the handler it
subscribed, and a client may add `isSubscribed(channel)`, which `status()` reports. Update the wrapper from the page.

**A Worker can build the engine and an invalidator at its top level.** The engine made an `AbortController` when it was
imported, and the Redis invalidator drew a random id when it was built, both of which Cloudflare Workers refuses at a
Worker's top level, so the Worker did not start. Both now wait for first use. On Workers the invalidator does not
subscribe, since no subscription outlives a request; it warns, reports `subscribed: false`, and still publishes.

**The Next samples build under Cache Components.** They read the session outside `<Suspense>`. They now read it, and
call the engine, inside it.
