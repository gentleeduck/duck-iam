---
'@gentleduck/iam': patch
---

**A write ends every cached answer it may change, whatever spelling of the id it was given.** This is a security
weakness that 6.0.0 has. A revoke, a grant, `setAttributes` or a scope move cleared the cached subject under the id it
was given, and told the other engines to clear that id. A store whose id column ignores case applies a revoke typed
`ALICE` to `alice`, so the allow cached for `alice` stayed until `cacheTTL` ended, here and on every peer. A grant and
attributes can take access away too, through a role a deny targets or a policy that reads them. This affected you if
your store compares ids without case or accents, as MySQL's default collation does. Now every grant, revoke, scope
move, attribute write, `saveRole` and `deleteRole` clears every cached subject and publishes `{ kind: 'roles' }` with no
role id, which every version, 6.0.0 included, answers by dropping every subject and no policy. Only
`invalidateSubjects` still clears just the ids it is given. The cost is one store read per cached subject after each
such write, here and on each peer, and on a peer one read of the role list and one table build. With 200 cached
subjects, the checks after a grant took about 690 us a round on each engine instead of about 93 us. If you write often
and cache many subjects, watch the store's read load after the upgrade.

**A cached entry ends with its TTL when the wall clock is set back.** This is a security weakness that 6.0.0 has. The
caches and the compiled table timed their entries on `Date.now()` alone, so when NTP or a VM's time sync set the clock
back, every entry lived for the step on top of `cacheTTL`, and a revoked grant went on answering allow. An entry now
also lapses on `performance.now()`, which only moves forward, whichever comes first. A cached entry's TTL also starts
when its load began, not when the answer came, so a store that answers late or a process frozen while it waited no
longer keeps an old answer past `cacheTTL`.

**A check no longer hangs on a load another request left behind.** This is a security weakness that 6.0.0 has. Only
the call that started a load armed `adapterTimeoutMs`. On Workers that call's timer goes with its request, so a read it
left behind never settled, and every later check and `healthCheck()` in the isolate hung. A check that joins a load
now waits no longer than what is left of `adapterTimeoutMs` from when the load began, twice that for a subject's load,
and then denies. A load older than that is started again. A subject load the engine gave up on still counts against
`maxConcurrentSubjectLoads` until the store answers it, but one whose timeout never ran, as on Workers, stops counting,
as it will never settle. A check that starts a load pays nothing more.

**The last cache clear after a failed admin write runs on Workers too, and timeouts too large for a timer are
refused.** The clear that follows a write with no coded refusal runs on a timer, and Workers drop a timer with the
request that set it. The engine now also notes when the clear is due, and its next cache read past that moment clears
and publishes, as the timer would. On Workers, pass the write to `ctx.waitUntil()` as well. A timer longer than
2,147,483,647 ms runs after 1 ms, so a timeout that large failed every call at once, which 6.0.0 did too. Now the engine
refuses an `adapterTimeoutMs` above 1,073,741,823 and a `hookTimeoutMs` above 2,147,483,647 with
`IAM_ENGINE_INVALID_CONFIG`, and `IamHttpAdapter` refuses a `timeoutMs` above 2,147,483,647 with
`IAM_HTTP_OPTION_INVALID`. Check that your config does not set one that large.

**A transaction leaves the shared engine's caches complete.** These are security weaknesses that 6.0.0 has.
`pending.discard()` now clears, on the shared engine, what the transaction wrote, so an engine that read on the
transaction's connection, as on one SQLite connection, no longer keeps allowing a grant the rollback undid. A nested
`perms.engine.withTransaction(sp)` is now built over the shared engine, so its writes reach the shared engine and its
peers, and its cache entries sit in the outer `pending`; its events reach the outer `pending` when it is flushed.
`pending.peek()` and `peekMutations()` copy each entry, so editing one no longer changes what `flush()` clears. The
engine copies its config once, so a field changed on your config object later no longer reaches the next
`withTransaction()` engine; the `hooks` object is still shared. `flush()` sends
every entry first, which clears this engine at once, then waits for the broadcasts together, each for at most
`adapterTimeoutMs`, and keeps each one that fails behind the `AggregateError` for a retry, as the docs said. Before, it
resolved after a failed broadcast and kept nothing. The Redis invalidator's `publish()` now rejects when the publish
fails, with a handler already attached, so a caller that drops the promise does not end Node, and the engine adds no
warning of its own to the invalidator's. If you call `flush()`, handle its rejection and call it again.

**The engine's own scope move no longer widens a grant or lifts a ban.** This is a security weakness that 6.0.0 has. On
an adapter with no `updateAssignmentScope`, the engine moves a grant as a revoke and then a grant. In 6.0.0 that was
`IamHttpAdapter`; it now moves a grant itself in one `PATCH`, so this move is left to a custom adapter without the
method. That move dropped the grant's time window and attributes, so a time-boxed grant came back
permanent. It read a role list answered as text with a substring test, so `'editor-in-chief'` counted as holding
`editor`. When the grant half failed, the grant was lost and no event was sent. And a revoke with no scope takes the
role at every scope, so moving an unscoped grant took a ban held at a scope too. Now the grant's attributes go with it,
and the role list must be a list of ids, matched exactly. The move is refused with nothing written, as
`IAM_ENGINE_SCOPE_MOVE_FAILED`, with `reason: 'unscoped'` for an unscoped grant, `'time-boxed'` while
`getSubjectGrantBoundary` reports a window ahead, and `'window-unknown'` when the adapter has no
`getSubjectGrantBoundary` and does not declare the new `storesGrantWindows: false`. When the grant half fails, the call
throws the same code with the failure as its `cause`, after a `role.revoked` event. A refusal raised before any write,
from a fixed list of codes and HTTP statuses, gets the old grant put back (`'restored'`, or `'lost'` when that fails
too). Any other failure may still land, so nothing is put back: `'unsettled'`. The late cache clear after a failed write
uses the same lists. The memory and Redis adapters declare `storesGrantWindows: false`. `IamHttpAdapter` takes a new
`storesGrantWindows` option, `false` when your server keeps no grant windows. It changes none of its moves, which go in
one `PATCH`, an unscoped grant's too. A custom adapter with no `updateAssignmentScope` needs `getSubjectGrantBoundary`
or `storesGrantWindows: false` for its moves.

**The Redis adapter moves a grant itself, and needs `eval` for it.** This is a security weakness that 6.0.0 has. With
no `updateAssignmentScope`, the engine moved a Redis grant after reads that follow `scaleReads`, and with no scope its
revoke took the role's scoped grants too, a ban a replica had not seen yet included. `IamRedisAdapter` now has its own
`updateAssignmentScope`, one Lua script on the master of the key that adds the moved grant and then removes exactly the
grant named. A client without `eval`, such as the node-redis and Upstash wrappers in the docs, or a server that refuses
`EVAL`, gets `IAM_ENGINE_SCOPE_MOVE_FAILED` with `reason: 'no-eval'` and nothing written, since no order of separate
commands is safe. A reply other than 0 or 1 throws `reason: 'unread'`. If you move grants on Redis, give your wrapper an
`eval` and the Redis user `+eval`, or revoke and grant yourself.

**`iamFlushSharedCaches` flushes every copy of the package loaded.** An app can load the ESM and the CommonJS build, or
two versions, and each keeps its own regex and path caches. The flush cleared only the copy it came from, though the
docs call the caches process-wide. Each copy now registers its clears on `globalThis` under a `Symbol.for` key, and the
flush runs them all. A copy older than 6.1.0 does not register.

**A saved policy or role id that the deletes cannot take is refused.** `savePolicy`, `saveRole` and `import` took an id
of any length, while `deletePolicy` and `deleteRole` refuse one over 1,024 characters, so such a row could never be
deleted through the engine. The writes now refuse it with `IAM_ENGINE_PARAM_INVALID`, reason `too-long`, and write
nothing. A row your store already holds still reads.

**One stored policy can no longer flood the log on each table build.** Each warning about a dead rule, target or
condition quoted whole lists and ids, and each rule had its own, so one policy could write tens of MB for each engine
that built a table from it. Now each policy gets its first five warnings of a kind in full and one line that counts
the rest, and a warning quotes five entries of a list and 200 characters of any text. If you match these warnings in
your logs, check the new wording.

**A check whose failure cannot be read denies.** A call can fail with a value that throws when it is read, such as a
proxy or an error with a throwing getter. The engine read it to report it, so `can()`, `check()` and `permissions()`
rejected instead of denying, which 6.0.0 did too. Now such a value reaches `onError` as
`IAM_ENGINE_REJECTION_UNREADABLE` and the check denies. An admin write that fails with one rejects for its caller and
leaves no rejection unhandled.

**The caching docs name the three single-flight slots the engine has.** They named a fourth, `rbac`, that does not
exist: the RBAC policy is built from the role list, whose load is the one in flight.
