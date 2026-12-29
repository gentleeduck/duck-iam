---
'@gentleduck/iam': patch
---

**A Redis invalidator shared by the engines no longer goes deaf when one is let go of while its subscribe is on the
wire.** This is a security weakness that 6.0.0 does not have in this form. The invalidator released what such a
subscribe added once its answer came, but the next engine's SUBSCRIBE had gone out before that UNSUBSCRIBE, and Redis
applies commands in the order they are sent. The connection was left hearing nothing while the invalidator said it was
subscribed, and every revoke after was missed until another SUBSCRIBE on the connection. The next subscribe now waits
until the late release is answered. With one invalidator per engine on one `sub` connection, which 6.0.0 has too, the
client wrapper must count a handler from when its SUBSCRIBE is sent, not from its answer, and undo the count if it is
refused. `IPubSubLike.unsubscribe` says so now; update a wrapper copied from the invalidator page.

**A subject or role list loaded across a sleep of the host is kept no longer than one `cacheTTL` after its read began.**
This is a security weakness that 6.0.0 has. A laptop's lid or a paused VM stops the steady clock on some platforms (Bun
on macOS, Node on Linux) while the wall clock goes on, so a read begun before the sleep and answered after it was kept
a full `cacheTTL` from the wake, and a revoke a peer made during the sleep was honored past that bound. The entry is now
capped on the wall clock too. Nothing to change.

**`IamLRUCache.set` stores nothing for a `notAfter` of `NaN` or `-Infinity`.** This is a security weakness that 6.0.0
has. Such a bound names no moment the value holds until, and it was read as no bound, so a derived entry whose source
failed to say when it ends was kept for the full TTL. It now stores nothing and drops what was there. `Infinity` is
still no bound. Nothing to change unless you call `set` with such a value on purpose.

**`preload({ validator: true })` checks the stored roles against each other.** This is a security weakness that 6.0.0
has. Each role was checked alone, so a parent misspelt in `inherits`, one id stored twice, or a chain longer than the
engine follows passed the boot check, and a deny aimed at the parent reached no holder of the child. Such a store now
fails `IAM_ENGINE_PRELOAD_VALIDATION_FAILED`, naming each role. Fix the rows it names. A preload that passes also names,
in one console warning, the stored rows the validator warns about, such as an IP rule a deny may miss.

**`authorize()` closes the scoped grants of a subject it is handed when the request names no scope.** `can()` closes a
loaded subject's scoped grants over `inherits` whether or not there is a scope, and `authorize()` did only with one, so
a condition that reads a grant by its place, as `subject.scopedRoles.1.role`, answered one way in each. A deny on an
inherited grant fired in `can()` and not in `authorize()`. Both now lay the grants out alike. Such a check costs a copy
of the grant list in `authorize()`, as it does with a scope.

**An inbound invalidation is read once.** This is a weakness that 6.0.0 has. The engine read `kind` once to check an
event and again to apply it, so an event whose `kind` answered another kind the second time was applied as nothing,
though an event the engine cannot place drops every cache. The event is now read once into the engine's own and
applied as read. The once-per-reason warning about such events now keeps at most 64 reasons, cuts the sender's text
short, and then says the rest are not reported, as a sender that made up a new kind each time grew it for good.

**The engine that publishes an invalidation skips its own echo.** The Redis invalidator hands what an engine publishes
to every engine on it, so that engines sharing it hear each other, the publisher included. The publisher had cleared its
caches already, so it cleared them again: for a role, with the role list gone, every cached subject, and the compiled
table again. It now passes over the event it is publishing. Nothing to change.

**`createIamRedisInvalidator` refuses options it cannot use.** This is a weakness that 6.0.0 has. A key it does not
know was ignored, so `tenantID` or `chanel` put the node on a channel where it heard no peer's revoke. `tenantId: null`
moved it to the `tenant:null` channel, a `secret` that is not text made every publish fail, and a hook that is not a
function swallowed the warning it replaced, while `healthCheck()` said ok. These now throw `IAM_ENGINE_INVALID_CONFIG`
(with `nearest` for a misspelt key), and a `tenantId` that is not text throws `IAM_REDIS_INVALIDATOR_TENANT_ID_INVALID`.
Each option is read once, a getter of a class included. Fix the option the error names, and leave `tenantId` out
rather than pass `null`.

**A Redis invalidator hook whose promise rejects no longer ends the process.** This is a weakness that 6.0.0 has. The
hooks are typed to return nothing, which an async function does too, and the docs' samples return the alert client's
promise. A rejection of `onMessageDropped`, `onPublishError` or `onSubscribeError` was left unhandled, which ends the
process on Node and Deno. It is now logged with `console.error`.

**The Redis invalidator reports dropped messages per reason, and counts each.** This is a weakness that 6.0.0 has. One
60 s window per kind counted every reason, so junk on the channel hid a real drop of another reason, a half-done secret
rotation or a clock out of step, and the count a window held was lost when no drop came after it. Each reason now has
its own window: its first drop is reported at once, and those that follow within 60 s in one report when the window
closes. `onMessageDropped` may now be called once more per window, and each call stands for one drop plus `suppressed`,
so `1 + suppressed` summed over the calls counts every drop. Past 32 reasons of one kind, the rest share one window.

**`healthCheck()` says when the engine's invalidator was released.** An engine released with `dispose()` hears no
peer's revoke and publishes none, yet answers checks, and its health report looked the same as before. It now reports
`invalidator: { subscribed: false }` until `setInvalidator` attaches another or detaches it. Call `dispose()` only once
the server takes no more requests, as in `process.once('SIGTERM', () => server.close(() => { engine.dispose();
process.exit(0) }))`.

**`healthCheck()` runs where there is no `performance` clock.** This is a weakness that 6.0.0 has. It read
`performance.now()` bare and threw where there is none, as in Next 14.0's middleware. It now falls back to the wall
clock there.

**The engine warns once when a resource hides attributes from the conditions.** The conditions read
`resource.attributes`, so an attribute put beside `type`, or a bag nested under `attributes`, read as absent, and a deny
on it never fired, which 6.0.0 has too. The engine now warns once per engine of each. Move the attribute under
`attributes`, or hand over the bag itself.
