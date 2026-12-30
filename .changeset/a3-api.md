---
'@gentleduck/iam': minor
---

**A Prisma grant that races another connection inside your transaction throws `IAM_ASSIGN_GRANT_RACED`.** This is a
weakness that 6.0.0 has. When another connection committed the same grant while a transaction of yours ran, the create
failed on the unique key and the adapter read again to see whether the grant was there. On MySQL that read sees only
the transaction's snapshot, so the call threw a misleading `IAM_ENGINE_PARAM_INVALID` with `reason: 'collides'`, and
on Postgres it failed with a raw "current transaction is aborted". It now throws the new code `IAM_ASSIGN_GRANT_RACED`
(status 409, `meta: { adapter: 'prisma' }`) with Prisma's `P2002` as `cause`, and writes nothing. An app that runs
`assignRole` inside `engine.withTransaction` should catch the code and run the transaction again.

**A Drizzle bound refused for a column that keeps whole seconds names the step the column keeps.** This is a weakness
that 6.0.0 has, closed in two parts. 6.0.0 let such a column move a ban's end up to 999 ms early; this release refuses
a `startsAt` or `expiresAt` with milliseconds there, and the refusal said nothing about why.
`IAM_ASSIGN_WINDOW_INVALID_DATE` now carries `meta.unitMs`, the step the column keeps (`1000` for drizzle's `integer({
mode: 'timestamp' })`, a Postgres `timestamp(0)` or a MySQL `datetime` with no fraction, `100` for `datetime(1)`). The
field is optional and given only for that refusal. An app that sees it should round the bound to `unitMs`, or give the
column milliseconds.

**Prisma on Postgres refuses a grant whose three ids together pass the grant index.** This is a weakness that 6.0.0
has. Each of the subject id, role id and scope passed the check of its own column, but `@@unique([subjectId, roleId,
scope])` holds all three in one index entry, and Postgres refused a longer one with a raw 54000 that a caller cannot
tell from an outage. `assignRole`, `assignRoleMany` and `updateAssignmentScope` on Postgres and CockroachDB now refuse
such a grant before any write with `IAM_ENGINE_PARAM_INVALID` (`reason: 'too-long'`, `name: 'subjectId, roleId,
scope'`), through the same shared check Drizzle uses, which counts 2,667 bytes of UTF-8. Nothing to change, unless an
app gives one subject very long non-ASCII ids, which it must shorten.

**Drizzle refuses stored JSON text that gives a key twice.** This is a security weakness that 6.0.0 has. A policy, a
role, a bag or a grant's bag stored as text, as on SQLite, that gave a key twice in one object was read with the later
copy, while SQLite's `json_extract` and `json_set` act on the first, so a hand edit, a text append or a `json_object`
with a repeated key made a deny's `effect` or a `suspended` read otherwise than the store, with no report, and the
next write erased the other copy. Such text is now refused as text that does not parse: a policy or role read throws
`IAM_UNREADABLE_POLICY` or `IAM_UNREADABLE_ROLE`, and a bag throws `IAM_ATTRIBUTES_CORRUPT` with `reason:
'parse-failed'`, each report naming the key. The library never writes such text. An app whose rows were edited by hand
must give each key once.

**Drizzle refuses a subject whose grant bag does not read, instead of keeping the grant without it.** This is a
security weakness that 6.0.0 has. A grant whose `attributes` column did not parse, gave a key twice, or held no object
was reported and read without its bag, so the role still granted while a deny reading the grant's `suspended` or
`risk` missed. `getSubjectScopedRoles` now reports it and throws `IAM_ATTRIBUTES_CORRUPT` (`reason: 'parse-failed'` or
`'not-object'`), as a corrupt bag of the subject's own does, and the engine denies that subject until the row is
repaired. A grant that has ended is not read. The library never writes such a bag; an app whose rows were edited by
hand must repair them.

**`when().in()` no longer offers `$`-paths in its list.** This is a weakness that 6.0.0 has. A list is compared element
by element as given, so `w.in('subject.attributes.tier', ['$resource.attributes.tier'])` compared the tier with that
text and never matched, yet the type offered every `$`-path there and tsc said nothing. Each element now takes the
field's own type, or a list field's element type, through the new `DotPath.ListValue<TContext, P>`. A field declared as
a union of literals now refuses a `$`-path, and a number field refuses text, at compile time; a field declared `string`
still takes any text, and `validatePolicy` warns about a `$`-path there. An app whose code no longer compiles should
compare with a request value through `eq(field, '$path')` or `check`, or fix the element's type.

**A revoke under another spelling of a grant the subject holds throws, instead of removing nothing.** This is a
weakness that 6.0.0 has. `revokeRole('alice', 'editor', 'Org-1')` for a grant at `org-1`, a scope with a trailing
space, or `Editor` for `editor` removed nothing and resolved, so the caller took the grant for gone while it kept
granting. The memory, file, Redis, Drizzle and Prisma adapters now throw `IAM_ENGINE_PARAM_INVALID` with `reason:
'collides'` and `meta.name` naming `scope`, `roleId` or `subjectId`, and remove nothing, for a revoke that names no
grant held while the subject holds one under another spelling. Memory and file also check another spelling of the
subject. A revoke of a grant held under no spelling still resolves, and a column that takes the two spellings for one,
as MySQL's default collation does, still removes the grant. Drizzle reads the subjects' grant keys before each revoke,
one more query per call or per run of a batch. An app that revoked with a misspelt id must use the id as it was
granted. A custom adapter may refuse such a revoke the same way; the engine does not check it.

**An admin write takes a signal, and the HTTP adapter sends nothing once it aborted.** This is a security weakness
that 6.0.0 has. The engine handed an admin write no signal, so a grant it had reported as timed out was still sent by
the HTTP adapter, after a `headers()` it waited on answered, and could land after the caller's revoke of the same grant.
Write options now take an optional `signal` (the new `IamAdapter.IWriteOptions`, which `IAssignOptions` and
`IActorOptions` extend, and an optional `opts` on `deletePolicy` and `deleteRole`). The engine hands a single admin
write, and each row of a batch it writes one at a time, a signal that aborts at `adapterTimeoutMs` or when the caller's
own `opts.signal` does, with every option read by name, so one a class getter or a prototype gives still reaches the
adapter. A write whose signal has already aborted is not started, and a signal that is no `AbortSignal` is refused with
`IAM_VALIDATION_FAILED`. `IamHttpAdapter` sends no request whose signal aborted, a pending `headers()` included. A
request already sent runs on under its `timeoutMs`, so the engine still hears when it lands and clears its caches then,
and a call the signal stopped before anything was sent does not count against the circuit breaker, so callers that give
up cannot open it. The other shipped adapters ignore the signal. Moves, `import` and an adapter's own batch methods take
none. Nothing to change in an app; it may pass `signal` to stop a write it no longer wants. A custom adapter may read
`opts.signal` and send nothing once it aborted, or ignore it.

**The HTTP adapter reads a scoped grant's attributes and window, where it dropped them.** This is a security weakness
that 6.0.0 has. `getSubjectScopedRoles` kept only `role` and `scope` of each row `GET /subjects/{id}/scoped-roles`
answered, though the scope move's contract tells a server to keep a grant's window and attributes. So a deny that reads
a grant's own attributes, such as `subject.grants.0.attributes.suspended`, never fired over HTTP while the role still
granted, and a grant whose window had ended kept granting unless the server left it out. The adapter now hands each
grant's `attributes` to the engine, as the other adapters that store them do, and leaves out a grant whose
`startsAt` / `expiresAt` window does not hold now. A bag that does not read throws `IAM_ATTRIBUTES_CORRUPT`, with the
new optional `meta.index` naming the grant. A bound that is not RFC 3339 text with a zone, such as
`2027-01-05T00:00:00.000Z`, throws `IAM_HTTP_SUBJECT_SCOPED_ROLES_INVALID` with the new reason `'entry-window-invalid'`
and `meta.field`. Either way the engine denies the subject. Other fields of a row are still ignored. The adapter now
has `getSubjectGrantBoundary` too, so the engine ends a cached subject when a grant ends or starts, where it kept the
grant's state for up to `cacheTTL`. It reads `/scoped-roles` a second time, one more request per subject the engine
loads. With `storesGrantWindows: false` it sends nothing, and a scoped grant answered with a window throws with the new
reason `'entry-window-undeclared'`. A server should send each scoped grant's attributes and window with it, a bound as
RFC 3339 text or `null`, never as an epoch number, which is refused. A server that sends no window must still leave
out the grants that are not live, as before, and an app whose server keeps no windows may give the adapter
`storesGrantWindows: false` to save the second request. `GET /subjects/{id}/roles` must always leave them out, since an
id carries no window.

**The Express gates and admin router mount with no cast, and Vue's `Can` and `Cannot` render with no cast.** The
gates took the package's own request type, which Express's `Request` does not meet, so TypeScript refused
`app.get('/x', iamGuard(...))` until it was cast `as unknown as RequestHandler`, and the admin router needed two casts.
`iamAccessMiddleware` and `iamGuard` now take `ExpressRequestLike`, which Express's own request meets on Express 4 and
5, and the route handler after a guard keeps the parameter and body types Express reads from its route. The admin
router's factory returns the router it is handed, so `createAdmin(express.Router)` mounts as it is. The extractors and
hooks still read the request as `Req`, so code that compiled still does; one whose parameter names Express's `Request`
now reads it as that, and its siblings read `Req` and `Request` both. The guard's options have a name of their own,
`IamExpress.IGuardOptions`. `createIamVueAccess` typed `Can` and `Cannot` as `unknown`, so `h(Can, ...)` needed `Can as
Component`; they are now Vue components whose props are the permission, so `h()` and a template take them as they are
and check `action`, `resource` and `scope`. Nothing to change in an app, though it may drop those casts.
