# @gentleduck/iam

## 6.1.1

### Patch Changes

- ad09273: **An admin router takes an actor whose id is a BigInt.** A bigint column reads as a BigInt in Prisma and in Drizzle's
  bigint mode, so an `authorize` that answered the user row, such as `{ id: 42n }`, got 401: the actor's id was read only
  as a string or a finite number. A BigInt now names the caller as its text, as a number does, and `0n` is refused as `0`
  is.
- 68dc95f: **A condition key that holds `undefined` counts as no key.** 6.1.0 refused `{ all: [isOwner], any: opts.any }` when
  `opts.any` was not set, with `IAM_CONDITION_GROUP_INVALID` (`reason: 'several-keys'`), and refused a condition tree built
  from one DTO class that declares every field of a node, such as a class-transformer class, since each group also
  carried `field: undefined`. The rule then failed and its policy denied, while `{ all: [isOwner], note: undefined }`
  passed. A key that holds `undefined` holds no restriction, so the engine, the compiled table, `explain()` and the
  validators now read `all`, `any`, `none` and `field` only when they hold a value. A group whose keys all hold
  `undefined`, such as `{ all: undefined }`, is still refused, and a second key that holds a list, even an empty one, is
  still `several-keys`. A node that names `field` and defines no group key is still a leaf, whatever its `field` holds,
  and is refused.
- e93bcf6: **The Express `iamGuard` works under `express-async-errors` and `express-promise-router`.** 6.1.0 refused
  every request on such an app with `IAM_VALIDATION_FAILED` ("the guard runs on no route of its own"). The guard proves
  the route it reads the id from is the one running it by finding itself in that route's stack, and both libraries put a
  wrapper there in its place. Each guard now has a name of its own, which both libraries keep on the wrapper and Express
  copies onto the layer, and a layer under that name counts as the guard. A function of your own that calls the guard is
  still refused, as is a route that holds another guard.
- c1e4a2d: **The Express guard reads a route parameter named beyond ASCII.** Express 5 names a parameter as JavaScript names an
  identifier, so `/informes/:año/:id` sets `params.año`. The guard read names in ASCII alone and looked for `params.a`,
  took the route for one an earlier route left behind and refused every request on it with `IAM_VALIDATION_FAILED`. A
  name such as `:年` was skipped instead. Names are now read as Express 5 and a RegExp group name read them, by Unicode
  identifier rules, and a route still needs every parameter it names. On a route Express 4 built, which the guard tells
  by its layers, a parameter is looked for under the name Express 4 sets, `a` for `:año`, and `:年` is text there.
- 8da86fa: **`@IamAuthorize` keeps a key of your own that is one letter from a key it reads, when that key is set.** 6.1.0
  refused `{ action: 'read', resource: 'post', actsOn: 'owner' }` with `IAM_SERVER_OPTION_INVALID`
  (`reason: 'unknown-option'`), because `actsOn` is one letter from `action`, so an app with such a key did not start.
  The check is there for a misspelt `action`, `resource`, `scope` or `infer`, which leaves that key missing so its default
  applies, and beside a key that is set such a slip changes nothing the guard reads. A near miss is now refused only when
  the guard reads the key it is near as `undefined`, as `{ action: undefined, actsOn: 'approve' }` still is. Under
  `infer: true` the guard reads neither `action` nor `resource`, so `{ infer: true, actsOn: 'owner' }` is kept too.
- cc35437: **`@IamAuthorize()` infers the type of a legacy `*` route under a controller with several paths.** On Express 5 Nest
  renames `@Get('files/*')` to `files/{*path}`, and `raw/*/meta` to `raw/*path10/meta`. The guard compared the route's
  own `*` with that text, matched no path of `@Controller(['posts', 'articles'])`, and refused every request on the route
  as one it could not place. A `*` of the route's own path now stands for the name Nest gave it, and every literal
  segment must still be equal.
- 22328bb: **A plain object made in another realm is read as one, and a symbol key in a bag is left out.** Under Vitest's
  `vmThreads` pool `structuredClone` returns objects whose prototype is another realm's `Object.prototype`, as `vm` and
  an iframe give, and 6.1.0 refused them as engine options, hooks, adapter options, memory seeds and attribute bags:
  `new IamMemoryAdapter(structuredClone(SEED))` threw `IAM_ENGINE_INVALID_CONFIG` naming `__proto__`. The policy targets
  already read them. These checks now stop at any realm's `Object.prototype`, which holds no option, field or seed. An
  attribute bag with a symbol key was refused as not plain too, though no condition or store reads a symbol key; it is
  now left out of the copy. HTTP headers with a symbol key are still refused, since a fetch cannot send one, and so is a
  text key that is not enumerable.
- 8629ee4: **A rule's conditions that are a leaf behind getters are refused, not read as no conditions.** A custom adapter that
  answers a rule's whole `conditions` as an instance of a class whose `field`, `operator` and `value` sit behind getters
  gave an object with no key of its own. The interpreter, the compiled table and `explain()` read it as `{}`, no
  conditions, so the rule held for every request, where a plain leaf there is refused. Such an object is now refused
  with `IAM_CONDITION_GROUP_INVALID` (`reason: 'unknown-keys'`), as a plain leaf is. An object that holds nothing, of a
  class or not, is still no conditions.
- 86034a7: **A policy's `targets` may be an instance of a class with fields alone.** A custom adapter over an ORM, or a DTO from
  class-transformer, gives `targets` that way. `validatePolicy` took it, but the evaluators refused it as not plain, so
  every check the policy took part in was denied with `IAM_EVALUATE_POLICY_TARGETS_UNREADABLE`. It is now read when its
  prototypes hold only their constructors. A `Map`, `Object.create` of an object, and a class with a getter or a method
  are still refused, as they could keep a list where no check sees it, such as a private `#roles` behind `getRoles()`.
  Map such a class to a plain object in the adapter.

## 6.1.0

### Minor Changes

- 3e480ab: **A Prisma grant that races another connection inside your transaction throws `IAM_ASSIGN_GRANT_RACED`.** This is a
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
- fe9d490: **A condition reads the grants held at the request's scope through the new `subject.grants`.** This is a security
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
  also on a subject handed to `authorize()` and on one `beforeEvaluate` returns, so it cannot be forged. When
  `beforeEvaluate` returns `subject.scopedRoles`, each grant held keeps its place in `subject.grants` and takes the
  attributes of the grant the hook returned of the same role and scope, so a hook that marks a grant suspended is read
  the same way through both lists. The hook must return each grant held at the scope once, changed or not: one more or
  one fewer of a role and scope held there, or attributes nobody can read, is refused with `IAM_VALIDATION_FAILED`, so
  a hook 6.0.0 ran may now be refused: it should map the list it was handed, one grant for one. A grant it adds of a
  role and scope not held there merges no role, so it is not in `subject.grants`. All of a role and scope it leaves out,
  while it keeps the role, are still merged, so they are listed as given. An app that kept a field of its own named
  `grants` on the subject should move it into `subject.attributes`. Hooks now see the extra field on the subject they
  are handed.
  
  **What `afterEvaluate` writes to a grant it is handed reaches no later check.** 6.0.0 does not have this; it came with
  the change in this release that keeps the grants `beforeEvaluate` leaves out. When the hook returned a subject without
  `scopedRoles`, the engine kept the grants it had handed over, and the hooks after it were handed the engine's own
  cached rows. A hook that cleared a flag on one cleared it for every later check of that person until the cache entry
  ended. They now get a copy. Nothing changes for an app.
  
  **The role permissions a check holds share the pattern budget of the check.** This is a security weakness that 6.0.0
  has. Each role is held to the step limit of one `matches` pattern when it is saved, but a check ran the patterns of
  every role permission it held, so a subject holding two roles each just under the limit cost twice what one check may
  spend, and the policies after them were charged as if the roles cost nothing. Now the compiled table and the
  interpreter both count the patterns of the role permissions the request holds, for its action and resource, of the
  roles the subject holds, at a scope where they hold, each once however many held roles pass it on, before the policies.
  Past the budget, every held role permission whose conditions hold a pattern abstains, which can only lose access, and
  `onPolicyError` is told once with `IAM_POLICY_COMPILE_FAILED` for `__rbac__`. A grant without a pattern still allows.
  `explain()` leaves those permissions out too, each with the refusal as its `conditionError`, where it showed them
  matching. A permission charged once also runs once a check: the interpreter ran an inherited permission's patterns
  once for each held role that passes it on, and the table ran a conditions object two permissions share once for each.
  Only roles whose patterns come near the limit together see a change; an app that sees the error should give such a
  permission a narrower pattern.

### Patch Changes

- 27e7055: **A file store sees another process's writes, and a write never undoes one.** This is a security weakness that 6.0.0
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
  A 6.0.0 process still writes its old copy back, which undoes a ban or a revoke a 6.1.0 process wrote, so stop every
  6.0.0 process that uses the file before the first 6.1.0 process writes to it.
  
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
- b7080fd: **A Postgres grant window reads as the instant it holds, whatever the DateStyle.** This is a security weakness that
  6.0.0 has. The Drizzle pg schema handed the `timestamptz` text node-postgres and postgres.js return to `new Date`.
  Under `DateStyle` German, or SQL with DMY, that swapped the day and the month, it read `CST` in a China or Taiwan zone
  as US Central, and it read a year from 1 to 99 as another year. A grant that had ended read as live. The schema now
  reads each field by hand. ISO text reads in every zone, and German and Postgres text when the zone is UTC, GMT or an
  offset. SQL text, which prints two days the same way, and any other zone abbreviation throw
  `IAM_DRIZZLE_TIMESTAMP_UNREADABLE`, so the read fails and the check is denied. If your database or role sets another
  `DateStyle`, set it to ISO, or every check of a grant with a window is denied. On bun-sql, which hands over a `Date`
  and the infinities as numbers, a grant that never ends no longer reads as ended.
  
  **An ending Drizzle grant is no longer cached past its end.** This is a security weakness that 6.0.0 has.
  `getSubjectRoles`, `getSubjectScopedRoles` and `getSubjectGrantBoundary` read the clock after their query, so a grant
  that ended while the rows came back was cached for a full `cacheTTL`. They now read the clock first. An adapter of
  your own should do the same.
  
  **A Drizzle re-assign that asks for another window or other attributes is refused.** This is a security weakness
  that 6.0.0 has. `assignRole` and `assignRoleMany` skipped the insert when the grant was held, dropped the new
  `startsAt`, `expiresAt` and `attributes`, and reported success. A grant cut short kept granting. Now such a call
  throws `IAM_ASSIGN_GRANT_HELD` with the fields in `meta.fields` and writes nothing. An exact repeat is still a no-op.
  To change a window, revoke the grant and assign it again, in one transaction where the driver holds one. Each call
  costs one more read, after the insert.
  
  **A grant under another spelling of a stored subject is refused.** On a MySQL table not yet migrated to exact ids, or
  a Prisma column that folds case such as `citext`, a grant to `ALICE` while the rows of `alice` were stored landed
  under `ALICE`, which no read for `alice` takes. A ban granted that way did nothing, and the call reported success.
  `assignRole` on Prisma, and `assignRole` and `assignRoleMany` on Drizzle with MySQL, now throw
  `IAM_ENGINE_PARAM_INVALID` with `reason: 'collides'` before they write. A Drizzle batch that grants to `alice` and
  `ALICE` together is refused too: it reads the subject column's collation from `information_schema` once, and asks
  the database to compare the batch's ids. On Prisma the engine wrote a batch row by row, so the rows before a refused one stayed. Prisma now has `assignRoleMany`, which `assignRoles` uses: it checks every row before its first write, writes the batch in one `$transaction`, and reads each subject again there, after the rows before it, so a batch to `alice` and `ALICE` is refused and writes nothing. `assignRoles` on Prisma now reports `changed` for each row. Prisma ends an interactive transaction after 5 seconds by default, so split a batch that takes longer. `mysql-exact-ids` says grants of another spelling are skipped on read; they
  are now refused on write as well. Each grant costs two more reads, of the subject's grants and of its attributes. The upgrade queries on the
  Drizzle and Prisma pages now also find a user whose only grant is a ban under another spelling.
  
  **A MySQL connection whose character set is not utf8mb4 is refused.** This is a security weakness that 6.0.0 has.
  mysql2 sends text in the connection's character set and reads JSON as UTF-8. With `charset: 'latin1'` a grant landed
  under another id, and a non-ASCII deny condition stopped applying. The Drizzle adapter now reads the three character
  set variables before its first statement, once per adapter and once per transaction client, and refuses every call
  with `IAM_DRIZZLE_CHARSET_UNSUPPORTED` unless all three are utf8mb4. Leave mysql2's `charset` unset, or set it to
  utf8mb4.
  
  **An import checks every row against the store before its first write.** This is a security weakness that 6.0.0 has.
  A role whose description was not text, a MySQL name or actor over 191 characters, a Postgres id or role scope over
  the index key limit, or JSON nested deeper than MySQL keeps, failed at its own write, after the rows before it had
  landed. In replace mode that could leave a stored deny deleted. Adapters gain an optional `assertWritableRow`, which
  the import awaits for every row with its actor, and it now awaits an async `assertWritableId` too. Drizzle and Prisma
  implement both. A Postgres `text` id is no longer quite free of a length limit: an id or scope over 2,692 bytes of
  UTF-8 is refused. A refused row is named by its place, such as `policies[37].name`, so `IAM_ENGINE_PARAM_INVALID`
  names `roles[3].id` where it named `id`. Every save refuses a role or policy `description` that is not text.
  
  **An import refuses ids the store keeps as one before it writes.** A save on Drizzle with MySQL, and on Prisma, refuses an
  id while another spelling of it is stored. So an import that brought `p1` and `P1`, or `EDITOR` where `editor` was
  stored, stopped at that save with the rows before it written, and in replace mode after its first deletes. Adapters
  gain an optional `idsKeptAsOne`, which the import asks before its first write, and it refuses with
  `IAM_ENGINE_PARAM_INVALID`, `reason: 'collides'`, `name` the row and `with` the other row's place or `'stored'`. Drizzle
  on MySQL asks the database for both cases, under the column's collation, in two statements a kind. Prisma asks only
  for a stored row, one `findUnique` an id, so two ids of one snapshot that fold together still stop the import at the
  second save; run such an import in `withTransaction`. Drizzle on Postgres and SQLite, and the other adapters, compare
  ids exactly and do not ask. In replace mode a stored row of another spelling is refused even when the import would
  delete it first: delete it, then import.
  
  **A batch grant with an unknown role writes nothing.** This is a security weakness that 6.0.0 has. On every adapter
  but Drizzle the engine writes `assignRoles` row by row, so a row whose role was not stored threw after the rows
  before it had landed. The engine now asks `getRole` once per role of the batch and refuses with `IAM_ROLE_NOT_FOUND`
  before it writes. Where the adapter stores no grant windows, a window is refused before any row too.
  
  **A replace import keeps the snapshot's policy order where order decides.** Under `policyCombine: 'first-applicable'`
  a save over a stored policy kept its place, so a promotion into a store that held the same policies in another order
  allowed what the snapshot denies. Such an import now deletes each policy that stands out of place and saves it again,
  which puts it in its place. Between the two the policy is missing, and the policies after it and the roles decide
  what it denied. So the move runs only in `withTransaction`; outside one the import throws
  `IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION` before any write, naming the first policy it would move. An import that
  keeps the stored order runs as before. A new option, `keepOrder: true`, asks for the snapshot's order under any
  combine, and refuses outside a transaction a snapshot the safe write order cannot keep, such as a new allow listed
  before a new deny. The memory, file, Redis and HTTP adapters have no transaction, so there import into an empty store.
  
  **A JSON number the store would keep as another is refused.** This is a security weakness that 6.0.0 has. MySQL's
  JSON columns and Prisma's query engine keep some numbers with 16 or 17 significant digits as a neighbour, so a stored
  deny could compare against another number. A save, a grant's `attributes` and `setSubjectAttributes` on Drizzle with
  MySQL, and the same on every Prisma provider, now refuse a number with more than 15 significant digits, or one that
  needs a power of ten past 10^22 either way, unless it is a whole number below 2^63. `setSubjectAttributes` checks the
  bag it writes back too, naming the stored key to correct. Store such a value as a whole number in a smaller unit, such
  as a score in basis points, or round it toward the side every deny on it still covers: rounded to the nearest 15
  digits, 0.9999999999999999 is 1, which gets past a deny on `score lt 1`. A value such as 1.5e-30 stays refused however
  it is rounded. Stored rows still read.
  
  **A row bun:sqlite wrote with half a surrogate pair can be revoked and deleted.** This is a security weakness that
  6.0.0 has. bun:sqlite wrote such a half as three bytes that are not UTF-8, which every SQLite driver reads back as
  three U+FFFD, so a revoke or a delete by the id the store lists matched nothing and reported success. On SQLite,
  `revokeRole`, `revokeRoles`, `deleteRole`, `deletePolicy` and a scope move by that id, or by the half itself, now reach the row, and
  `deleteRole` takes the `inherits` edges that name it. Where one id reaches two stored rows, the call is refused with
  `IAM_ENGINE_PARAM_INVALID` and `reason: 'collides'` before it writes. Such an id costs one more read. `revokeRoles`
  now reports `changed: true` for a grant it removed that the store kept as U+FFFD, so an audit log no longer misses it.
  The Drizzle page's SQLite query now finds those rows. On Prisma 6 a revoke, a delete or a move by half a pair throws
  before the database sees it; use the U+FFFD form there.
  
  **Docs.** The `withTransaction` examples now say that better-sqlite3 and `bun:sqlite` cannot hold an async
  transaction: `bun:sqlite` commits each write at once, and better-sqlite3 throws and runs the writes outside it. The
  MySQL upgrade notes say a revoke of a role a deny targets gives access, and rewrite ids of another spelling with a SQL
  `UPDATE`, not through `engine.admin`, which could remove the only ban. They also say to stop every 6.0.0 process that
  writes to the store before the checks run, since it can write such a row again. The Prisma method table says a
  `P2002` counts as success only when the exact grant is stored.
  
  **Check after you upgrade.** On Postgres, check that `DateStyle` is ISO. On MySQL, check that mysql2's `charset` is
  unset or utf8mb4. Look for numbers with more than 15 significant digits in your policies and attributes on MySQL and
  Prisma, and for a call that sets `assignRole` options on a grant already held. If you import under first-applicable
  into a store that may hold the policies in another order, run the import in `withTransaction`.
- 1a733c2: **React's `usePermissions` no longer shows one account's map to the next.** This is a security weakness that 6.0.0
  has. When `deps` changed, the first render for the new account still returned the old account's map with `loading`
  false, and a `refetch()` from a render that was never committed, such as a pending transition, loaded the other
  account's map onto the screen in use. Now a render whose `deps` differ from the ones the map was loaded for gets the
  empty map, `loading` true and no error, so every check denies until the new map arrives. `refetch()` runs the
  `fetchFn` of the latest committed render, stored before any layout effect or child effect runs. `ReactLike` takes
  `useInsertionEffect` and `useLayoutEffect` when present; a hand-built shim without them keeps working. If you call
  `refetch()` from a render you expect to be thrown away, it now loads for the committed render instead.
  
  **A client check on a map that never arrived, or on a segment that is not text, denies instead of throwing.**
  `createIamPermissionChecker(null)` threw, and a numeric record id or scope threw out of the render in React, Vue
  and the vanilla client. They now deny on every client: `can()` is false, `allowedActions()` is empty and
  `hasAnyOn()` is false. A UI that passes integer ids should pass them as strings. `iamBuildPermissionKey` still
  throws a `TypeError` for a segment that is not a string, as before.
  
  **Vue's `provideAccess` follows a ref, a getter or a reactive map.** This is a security weakness that 6.0.0 has.
  `provideAccess(props.permissions)`, the form the docs showed, copied the map once, so a component Vue reused for
  another subject kept answering from the first subject's map until it remounted. `provideAccess` now takes
  `() => props.permissions`, a ref or a reactive object and follows it, and the docs pass a getter. A plain map is
  still read once. Following a source needs `computed` in the object passed to `createIamVueAccess`; without it
  `provideAccess` throws the new `IAM_CLIENT_VUE_COMPUTED_MISSING`. On a followed source `update()` answers in full
  only until the source runs again. After that a key is granted only when both the update and the source grant it,
  until the next `update()`, so a grant made for one subject never reaches the next and a revoke holds through a
  server render. To grant on a followed source, change the source. The new type `IamVuePermissionSource` is what
  `provideAccess` takes.
  
  **The client docs say what a stale map does.** They said a stale map hides UI. It does not: a stale map keeps the
  values it was built with, so a revoked grant still shows its control until the map is refreshed. Only a missing key
  denies. The docs now say so and that the server decides every request. The Web Components gate sample showed its
  button until the element was defined, and for good if the module failed to load, and it read its attributes once.
  It now hides the element until it is defined and checks again when `action` or `resource` changes. Check any gate
  you copied from it.
  
  **`check()` no longer offers a `resourceAttributes.*` path.** This is a security weakness that 6.0.0 has. With a
  `resourceAttributes` map in a closed context, `check()`, `eq()` and the other context-wide helpers offered
  `resourceAttributes.post.status`, which no request carries, so a deny written on it never fired, and they refused
  `resource.attributes.status`. They now offer the map's keys under `resource.attributes`, merged with any declared
  `resource`. Code that wrote a `resourceAttributes.*` path or a `$resourceAttributes.*` reference no longer compiles.
  Write `resourceAttr('status', ...)` or `check('resource.attributes.status', ...)` instead.
  
  **The built types no longer pass an engine of either mode as a production engine.** This is a security weakness
  that 6.0.0 has. The published declaration files dropped the type of the engine's private config, so an engine whose
  mode follows `NODE_ENV` passed where an `IamEngine<A, R, Ro, S>` was expected, and a helper typed that way read
  `check()` as a boolean and got a decision object, which is always truthy, in development. `IamEngine` now declares
  its mode type parameter covariant, so that call fails to compile. Type such a helper with `AccessControl.Mode` as
  the fifth argument, as the server adapters do, or call `can()`, which is a boolean in both modes. `explain()` takes
  any engine not typed production, so a `NODE_ENV` engine may still call it, and it still throws in production mode.
  The built types now also accept an engine typed with fewer actions, resources or scopes where one with more is
  expected in the same mode, as the sources did. That changes only what compiles, not what the engine answers.
  
  **`attr()`, `resourceAttr()` and `env()` work with an interface attribute bag.** A subject, resource or environment
  bag declared as an `interface` typed every key of these helpers as `never`, so no call compiled. Interfaces now give
  the same keys and value types as type literals.
  
  **The `IamEngineTypes.IConfig` JSDoc example compiles.** It set `mode: 'development'` on a config typed with the
  default production mode. It now names `'development'`.
- 3400d3c: **A `$` reference that brings a list holding `null` is refused.** This is a security weakness that 6.0.0 has. A
  condition such as `resource.attributes.team in $subject.attributes.teams` compared the field with the list the
  reference brought. When that list held a `null`, as Postgres `array_agg` gives `{NULL}` over a join with no rows, `in`
  matched every request that lacks the field, so an allow let in people with no team at all. This affected you if a `$`
  reference in your policies can bring a list from your own data. Now such a condition throws
  `IAM_CONDITION_OPERAND_TYPE`, as a reference that brings nothing already did, and its policy denies if it holds a deny
  rule, and otherwise votes its default effect. A literal list in the policy keeps its `null`, which still matches a
  request that lacks the field.
  
  **A `$` prefix or suffix that brings empty text is refused.** This is a security weakness that 6.0.0 has. Every text
  starts and ends with `''`, so `starts_with $subject.attributes.homePrefix` matched every path for a user whose
  `homePrefix` column defaults to `''`. Now `starts_with` and `ends_with` throw `IAM_CONDITION_OPERAND_TYPE` for a
  reference that brings `''`. A literal `''` is still yours to write, and `eq` and `in` still compare a `''` a reference
  brings as the value it is. The `$` variables page now shows how to guard both sides against `''` with `neq ''`, since
  `exists` lets it through.
  
  **`before` and `after` read a date the same way on every server.** This is a security weakness that 6.0.0 has. They read
  text through `Date.parse`, which reads a date and time with no offset in the time zone of the server. So a deny on
  `embargoUntil after now` fired up to fourteen hours early or late by where it ran. `Date.parse` also reads text that is
  no date as one, `'1'` as 2001 and `'2027-02-30'` as 2 March, and a literal it could not read answered `false`, so a deny
  written with one never fired. `validatePolicy` took any text there.
  
  Now they read a finite number as epoch milliseconds, `YYYY-MM-DD` as midnight UTC, and a date and time with `Z` or an
  offset, such as `2026-07-04T10:00:00Z`, `2026-07-04T10:00:00+02:00` or `2026-07-04 10:00:00+02`, as Postgres writes a
  `timestamptz`. The day must be in the calendar and the time a time of day. Anything else throws
  `IAM_CONDITION_OPERAND_TYPE` on the field, in a `$` reference and as a literal, and `validatePolicy` and `savePolicy`
  refuse such a literal with `OPERAND_TYPE_MISMATCH`.
  
  6.0.0 reads a date and time with a `T` and an offset of hours alone, as `2026-07-04T10:00:00+02`, as no date, so in a
  rolling upgrade the same deny fires on a 6.1.0 node and not on a 6.0.0 one. Until every node runs 6.1.0, write such
  operands and stored values with `+hh:mm` or `Z`.
  
  **A `matches` pattern with an `(?i:` group that holds a `|` is refused.** This is a security weakness that 6.0.0 has. V8
  before 15.0, as on Node 24 and 25 and Cloudflare Workers, reads some branches of such a group with the case told apart.
  So a deny on `^(?i:admin|[a-z]+-ops)$` was skipped for `DEV-OPS` there and not on Bun, and `^(?i:x|[^A-Z])$` matched `q`,
  so an allow on it let more in. The guard and `validatePolicy` took both. Now they refuse it with
  `ERR_REGEX_CATASTROPHIC`, as they refuse every modifier group that names `i`, a group of one branch included; see the
  entry on such groups. The reason says to write both cases out, as `^[Aa][Dd][Mm][Ii][Nn]$`. At evaluation the condition
  is Indeterminate.
  
  **A condition with a key nothing reads is refused.** A condition was read by its `field`, `operator` and `value` alone,
  so a misspelled group beside them, such as `nnone`, was passed over with the restriction written in it. The validators
  already refused such a condition, so this concerns rows that skip them: a memory adapter seed, a custom adapter, or
  `loadPolicies`. Now it throws `IAM_CONDITION_GROUP_INVALID` with `reason: 'unknown-keys'`, in both modes.
  
  **A path that reads below text is refused.** `resource.attributes.meta.locked` read as missing when `meta` arrived as
  JSON text, a number or a boolean. The request chooses how it sends a record, so a deny on a field inside one never
  fired for a request that sent the record as text. Now such a path throws `IAM_VALIDATION_FAILED` with
  `kind: 'request'`, as a path that reads an inherited value already did, and the exported `resolve` throws the same way.
  A missing or `null` parent is still missing. Parse such a record before the check.
  
  **A policy with many `matches` patterns compiles each once.** The cache of compiled patterns holds 256. A check meets a
  policy's patterns in the same order every time, so with more distinct patterns than that, each one was pushed out just
  before a check met it again, and every check compiled and judged every one. At 1,000 rules a check took 63 ms, or 1.4 s
  with patterns built to be slow for the guard, and such a policy passes `validatePolicy`. Now each condition keeps its
  compiled pattern, or its refusal, for as long as its policy is loaded, and asks the cache again only when its pattern
  changes or `iamClearRegexCache()` runs. Nothing a request sends adds to it.
  
  **`iamGetCachedRegex` hands out a copy.** It returned the compiled `RegExp` that every check through the process-wide
  cache runs, so a caller could rewrite it with `compile()` and change what a deny on that pattern tests. It now returns a
  new `RegExp` with the same source and flags on each call.
  
  **The report on a path that never resolves tells the whole story.** The engine's report, and the `UNRESOLVABLE_FIELD`
  warning, said such a condition is never true with `eq` or `in`. With a `null` in the operand it is true for every
  request, so an allow written that way lets everyone in. Both now say so, and the warning names the operator.
  
  **A wrong operand is refused with what is wrong with it.** The message said "expects a number operand, got number" for
  `NaN`, and "a array" for a list. It now says "expects a finite number; the operand is NaN", and for a list the item and
  its index, as in "holds Infinity at index 1" or "has a hole at index 0". The `OPERAND_TYPE_MISMATCH` message of
  `validatePolicy` says the same, after `Operator "<op>" expects`.
  
  **A store written by 6.0.0 still loads.** Every adapter but memory reads a row through `parsePolicyRow` and
  `parseRoleRow`, and throws for a row they refuse, which denies every check for everyone. These two now read a row whose
  only errors are the two new refusals above: a `before` or `after` literal that is text, and a modifier group that names
  `i`. The evaluator refuses that condition on its own, so the policy denies where it would have used it. `savePolicy`,
  `saveRole` and `import` still refuse such a row, and so does `engine.preload({ validator: true })`.
  
  **Check before you upgrade.** Look for `before` and `after` operands, fields and `$` references that hold a date and time
  with no offset, and add `Z` or the offset they mean. Look for `(?i`, `(?is` and `(?-i` in a `matches` pattern and write
  both cases out. Look for a nested path whose parent may arrive as JSON text, and parse it before the check. To find the
  rows, run 6.1.0's `validatePolicy` and `validateRole`, as from a scratch install of 6.1.0, over what `listPolicies()`
  and `listRoles()` return; 6.0.0's pass every one of them. The validators read only what a policy writes out, so they
  miss a date with no offset in subject or resource attributes, in the environment, or brought by a field or a `$`
  reference. Search those yourself: the attribute rows, as the `data` column of `iam_subject_attrs` and the attributes of
  each grant, and the fields of your own records that rules read. A condition that now throws makes its policy deny if it
  holds a deny rule, so a rule that used to let a request through may now refuse it.
  
  **What the checks cost.** A check takes about 6 nanoseconds more for each condition it meets. A refused check of three
  conditions in `bun run bench role-count` took 678 against 660 nanoseconds, and an allowed one costs what it did. A
  check with no conditions costs what it did. A date in `before` or `after` reads faster than through `Date.parse`. A
  policy of 1,000 rules with distinct `matches` patterns took 33 ms a check here, and takes 0.18 ms now.
  
  **The docs no longer say these.** An unreadable date in `before` or `after` answers `false`: it throws. A `Date`, a
  `Map` or a class instance resolves to `null`: a condition sees it as there, and every comparison on it throws. An empty
  `{}` or `[]` group throws: it means no conditions. The conditions page also says now that `in` and `nin` read a list
  that arrives as text as one value, so split it first or write the deny with `contains`.
- e97fad4: **The course's chapter 6 server checks the path in any case, and checks archive on every route that sets a status.**
  The Express middleware compared the path's `documents` segment as written. Express routes `/DOCUMENTS` to the same
  handler, so a member of one team read another team's document by changing the case, and a path it did not know was
  checked as the team. It now compares the segment in lower case and refuses an unknown one. The create and update
  handlers set the status from the body without the `archive` check, so a member who may only update archived a
  document by sending `{ "status": "archived" }`. A status that was not text, such as `7`, was stored and then denied
  every read of the document, and a body that was not JSON answered 500. The samples now check `archive` whenever
  the status changes, refuse a status that is not one of the known values with 400 before any check, and answer 400 to a
  body that is not JSON. If you built on chapter 6, take the new middleware and handlers.
  
  **The layering samples no longer grant pairs no role grants.** A policy with a catch-all allow votes allow on every
  pair it covers, and the role policy abstains where no role grants one. The cross-policy page's samples let a subject
  read billing and delete a team with no role that grants either. The business-hours samples on the targets, layered
  example and cross-policy pages allowed a write in a check with no hour. The samples now cover only the pairs they
  mean, allow inside the hours, and so deny a check with no hour. The nesting page's in-hours rule now ends at 17:00,
  where it allowed every hour from 9. The combining algorithms and building pages narrow their star rules the same way,
  so they abstain where they mean nothing. They used to deny an editor's create, and the break-glass rule let a
  commander delete a post.
  
  **Other samples now do what their text says.**
  
  - The course's chapter 3 suspension rule sat in a policy that never sees a create or an archive, so a suspended user
    could still do both. It now sits in the lifecycle policy.
  - The clearance sample on the dollar variables page denied only a clearance below the level, so a subject with no
    clearance read classified documents. It now denies unless the clearance reaches the level.
  - The adapter migration recipe replayed grants from reads that return only the grants active now, with no window.
    From Drizzle, a grant lost the attributes a deny read, one that should end became permanent, and one not yet started
    was lost. The recipe now reads Drizzle grants from `iam_assignments` and replays each with its window and
    attributes, and says the other adapters refuse both.
  - The skill's weekend policy denied every write on every day. It now allows writes on weekdays only, so it denies the
    weekend and a check with no day.
  - The conditions page said to convert database numbers with `Number()`, which makes a `NULL` into `0` and rounds a
    `bigint` past 2^53. It now shows a conversion that keeps `NULL` as missing and refuses such a number. The course and
    the changelog say the same.
  - The validation mixing sample saved a policy other than the one it validated. It now saves that one and refuses a
    field no request can fill.
  - The Express nested route under `iamGuard` now type-checks.
  
  **Reference fixes.** The scoped roles page calls a scope from the path a claim. The core schema reference says
  `'__rbac__'` is refused as a policy id and that a stored row with it denies every check. The 6.0.0 changelog now says an
  `undefined` in a role list denies in both modes. The explain page says `validatePolicy` checks the root of a field, not
  the names below it. The typed config pages say a typo in a deny's action or resource allows the request, and how to
  catch it. The reference index counts 25 validation codes, and the course index lists all that chapter 8 teaches.
  
  **Check after you upgrade.** No code changes. If you copied the chapter 6 server, the layering or star-rule samples,
  the clearance sample or the skill's weekend policy, compare your copy with the new one. If you moved grants between
  adapters with the old recipe, compare the grants' windows and attributes with the old store.
- 9a34142: **The Fastify hook on the generic server page checks the route Fastify matched.** The hook built the resource from
  the raw URL. It cut that URL only at `?`, so an absolute-form target, a `#` or a `;` let the client pick the type and
  id. It cut the path below the prefix of the plugin that held the route, so a plugin per resource lost its type and
  id. An empty prefix parameter, as in `/orgs//admin/1`, cut one segment too many, and with `caseSensitive: false` the
  type was checked in the case the client sent. The sample now reads the type and id from the route Fastify matched.
  No code changes. If you copied that hook, replace it with the new one.
  
  **The impersonation and admin samples no longer let support staff act as an admin.** The auth bridge page asked
  whether an operator may impersonate a user with no attributes, so no policy could tell an admin target from any
  other. The admin router samples on the Express, Nest and Next pages checked only the session's role, which under
  impersonation is the target's. Support acting as an admin could call the admin routes and grant themselves admin.
  The impersonation sample now passes the roles the target holds, and a policy refuses targets that hold an admin
  role. It loads the target before the start check and checks the stored id, not the spelling sent, and it asks again on
  every request while the session acts, since a grant that starts later, or a target promoted to admin, comes after the
  start check. Every admin `authorize` sample refuses an acting session. If you copied these samples, check both places.
  
  **A row looked up inside a claimed scope must have that org exactly.** The server pages, `SECURITY.md` and the
  production guide said to look a row up inside the org the request names and answer 404 when it is not there. A
  column that ignores case, such as `COLLATE NOCASE`, `citext` or a MySQL `_ci` collation, or a Postgres `uuid` column,
  finds the row of `acme` for `ACME`. The engine compares the scope as written, so a ban held in `acme` did not apply.
  The samples now compare the row's own org with the scope exactly and answer 404 when they differ. The auth bridge
  handler runs its check in the post's own org. The scope sourcing note in this release needs the same addition: load
  the record inside the org the check ran in, then check that its own org equals that scope exactly.
  
  **A negated condition is true when a guard passes no attributes.** The server pages and the comments of the guards
  said a rule on `resource.attributes` cannot fire when the guard is not given the record. A negated operator (`neq`,
  `nin`, `not_contains`, `not_exists`) is true on a missing field, so it does fire. The four-eyes sample on the dollar
  variables page let an owner approve their own post behind an Express guard. It now checks the field with `exists`
  first, and the docs say a negated condition needs that. The same goes for `scope` and `resource.id`. If you have an
  allow with a negated condition behind a guard, pair it with `exists`.
  
  **A gate in front of another server must read the path as that server does.** Behind the Hono proxy sample, an
  Express upstream served `/api/Admin/1` past a deny on `admin`, and a Fastify upstream served `/api/admin;x`. A Next
  rewrite to an outside server has the same gap. The pages now say to check again in the server behind, and show a
  `getResource` that refuses an upper-case letter or a `;`.
  
  **Several samples now do what their text says.**
  
  - The Hono admin token sample let everyone in when `ADMIN_TOKEN` was unset, and anyone with an empty header when it
    was empty. It now refuses to start without a token of at least 32 characters.
  - An overriding Nest handler that repeats its route decorator runs unchecked unless it has its own `@IamAuthorize`.
    The page and the server reference said the inherited one decides it.
  - The Nest guard options sample read only `postId` behind one global guard, so every `/posts/:id` route was checked
    with no id. It now falls back to `id`. The Nest admin exception filter now keeps the status of an `HttpException`.
  - The server reference's Next billing rule fixed the action to `read` for every method and the scope to one value
    for every org. It now leaves the action to the method and reads the org from the path.
  - The client SSR pages wrote the permission map into a script tag with `JSON.stringify`. A key holding `</script>`
    ran script in another user's page. The pages now escape `<`, `>`, `&`, U+2028 and U+2029 first.
  - The cookbook's suspension recipe denied only create, update and delete, so a suspended admin could still export,
    approve and manage. It now denies every action. Its shadow route answers 401 before it reads the session.
  - The business-hours samples read the hour where the server runs, or in UTC. They now read it in the business's
    zone, and the docs say the engine knows no time zone.
  - The production guide's hook set wrote the whole request to the audit log and Sentry, including the subject's
    stored attributes and the IP address. It now sends ids only.
  - The metrics page's Prometheus sample added a label set per requested path behind a gate that takes the type from
    the path. It now labels only the declared actions and resources.
  - In the reference pages, worked example A's ways out removed the tenant guard, the `setInvalidator` sample read
    `IAM_INVALIDATOR_SECRET` instead of `IAM_INVALIDATE_SECRET`, and the compliance sample lacked
    `assertWritableGrant`. The duck-iam skill's samples are up to date with 6.1.0.
  
  None of these change the package's code. The JSDoc of the guards, `IPermissionCheck` and `IHooks` changed, and their
  API pages were regenerated. If you copied one of these samples, compare it with the page.
- 998c833: **A deny on an inherited role applies wherever a permission it passes on answers.** This is a security weakness that
  6.0.0 has. A role held through `inherits` was held at its own declared scope, else at the grant's. But `rolesToPolicy`
  gives each role the permissions of the roles below it, so those permissions also answer at every scope a role above it
  is held at. There a deny that targets the inherited role missed, and every path agreed on the allow: through a middle
  role that declares a scope, through a permission scoped `'*'`, and through one granted at a scope of its own. The
  diamond on the scoped roles page had the same hole. Now the inherited role, and each role between, is held wherever a
  permission it passes on answers. In hierarchical mode a permission scoped below a scope where a role above is held holds
  it at the permission's scope, or at the scope above under `scopeCombine: 'override'`. A grant stored at `'*'` is the
  scope `'*'` alone, and in a cycle of `inherits` the roles between are held where the roles above pass the permissions
  on. No grant is lost. A policy or condition that selects on an inherited role now sees it in more places. A role that
  declares its own scope is held there alone, but a deny aimed at the role granted, or at a role between it and that
  role, counts there too; see the entry on such a deny below.
  
  **`can()` and `authorize()` lay a subject's roles out alike.** `can()` put each role's inherited roles right after it,
  and `authorize()` keeps the roles given in their places and adds what they inherit after them. A condition that reads a
  role or a grant by its place, as `subject.roles.1`, answered one way in each. Both now use the `authorize()` layout.
  
  **The roles a check evaluates are closed over `inherits` after `beforeEvaluate`, against the rows it reads.** This is a
  security weakness that 6.0.0 has. The roles were closed before the hook ran, against the rows read then. So an
  `inherits` edge removed while the hook ran, or while the rows loaded, still granted. A role the hook pushed got the
  permissions of the roles it inherits, but not the denies aimed at them. And a hook that set the scope, as from the
  host, was evaluated with the scoped roles of the scope the call named. Now the roles are closed once more after the
  last read, from what the subject held before the engine closed it. A role the hook adds gets what it inherits, and the
  scoped roles are merged at the scope the hook returns. The scope is read once for the merge and the evaluation, so a
  getter that answers another each time cannot split them.
  
  What the hook writes is read as written, and what it leaves out takes nothing away. A `scope`, an `environment`, or
  the `attributes` or `scopedRoles` of a subject with the id it was handed, that it leaves out is the one it was handed;
  see the entry on what `beforeEvaluate` leaves out below. A role it takes out of `subject.roles` stays out, unless a role
  still held inherits it, and a check where only a scoped grant it left in place holds that role is refused. A
  `subject.scopedRoles` it leaves out keeps the grants given, so a scoped ban still applies to a subject the hook builds
  again. A list it returns drops the grants it leaves out, unless their role is still in `subject.roles` at the scope
  where it was merged. A `subject.scopedRoles` that is no
  list is refused. A subject it returns with another id keeps none of the roles the engine added for the one it was
  handed, unless the hook made it a new list of roles, and the scoped roles it holds are merged.
  
  **`beforeEvaluate` gets a copy of the request.** This is a security weakness that 6.0.0 has. In `authorize()` the hook
  got the caller's own subject, so a role a break-glass hook pushed stayed on it for every later check. What a hook wrote
  to the environment or to the resource stayed too, also from one check of a `permissions()` batch to the next. Now the
  hook gets a copy of the subject, the environment and the resource, and of the lists and objects they hold, made at the
  call. Every hook that is handed the request gets such a copy, and with none wired a check still copies what decides it
  one level deep; see the entries on the copy below. Objects of a class are kept as they are. A value nested more than
  1,024 levels deep cannot be copied, and with such a hook wired its check is denied with `IAM_VALIDATION_FAILED`. A
  check of `permissions()` that fails is reported with an empty environment when it cannot be copied, so its report
  cannot throw.
  
  **`explain()` shows the roles the decision used.** Its trace listed the roles from before `beforeEvaluate`, so a role
  the hook added was evaluated but not shown. `subject.roles` and `scopedRolesApplied` now come from after the hook,
  closed over `inherits`.
  
  **A `permissions()` key that two checks share is `true` only when both are allowed.** This is a security weakness that
  6.0.0 has. The key leaves out a check's attributes, so two checks that differ only in them shared one key, and the last
  one won. A denied check followed by an allowed one answered `true`. Now the key holds `true` only when every check
  behind it is allowed.
  
  **A role nothing defines is reported on a subject handed to `authorize()` too.** Such a role confers nothing it
  inherits, so a deny aimed at one of those is lost. `onPolicyError`, or the console with no such hook, heard of it for a
  subject the engine loads, not for one handed to `authorize()`. Now it does, for its roles and its scoped roles. The ids
  come from the caller, so the engine remembers at most 1,024 ids it reported, and past that reports each again when seen.
  
  **The admin refuses a scoped grant on an adapter that cannot read one back.** This is a security weakness that 6.0.0
  has. An adapter with no `getSubjectScopedRoles` never shows a check a scoped grant. The skeleton in
  `adapters-runtime.md` stored a scope and had no such method, so a scoped suspension written through it never applied.
  Now `assignRole`, `assignRoles`, `updateAssignmentScope` and `moveRoleScopes` refuse a grant in a scope there with
  `IAM_ASSIGN_OPTIONS_UNSUPPORTED`, before any row is written. The skeleton reads its scoped grants back.
  
  **An adapter answer of the wrong shape is refused.** This is a security weakness that 6.0.0 has. Subject attributes
  that were `null`, text, a list, a number or a `Map` read as no attributes. A scoped-role answer of `null`, or rows with
  no scope, read as no scoped roles. Either way a deny that reads what went missing stopped applying, and the subject was
  cached so. Now the engine refuses such an answer with `IAM_VALIDATION_FAILED` before it caches the subject, and its
  checks deny. `listPolicies()` or `listRoles()` answering something that is not a list is refused too, where it read as
  an empty store. A list holding rows the load refuses is no longer cached, so a store that answers right again is read
  at once, and no check is closed over a list that was refused. A row that only the evaluation refuses, for an algorithm,
  effect, operator, group key or pattern it does not know, is still cached with its list, and its checks deny until
  `cacheTTL` ends or `engine.cache.invalidate()` runs, also once the store answers right. A scoped grant made of a class
  is held as it was checked. `core-schema.md` now says that a scoped-role entry handed to `authorize()` with no scope is
  held nowhere.
  
  **Development mode freezes a copy of a role's conditions.** It deep-froze the condition objects a custom adapter
  returned, so an adapter that keeps its rows could no longer edit them. Now each rule holds a copy.
  
  **A scope declared as `''` covers `''` alone in hierarchical mode.** A permission or role declared at `''` covered every
  request scope that starts with a dot, such as `.x`. Only a memory seed or a custom adapter that skips `parseRoleRow`
  can hold such a row.
  
  **The roles pages say where another role narrows access.** They said another role can only grant more, and that with
  roles alone `override` never grants what `union` would not. A role whose own condition reads `subject.roles` breaks
  both, and the pages now say so.
- 8f18920: **A write ends every cached answer it may change, whatever spelling of the id it was given.** This is a security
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
- 98e8632: **A `.when()` callback that returns a `When` of another copy of the package keeps its conditions.** This is a security
  weakness that 6.0.0 has. An app can load the ESM and the CJS build at once, or two versions, and each holds its own
  `When` class. A `.when()`, `whenAny()` or `grantWhen()` callback, or a nested `and`, `or` or `not`, that returned the
  other copy's `When` was taken for nothing returned, so the rule or role permission built with no conditions and
  granted everyone. Now every copy marks its `When` with a `Symbol.for` brand and reads a marked one through its own
  build methods. A callback that returns anything else, such as a built group, a rule builder, `null` or a `When` of a
  copy older than 6.1.0, throws `IAM_BUILDER_WHEN_CALLBACK_INVALID`. Returning nothing still means the builder passed in.
  
  **A nested condition callback cannot reach the builder it is nested in.** This is a security weakness that 6.0.0 has.
  `w.not(() => w.isOwner())` drops its argument and chains onto the outer builder, so it built "A and not A" and a deny
  written that way never fired. While a nested callback runs, every builder around it is now in use, and returning one or
  calling a method on one throws `IAM_BUILDER_WHEN_CALLBACK_INVALID` with reason `builder-in-use`. A shared group built
  elsewhere is still taken.
  
  **A scope or role id that starts with `$` is compared as text in the builder.** This is a security weakness that 6.0.0
  has. `forScope` with one scope, `When.scope` and `When.role` read such an id as a reference to the request, so a rule
  for the tenant named `$scope` held in every scope. They now write it the way `rolesToPolicy` does, so it is never
  resolved. Every other id is written as before.
  
  **The builder refuses a scope that is no text, and `resourceType('*')`.** `RoleBuilder.scope(undefined)` and
  `grantScoped(undefined, ...)` built a role held in every scope, and `forScope(null)` and `When.scope(null)` built
  `scope eq null`, which holds for every request that names no scope. `When.resourceType('*')` matched only a resource
  whose type is the text `*`, so a deny written with it never fired. These now throw `IAM_BUILDER_ARGUMENT_INVALID`, with
  reason `not-text` or `wildcard`, and with declared resources `resourceType('*')` no longer compiles. `grant()` with no
  scope still means global. To mean any type, leave the `resourceType` condition out.
  
  **The rule builder refuses a rule whose conditions hold for everyone.** `RuleBuilder.build()` refuses a rule that
  configured nothing, since its defaults allow everything on everything. A `when()` whose group held only empty nested
  groups, as `w.and(a => a)` from a claims list that came out empty, or only a condition such as `nin []` that holds for
  every request, passed that refusal and built allow `*` on `*`. Now `when()` and `whenAny()` count only a group that does
  not hold for every request. An empty `any`, or `in []`, still counts, since it holds for no one.
  
  **Only the boolean `true` opts in to `defaultEffect: 'allow'`.** This is a security weakness that 6.0.0 has. The engine
  and the public evaluators took any truthy `allowFailOpen`, so the text `'false'` from an env var turned on the widest
  allow. `explainEvaluation` took no opt-in at all. Now the engine's constructor, `iamEvaluate`, `iamEvaluatePolicy`,
  `iamEvaluatePolicyFast` and `explainEvaluation` share one gate. An `allowFailOpen` that is no boolean, or a
  `defaultEffect` other than `'allow'` or `'deny'`, throws `IAM_ENGINE_INVALID_CONFIG`. If you call `explainEvaluation`
  with `'allow'`, pass `true` as its new last argument.
  
  **The public evaluators refuse what the engine refuses, and read the clock as it does.** This is a security weakness
  that 6.0.0 has. `iamEvaluate`, `iamEvaluatePolicy` and `iamEvaluatePolicyFast` evaluated the reserved refusal token, so a
  `'*'` grant allowed `GET /posts/../admin`, which `iamDefaultResource` maps to it. They took a policy holding half of a
  surrogate pair, which the engine refuses. And they gave a request no clock, so a deny on `environment.now after <date>`
  was skipped where the engine denied. Now they deny the token with the engine's own decision (`false` from
  `iamEvaluatePolicyFast`), refuse such a policy with `IAM_POLICY_COMPILE_FAILED`, and fill in `environment.now` when it
  is missing. `environment: { now: null }` now counts as no clock, in the engine too; it counted as a pinned clock, which
  skipped the same deny. `explainEvaluation` does all of this as well.
  
  **`iamEvaluatePolicyFast` answers from the rules the policy holds now.** This is a security weakness that 6.0.0 has. It
  cached a policy's rule index per rules array and rebuilt it only when the length or the algorithm changed, so a deny
  put in place of an allow by index, a splice that kept the length or a reorder went on allowing. Now the public wrappers
  drop the index when the array holds other rules than at the last call. `iamIndexPolicy` now returns a new index each
  call. Do not edit a rule object in place: give a new rule or a new rules array.
  
  **A table build takes time linear in a policy's `targets`, and a repeated name is filed once.** This is a security
  weakness that 6.0.0 has. Each pair of a rule was tested against the whole of `targets.actions` and `targets.resources`,
  so a policy with 20,000 entries took about 10 seconds to build and blocked the process on every rebuild, and the report
  of dead targets did the same. A rule that named one action or resource twice ran its conditions once per repeat, up to
  992 times a check. Now the table reads the targets as sets, files each distinct name once, and the report gives the
  same answers in about the length of each pattern.
  
  **A request whose attributes or environment is no object is refused.** A `resource.attributes`, `environment`,
  `subject.attributes` or subject that was a promise (an async loader not awaited), a `Map`, a `Set`, a list or text read
  as empty, so a deny on it was skipped. The request check now refuses it with `IAM_VALIDATION_FAILED`, and the engine
  denies the check and reports it to `onError`. An instance of a class is still an object, and `null` or a missing bag is
  none.
  
  **A policy whose `targets` hold an unknown key or a `null` list is Indeterminate.** Every evaluator read
  `targets: { role: ['admin'] }`, or `roles: null` from a custom adapter or a memory seed, as no targets, so the policy
  applied to everyone. Now such a policy votes deny if it carries a deny rule and grants nothing otherwise, and
  `onPolicyError` gets `IAM_EVALUATE_POLICY_TARGETS_UNREADABLE`. A stored one still loads, so one bad row does not fail
  every check, and `validatePolicy` already refuses both on the write path.
  
  **`iamEvaluatePolicyFast` skips a throwing role grant, as the other evaluators do.** On `rolesToPolicy` output a
  condition that met a request field of the wrong type threw from the fast path, while `iamEvaluate` and
  `iamEvaluatePolicy` skipped that one grant and answered from the rest. All three now skip it.
  
  **`asIamError` keeps an `IamError` of another copy of the package.** It rewrapped one under the fallback code, so an
  error handler answered 500 for an `IAM_ROLE_NOT_FOUND` or an `IAM_VALIDATION_FAILED` from the other build. It now keeps
  any `Error` named `IamError` whose code is one of the package's own.
  
  **`onPolicyError` names the role whose permission cannot be evaluated.** A throwing role permission was reported under
  `__rbac__` alone, so with many roles nobody could tell which to fix. When the error is an `IamError`, the hook now gets
  a copy with the same code, the role that lists the permission in `meta.roleId`, the permission in `meta.permission`,
  and the original on `cause`. The policy id is still `__rbac__`.
  
  **A decision from a policy that could not be evaluated names that policy.** In development `authorize()` returns it,
  and it named no policy, while `explain()` did. It now carries `policy`.
  
  **`onMetrics` no longer reports `failOpen` under `allow-overrides` when a rule gave the allow.** Such an allow decides
  whatever `defaultEffect` says, yet the table raised `failOpen` whenever another vote fell back to the default, and the
  interpreter did when that vote came first. Both now raise it only when no rule allowed. Under `'and'` nothing changes.
  If you alert on the fail-open rate with `allow-overrides`, expect it to drop.
- 8b65abd: **Nothing more is sent once the app has answered an Express request.** An extractor, a CSRF check, `authorize` or
  `getMutationActor` can answer the request itself, and so can a middleware in front of the gate, such as a request
  timeout. The Express gates then wrote their 401 anyway. Node throws on a second answer, and on Express 4 nothing
  catches that throw, so one such request stopped the process. A gate whose check allowed called `next()` too. Now the
  gates send no 401, run no `onDenied` and call no `next()` once `res.headersSent` is set, and they log it once.
  `onError` still runs, since it reports the error.
  
  **The admin routers run no write after `authorize` answered.** This is a security weakness that 6.0.0 has. An
  `authorize` that reused an Express `requireAdmin` answered 403 through `req.res` and returned the caller's id, and the
  router then ran the write, so a caller who was told no could still replace a policy. Every router, and Nest's admin
  operations and guard on Express, now refuse once the response went out, whatever `authorize` returned. Refuse by
  returning `false` from `authorize`, and answer the refusal in `onUnauthorized`.
  
  **An admin `authorize` must say who acts to let the caller in.** This is a security weakness that 6.0.0 has. Any
  truthy answer let the caller in, so text that carries a claim, such as `'false'` or `'denied'`, admitted a caller whom
  the claim refused. So did a role id, as `authorize: (req) => req.user.role` answers, a plain object such as
  `{ error: 'forbidden' }`, and an object of a class that holds no one, such as a `pg` query result with no rows, a `Map`
  or a `Set`. The rule is now an allowlist. The caller gets in only on `true`, on a plain object with an own `id`, `sub`
  or `userId` that names someone, or on an object that `getMutationActor` names someone in. When `getMutationActor` is
  set, it decides for every object, so it now runs at the gate on reads too. Text that reads as a claim, such as
  `'false'` or `'0'`, never names anyone. No row in the store takes part, so a role saved under an admin's id cannot lock
  that admin out.
  
  A bare string is now refused by default, a subject id included, since nothing in it shows it names someone. This
  changes what 6.0.0 documented: its samples returned `req.user.id`. Such an app now gets 401 on every admin route until
  it changes. Return `{ id: req.user.id }` instead, which names the caller in the audit event and on the write. Or set
  the new `allowStringActor: true` on the router, if `authorize` returns the subject id and never anything else. Without
  `getMutationActor`, a plain object is now named on the write by its `id`, `sub` or `userId`.
  
  After the upgrade, check your admin `authorize`. If it returns a string, return `{ id }` or set `allowStringActor`. If
  it returns a user entity of a class, such as an ORM row, or an object whose id sits in another field, set
  `getMutationActor` to pick the id, or return `{ id }`. A router of your own built on `iamRunAdminAuthz` or
  `iamIsNameableActor` reads neither option from the router: pass `{ allowStringActor: true }` or `getMutationActor` as
  the fourth argument of `iamRunAdminAuthz`, or the second of `iamIsNameableActor`, or return `{ id }`, or every admin
  request answers 401.
  
  **The Express middleware applies a deny on a literal id in any case.** This is a security weakness that 6.0.0 has.
  Express serves a literal route such as `/users/export` in any case, so `/users/EXPORT` ran it, but the check read the
  id `EXPORT`, and a deny on `export` did not apply. With the default `getResource`, an id that holds an upper-case
  letter is now checked as sent and again in lower case, and both must allow. Write a rule on a literal id in lower
  case: the middleware cannot see how the route spells it, so a rule on `Export` is missed. On a literal route, use
  `iamGuard`. An allow tied to one mixed-case id, such as `resource.id` equal to a Clerk user id, is now denied under the
  default middleware: supply `getResource` for those routes, or use `iamGuard`. Hono, Next and Nest are not affected,
  since they route by case or never read a literal segment as the id.
  
  **The Nest guard works when it is registered as it is.** This is a security weakness that 6.0.0 has. Nest keeps a
  guard only when it has a `name` or a `canActivate`, and drops any other without a word. The function
  `iamNestAccessGuard(engine)` returns had neither, so `APP_GUARD` with `useFactory` or `useValue`, and
  `app.useGlobalGuards`, registered nothing, and every `@IamAuthorize` route ran unchecked. The function now carries a
  `canActivate` that is itself, so each of those forms checks every route, and its type, `IamNest.AccessGuard`, is a
  Nest `CanActivate`. A first argument that is not an engine now throws `IAM_SERVER_OPTION_INVALID`, so a guard class
  that writes `canActivate = iamNestAccessGuard` without the call answers 500 instead of letting every request in.
  
  **A Next middleware rule that could match nothing is refused at setup.** This is a security weakness that 6.0.0 has.
  A string `pattern` in `createIamNextMiddleware` is a plain path prefix. One in Next's matcher syntax, such as
  `'/admin/:path*'`, one with a dynamic segment, such as `'/orgs/[orgId]'` or `'/user-:id'`, a glob such as
  `'/admin/*'`, or one without a leading `/` matched no request, and a request that matches no rule goes on to the page
  unchecked. Such a pattern now throws `IAM_SERVER_OPTION_INVALID` when the middleware is built, with `meta.detail`
  naming the rule and what to write instead. A pattern that ends in `/`, such as `'/admin/'`, now also matches `/admin`,
  which Next redirects `/admin/` to. The rule that matched `/admin` before
  still runs on it too, and both must allow. If your app fails to start after the upgrade,
  write the pattern as a prefix such as `'/admin'`, or as a RegExp. A literal `:` followed by a letter, as in
  `'/v1/things:batchGet'`, needs a RegExp too.
  
  **An admin write the store refuses as the caller's mistake answers its 4xx.** A grant of a role the store does not
  hold answered 500 on every admin router, and so did the scope `*` on a grant and every other `IamError` the error
  registry files under a 4xx. A 500 invites a retry that can never succeed. Such a write now answers the registry's
  status with `{ error, code }`, such as `404 { error: 'Not found', code: 'IAM_ROLE_NOT_FOUND' }`; on Nest the thrown
  error carries that `statusCode` and `code`. It skips `onError`, as a validation failure does, and the audit event
  still records it. A read keeps `onError` for every error. If you watched `onError` for these codes, read the audit
  event or the response instead.
  
  **The admin CSRF check works on Node 18.0 to 18.16.** It called `URL.canParse`, which Node has only from 18.17,
  though the package supports 18.0. There the check threw, and every browser request to an admin route that sent no
  `Sec-Fetch-Site` header was refused with 403, the app's own included. It now parses with `new URL` inside a `try`,
  and text that is no URL still fails the check.
  
  **Nest refuses an array as `@IamAuthorize` metadata through `onError`.** An array passed the metadata check as an
  object. `[]` was denied without reaching `onError`, and an array carrying `action` and `resource` fields was checked
  as that object. It is now refused through `onError`, as the docs said.
  
  **Nest refuses a second `@IamAuthorize` on one handler.** Two on one handler kept only the top one, and the other
  requirement was dropped without a word. The second now throws `IAM_SERVER_OPTION_INVALID` when the class is defined,
  so the app does not start. Keep one decorator, and check the other permission with `engine.can` in the handler.
  
  **Every `getScope` comment warns that a scope the request names is only a claim.** The release notes for the trust
  boundaries said they all did, but the Express and Hono middleware and the Nest guard kept a one-line comment. Your
  editor now shows the warning on those three too. No code changes.
  
  **Only `csrfCheck: false` turns the admin CSRF check off.** In plain JavaScript, `csrfCheck: ''`, `0` or `NaN` turned
  it off with no notice, and `true` refused every request. Now a function is the check, `false` turns it off, and
  leaving it out or passing `true` gives the default. Any other value throws `IAM_SERVER_OPTION_INVALID` when the
  router is built, so the app does not start with it. If your app fails to start after the upgrade, pass a function or
  `false`.
  
  **Next awaits route params that are any thenable.** `withIamAccess` and the admin handlers awaited `ctx.params` only
  when it was this realm's `Promise`. Params from another realm or a polyfill were read as the params themselves, so
  `withIamAccess` checked the request with no id, and a deny keyed on the id did not apply. No supported Next sends
  such params, so this is hardening. Any thenable is now awaited, and one that rejects reaches `onError`.
  
  **The Next admin `authorize` sees the target the handler acts on.** It got only the Request, before the route params
  were read. Next decodes the params, so `DELETE /subjects/%72oot/roles/platform-admin` acts on `root` while `req.url`
  still says `%72oot`, and a gate that read the target from the URL let it through. A gate that read `req.json()` also
  used the body up, and the write answered 400. `authorize` is now called as `authorize(req, { operation, params })`,
  with the decoded params as a frozen copy, and the handler reads the body from a copy taken before `authorize` runs.
  A one-argument `authorize` keeps working. If your gate checks the target, read it from `params`.
  
  **Every guard reads the id a wildcard route matched.** This is a security weakness that 6.0.0 has. On Express 4's
  `/files/*`, Express 5's `/files/*rest`, Hono's `/files/*` and `/files/:path{.+}`, a Next `[...path]`, and a Nest `*`
  mid-path such as `files/*/raw`, the guard read only `params.id`, so the check ran with no id and a deny on
  `secret.txt` never fired. When the route names no `:id`, the guards now read the one part of it that spans segments,
  wherever it sits and whatever it is called. Under Express's `mergeParams`, a parent's `:id` beside a child route's own
  wildcard is refused rather than read, since it is not the part the handler acts on. A route whose id the guard cannot read is refused through `onError`
  instead of being checked with no id: two wildcards, a wildcard with text attached such as `/files/report-*`, a RegExp
  route, a list of routes that read differently, or a Hono `*` that does not end the route. If such a route answers 500
  after the upgrade, name its wildcard `id` or pass `getResourceId`. An Express guard mounted with `app.use` on a path
  with parameters, such as `/orgs/:org`, is refused the same way, since the mount's template is not on the request:
  pass `getResourceId` there. A path past a guarded `/*` with an empty, `.` or
  `..` segment, such as a trailing slash, is refused the same way.
  
  **A server setup refuses an option key it does not read.** This is a weakness that 6.0.0 has. A misspelt key, such
  as `getAttributes` for `getResourceAttributes`, or one borrowed from the sister gate, was ignored, and the default it
  left in place could allow: with no attributes loaded, a deny that reads them never fired. TypeScript catches this
  only in an object literal written at the call. Every guard, middleware and admin router, and each Next middleware
  rule, now throws `IAM_SERVER_OPTION_INVALID` (`reason: 'unknown-option'`) when it is built, naming the key and the one
  it was likely meant as. Options that are not an object are refused too. `@IamAuthorize` still keeps keys of your own,
  but refuses a near miss of the four it reads, such as `actions` or `type`, which read as no action and let the method's
  own action apply. If your app fails to start after the upgrade, rename the key the error names.
  
  **`checkIamAccessWith` takes the `checkIamAccess` tail by name.** This is a weakness that 6.0.0 has. The
  `checkIamAccess` tail was four positional arguments, so attributes moved one place left landed in the environment, and
  a scope written in the id's place was taken as the id. Both compiled, and the deny they carried was lost. Past the id,
  call `checkIamAccessWith(engine, subjectId, action, resourceType, { resourceId, scope, environment, attributes })`.
  `checkIamAccess` with only an id stays as it is; its positional tail still works and is deprecated. A scope inside the
  environment no longer compiles, and every server integration refuses one at run time with `IAM_VALIDATION_FAILED`,
  since no grant and no rule on `scope` read it there. If a check starts to fail with that code, move the scope out of
  the environment and pass it as the scope.
- fcf6a6f: **An attribute write is refused when the store would not keep the bag as written.** This is a security weakness that
  6.0.0 has. `engine.admin.setAttributes` and every adapter's `setSubjectAttributes` stored a nested value. The file,
  Drizzle and Prisma adapters then read the whole bag as corrupt, and the next `setAttributes` merged onto an empty bag, so
  a deny attribute such as `suspended` was gone. `Infinity` came back as `null`, which turns off a deny on
  `lockedUntil gt now`. A key set to `undefined` was removed on the SQL, file and Redis adapters, kept its old value on
  HTTP, and was stored as `undefined` in memory. This affected you if a bag you write holds values from a request or from
  objects of your own.
  
  Now one check runs before every attribute write, in the engine and in each adapter. It refuses a bag that is not plain
  data, such as a class instance or a `Map`. It refuses a value no store keeps as it is: `undefined`, a `bigint`, a `Date`,
  a function, a list with a hole, or anything nested deeper than a flat record of scalars. It refuses `NaN`, `Infinity` and
  `-Infinity`, alone, in a list or in a record. The engine throws `IAM_ENGINE_ATTRIBUTES_PARAM_INVALID` and an adapter
  throws `IAM_ATTRIBUTES_INVALID`, with `reason` `'not-plain'`, `'not-storable'` or `'not-finite'`, and the `key`. Nothing
  is written. The same check runs on a grant's `attributes`, in `engine.admin.assignRole` and `assignRoleMany` and in the
  Drizzle adapter's own `assignRole` and `assignRoleMany`. The engine no longer raises `'too-deep'`: a nested value is
  `'not-storable'`.
  
  **An id, a scope or a request that a SQLite driver reads as other text is refused.** This is a security weakness that
  6.0.0 has. Node's `node:sqlite` reads a text column only up to its first U+0000. So a grant at `acme\u0000x`, a scope a
  user could choose such as an org slug, read back as a grant at `acme`, and every check honored it there. A revoke at
  `acme` missed it. `bun:sqlite` drops a U+FEFF or U+FFFE at the start of a text it binds. So a check for `\uFEFFbob` read
  the grants and attributes of `bob`, with no write at all. This affected you if you use the Drizzle adapter on one of
  these drivers and an id or a scope can come from a user. better-sqlite3 keeps such text, and Postgres refuses U+0000.
  
  Now the engine refuses text that holds U+0000 or starts with U+FEFF or U+FFFE wherever it refuses half of a surrogate
  pair. A check whose subject id, `scope` or `resource.id` holds such text is denied before the adapter is asked.
  `engine.admin` refuses it in a grant's subject id, role id and scope, the scope a move goes to, and the subject id of
  `setAttributes` and `getAttributes`. `savePolicy` and `saveRole` refuse it at the start of an id or a role's scope, as
  they already refused U+0000. The Drizzle adapter's own `assignRole` and `assignRoleMany` refuse it, and half of a
  surrogate pair too. Revokes, deletes and the scope a move starts from still take such text, so what 6.0.0 stored can be
  removed.
  
  A check refused for its subject id now reports `failure: 'input'` to `afterEvaluate`, `onDeny` and `onMetrics`, not
  `'resolution'`. That holds for half of a surrogate pair too, so an alert on resolution failures no longer fires for a
  caller who sends a bad id.
  
  **A subject with a stored grant that no request can name is denied on every path.** This is a security weakness that
  6.0.0 has. The memory, file and HTTP stores keep a grant whose role id or scope holds half of a surrogate pair, such as
  an emoji cut in half. A check with a hook refused such a subject, and one without a hook used the grant, so the same
  subject was allowed or denied by which path asked. Now loading the subject refuses it, on every path, with
  `IAM_VALIDATION_FAILED` and an issue that names the grant. Revoke the grant by its exact text and the subject is
  answered again. When the grant is of a role that a deny targets, such as a ban, grant that role at a well-formed scope,
  or under a well-formed id that every policy points at, first, since the revoke lifts the ban. The memory and file adapters' own `assignRole` still take such a scope.
  
  **A row nested too deep to copy is refused with a code.** On Node a copy of a row nested about 2,200 levels deep
  overflows the stack, and on Bun JSON does at about 40,000. A policy or role whose `metadata` was nested that deep, a few
  kB of JSON, made a save throw a bare `RangeError`, so a server's admin route answered 500, not 400. Now a save, an
  `import`, each adapter's own `savePolicy` and `saveRole`, and a memory adapter seed refuse it with
  `IAM_VALIDATION_FAILED` and the issue `LIMIT_EXCEEDED` at the value where the nesting starts, such as
  `rules[0].metadata`. Nothing is written. A row already stored is read as before.
  
  **A memory adapter seed nested too deep says so.** The seed's check for lost keys walks 64 steps into a row, about 30
  condition groups. A row nested deeper threw `IAM_VALIDATION_FAILED` with a message that blamed a getter. It now throws
  the issue `LIMIT_EXCEEDED` where the walk stopped. No check reads a group that deep, so such a row granted nothing.
  
  **Check after you upgrade.** An attribute write that passed before can now be refused. Set a key to `null` to blank it,
  and write a date as a number or a string. A bag the file, Redis, Drizzle or Prisma adapter reads as
  `IAM_ATTRIBUTES_CORRUPT` holds a nested value 6.0.0 stored, or a hand edit. If 6.0.0 wrote to it since, its deny
  attributes were lost: set them again. If not, it still holds them, and a write onto it is refused until it names every
  key the read refuses, which repairs the bag and keeps the keys that read. Find such bags before the app writes to them:
  read each subject's attributes and look for that code, as the Drizzle and Prisma pages show. A bag a JSON
  adapter stored holds `null` where `Infinity` was, so look at `null` in limits and dates such as `lockedUntil`.
  
  On SQLite, these find grants that hold U+0000, U+FEFF or U+FFFE. Read the hex, since `node:sqlite` gives back only the
  part before U+0000, and revoke each by its exact text. A grant `bun:sqlite` was asked to make at `\uFEFFacme` is stored
  at `acme`, so look for it in your audit log instead.
  
  ```sql
  SELECT hex(subject_id), hex(role_id), hex(scope) FROM iam_assignments
  WHERE instr(cast(subject_id || role_id || coalesce(scope, '') AS blob), x'00') > 0
     OR instr(cast(subject_id || role_id || coalesce(scope, '') AS blob), x'efbbbf') > 0
     OR instr(cast(subject_id || role_id || coalesce(scope, '') AS blob), x'efbfbe') > 0;
  ```
  
  If `onError` reports a subject refused for a grant that is not well-formed, revoke that grant by the text the issue
  names, after you grant what it held again in well-formed text when it is a ban.
- 3ca81c1: **The memory, file, HTTP and Redis adapters refuse an option they do not know.** This is a security weakness that 6.0.0
  has. A misspelt option was dropped without a word: a memory seed under `polices` or `attribute` never stored the deny
  policies or the bans, and a Redis tenant adapter given `prefix` for `keyPrefix` read and wrote the root's keys. Each
  option is now read by name, a getter of a class included, and an unknown one throws `IAM_ENGINE_INVALID_CONFIG` with
  the option as `field` and the nearest known one as `nearest`. A seed of `null` is refused too. An app must fix a
  misspelt option and drop any extra key it passes.
  
  **The memory adapter's seed refuses a record or a bag it would drop.** This is a security weakness that 6.0.0 has. An
  `assignments` or `attributes` record, or a bag inside it, that was a `Map`, a class or built with `Object.create` lost
  its entries with no error, so a seeded ban was gone, while `setSubjectAttributes` refused the same bag. The two records
  must now be plain objects, and each bag gets the check `setSubjectAttributes` runs, so a nested value or a function in a
  seeded bag throws `IAM_ATTRIBUTES_INVALID`. A test that seeds such a bag must seed a flat one, or stub
  `getSubjectAttributes`.
  
  **The HTTP adapter refuses headers it would drop or leak.** This is a security weakness that 6.0.0 has. It spread its
  `headers`, so a token in a `Headers` object, a `Map`, a getter or an inherited field was never sent and every check
  denied with nothing pointing at the headers. A value with a line break inside, such as a wrapped Basic value, was quoted
  whole by Node's fetch into the error, which reached `healthCheck().lastError` and `onError`. `headers`, and what a
  `headers` function returns, must now be a plain object of text whose names are HTTP tokens and whose values hold no line
  break, control character or character above U+00FF, or the adapter throws `IAM_HTTP_OPTION_INVALID` with `field`
  `headers` and sends nothing. Space and line breaks at either end are still taken off, as fetch does. A fetch error that
  quotes a header value is refused the same way, with the value taken out, and one the adapter cannot read all the way
  through is reported as a cleaned copy. An app that builds headers in a `Headers` object or a `Map` must pass a plain
  object.
  
  **An HTTP write has one deadline across all its tries.** This is a security weakness that 6.0.0 has. Each retry got a
  fresh `timeoutMs`, and a `headers` function that hung was not timed, so a grant the engine had already reported as timed
  out could reach the store after the caller's revoke, and the revoked grant stayed. A write now ends at `timeoutMs` from
  its start, the clock is checked again after `headers` returns and before each try, and the backoff ends when the caller
  stops waiting. With `timeoutMs: 0` a write is tried once; reads are retried as before. An app that relied on write
  retries must set a `timeoutMs` above zero.
  
  **The HTTP circuit breaker runs on a steady clock and a hung probe no longer holds it.** This is a weakness that 6.0.0
  has. The cooldown ran on the wall clock, so a clock stepped back kept the breaker open and every check denied. With
  `timeoutMs: 0` a half-open probe that never answered held the breaker, and every check was refused as half-open busy. A
  probe still running after one cooldown now counts as failed, and its late answer is ignored. Nothing to change.
  
  **The HTTP adapter takes an answer of exactly 4 MiB and an `allowedHosts` entry with the default port.** This is a
  weakness that 6.0.0 has. An answer of exactly 4 MiB was refused, though the docs say only one over 4 MiB is, and an entry
  such as `host:443` never matched, so construction refused its own host. Nothing to change.
  
  **The HTTP adapter measures a revoke URL as fetch sends it and echoes no dotted id.** This is a weakness that 6.0.0 does
  not have. The 8 KiB guard counted an apostrophe or a CJK character in a scope by its length before encoding, so a grant
  it accepted could need a revoke URL of about 10 KiB that a default nginx refuses. An all-dots id is now refused with its
  `length` in the error, not the id itself; this part 6.0.0 has. A grant over the limit is refused when it is made.
  
  **A file store saved with a byte-order mark is read.** This is a weakness that 6.0.0 has. A store saved by an editor
  that adds a BOM was refused as `IAM_FILE_STORE_CORRUPT`, so every check denied, with a message about an invisible
  character. One leading BOM is now taken off, and a store that is still no JSON says a BOM or UTF-16 can be the cause.
  Nothing to change.
  
  **A stored row that gives a key twice is refused.** This is a security weakness that 6.0.0 has. In a hand-edited file
  store a second `"alice"` under `assignments` replaced the first without a report, so a grant appended below an old
  suspension lifted it, and the next write erased the lost entry from disk. A file store with a key given twice now throws
  `IAM_FILE_STORE_CORRUPT` (`reason: 'parse-failed'`, `got: 'duplicate key'`), and a Redis policy, role or attribute
  blob that does is read as unreadable. An app must remove the duplicate by hand.
  
  **A file store key the adapter does not keep is refused.** This is a security weakness that 6.0.0 has. An assignment
  entry with another key, such as `expiresAt` or a misspelt `Scope`, loaded as a grant at no scope that never ends, and the
  next write erased the key. Such an entry is now a corrupt row, and a top-level key the store does not hold throws
  `IAM_FILE_STORE_CORRUPT` (`got: 'unknown key'`). A store with a `$schema` key or notes of its own must drop them.
  
  **A partial attribute write onto a bag that does not read is refused.** This is a security weakness that 6.0.0 has. In
  the file and Redis adapters a write of any key onto a corrupt bag, such as a nested value 6.0.0 stored or a hand edit,
  merged onto `{}`, so keys such as `suspended` were dropped and a suspended user was let in. Such a write now throws,
  unless it names every key that does not read, which repairs the bag. A bag that is no object, gives a key twice or does
  not parse must be repaired by hand.
  
  **Redis merges attributes in one compare-and-set script.** This is a security weakness that 6.0.0 has.
  `setSubjectAttributes` read, merged and wrote in separate commands, so a suspension written meanwhile, even by a Lua
  script as redis.mdx advised, was overwritten. With `eval`, the merge now writes only if the blob is still the one it
  read, and tries again up to five times. Without `eval`, or when the server refuses it, the adapter reads again just
  before its write and warns once that the race is open until restart. Give the client `eval` and its Redis user `+eval`.
  
  **A Redis `keyPrefix` with `assignments:` in it is refused.** This is a security weakness that 6.0.0 has. An adapter at
  `iam:` sweeps `iam:assignments:*` when it deletes a role, so a tenant adapter at `iam:assignments:` lost its grants of a
  role with the same id to the root's `deleteRole`. Such a prefix now throws `IAM_ENGINE_INVALID_CONFIG` with `field`
  `keyPrefix`. A tenant named `assignments` needs another id or another prefix.
  
  **A file store that is gone after it was read is refused.** This is a security weakness that 6.0.0 does not have. A
  store replaced by `rm` then `cp` read as empty in the gap, so a policy list cached then held no deny policies beside the
  cached roles, and a suspended user was let in for a `cacheTTL`. Once the adapter has read the file, a missing file throws
  `IAM_FILE_READ_FAILED` with `code` `ENOENT` until it is back. A deploy must replace the store by a rename, never by
  removing it first.
  
  **The file adapter keeps its store's folder and links in place.** This is a security weakness that 6.0.0 has. The
  folder its first write made was 0777 under umask 0, so another local user could replace the store; it is now made 0700.
  A store path that was a link to a file became a plain file at the first write, so the next deploy of the linked file
  brought back every revoked grant; a write now goes through the link to its target. A `rootDir` not made yet under a
  linked folder, such as `/var` on macOS, refused every write until restart; it now resolves the nearest folder that is
  there. An app that needs the store's folder open to others must set its mode itself.
  
  **Two file adapters over one store spelled two ways share one state.** This is a security weakness that 6.0.0 does not
  have. Adapters in one process share a store's state, but by the path as written, so a link, a case-insensitive volume or
  `//` gave two states and two queues, and one's write could put back a grant the other revoked. They are now matched by
  the file's resolved path, found again until the file is there and at each write. A file store must still have one
  writing process.
  
  **The file store is indented only near its top.** This is a weakness that 6.0.0 has. On Bun a role or policy whose
  metadata was nested 30,000 levels deep was saved, and the indented JSON made the file 1.8 GB. Indentation now stops at
  depth 12; an ordinary store is written byte for byte as before. Nothing to change.
  
  **Copy and JSON errors from another realm are refused as rows, not thrown.** This is a weakness that 6.0.0 has in
  another form: it answered 500 for a too-deep row on every runtime. On the edge runtime the error came from another realm,
  so `instanceof RangeError` failed and the admin handlers answered 500, not the coded 400 of a refused row. Nothing to
  change.
  
  **SQL saves refuse whole numbers from 2^63 up to 1e21.** This is a weakness that 6.0.0 does not have. Such a number
  whose digits end in zeros, such as `1e20`, passed the check that MySQL's JSON column and Prisma's query engine keep a
  number as written, though they keep it as no 64-bit integer. A policy or role holding one is now refused. An app must
  store such a number as text.
  
  **An adapter `onPolicyError` whose promise rejects is logged.** This is a weakness that 6.0.0 has. A handler that
  returned a rejected promise, as an arrow that returns a pager client's promise does, left a rejection nobody handled,
  which ends the process on Node and Deno. The rejection is now logged with `console.error`. Nothing to change.
- 2a7aa92: **A batch that gives one subject more than one role is written whole, or refused.** This is a security weakness that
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
- 9e6cc71: **A Redis invalidator shared by the engines no longer goes deaf when one is let go of while its subscribe is on the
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
- 88b4d31: **`IamAccessClient.fromServer` refuses a redirect and a body that is no permission map.** 6.0.0 has this. fetch
  followed a redirect, so a signed-out session sent to the sign-in page got that page: its HTML threw a bare
  `SyntaxError`, and a JSON body that is no map, such as `{ user: null }`, gave a client that denied everything without
  a word. fromServer now asks fetch not to follow a redirect, unless the caller sets `redirect` itself, and answers a
  3xx, a browser's `opaqueredirect`, a body that does not parse and one that is not a JSON object of `true` and `false`
  values with `IAM_CLIENT_PERMISSIONS_FETCH_FAILED`, as it answers a non-2xx status. An app whose endpoint redirects on
  purpose must pass `redirect: 'follow'`.
  
  **The devtools Subjects panel saves only the attributes you changed.** This is a security weakness that 6.0.0 has. A
  save sent every key of the JSON box, which holds every key it loaded, so it wrote those back over what another writer
  stored since: a ban set after the load was lifted by a save meant to change the team, and with an HTTP adapter in
  development that is the real store. A save now sends only the keys whose value differs from what was loaded, and
  writes nothing when no key changed. No app change is needed.
  
  **Vue's `usePermissions` loading map is frozen.** 6.0.0 has this. One map was shown while each load ran and after a
  failed one, and a key written into it read as granted during every later load, the next user's included. It is frozen
  now, as React's is. No app change is needed; an app that wrote into it gets a `TypeError`.
  
  **A late Vue `update()` can be held to the subject it was fetched for.** Under a source `provideAccess` follows, an
  `update()` that landed after the source moved to another subject applied in full to that subject until the source ran
  again. 6.0.0 does not follow a source. The state now has `revision()`: read it when a fetch starts and hand it to
  `update(map, revision)`. A map from an earlier revision only narrows what the source grants, so its revokes hold and it
  grants nothing. An app that calls `update()` under a followed source should pass the revision.
  
  **The devtools flow log and trace tree render nothing under `NODE_ENV=production`.** This is a security weakness that
  6.0.0 has. They take a recorder or a result, and no engine, so they carried no devtools guard: server-rendered in
  production, the flow panel wrote every recorded subject id, action and resource id into the HTML. `IamFlowPanel`,
  `IamTraceTree` and their v2 forms now render nothing there. No app change is needed.
  
  **React's map outside an `AccessProvider` is frozen.** 6.0.0 has this. Every render outside a provider, each server
  request's included, reads the context's one default value, and its map was a plain object, so a key written into it
  in one request read as granted in every later one, by whatever reads the map itself, as `createIamPermissionChecker`
  does. It is the frozen empty map now. No app change is needed.
  
  **A scope shared by a batch of permission keys is escaped once.** 6.0.0 has this cost. `permissions()` builds a key for
  each check, and a scope holding a `:` or a `\` was escaped again for every one, a copy as long as the scope each time.
  The key builder now keeps the last scope it had to escape. No app change is needed.
- 8d78da8: **The adapter compliance suite checks grant windows and attributes on every grant path.** This is a security weakness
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
- 54c74f7: **A `matches` pattern with any modifier group that names `i` is refused.** This is a security weakness that 6.0.0 has.
  Runtimes do not agree on such a group. Deno, and Node 25 once it has compiled about 17,000 patterns, read even a group
  of one branch, such as `^(?i:admin)$`, with the case told apart, so a deny on it was skipped for `ADMIN` there and not
  elsewhere. Past ASCII each runtime folds case by its own Unicode tables: Bun 1.4 lacks five letter pairs of Unicode 16,
  so a deny on `(?i:[\u0180-\u024f])` skipped some letters on Bun only. One group per branch is misread the same way.
  Now the guard and `validatePolicy`
  refuse every `(?i:`, `(?is:` or `(?-i:` group with `ERR_REGEX_CATASTROPHIC`, and the reason says to write both cases
  out, as `^[Aa][Dd][Mm][Ii][Nn]$`. A stored row that holds one is still read, and the condition is Indeterminate, so a
  deny on it denies every request it targets and an allow on it grants nothing. Search your `matches` patterns for
  `(?i`, `(?is` and `(?-i` and write the cases out.
  
  **The reason given for a `^` after a part now names a rewrite that means the same.** This is a weakness that 6.0.0
  has. The guard refuses a pattern such as `a?^b`, and its reason said to write the `^` first. That gives `^a?b`, which
  also matches `ab`, so an allow pattern rewritten as told let in more than it did: `(?:www\.)?^example\.com$` became one
  that matches `www.example.com`. The reason now says the pattern matches only where that part reads nothing, so `a?^b`
  means `^b`. If you rewrote a refused pattern this way, check that it matches what you meant.
  
  **A pattern that repeats a group a round of which can read nothing is weighed for Bun.** This is a security weakness
  that 6.0.0 has. JavaScriptCore takes about 8 times V8's time for each step of a pattern such as
  `(?:a?){6}[a-z]+[a-z]$`, so one such stored pattern cost Bun 1.0 to 1.2 seconds of CPU a check on a value of 2,048
  characters, against 0.15 seconds on Node. The guard now counts each step of such a pattern 8 times, and refuses one that
  goes past its limit with `ERR_REGEX_CATASTROPHIC` and a reason that says to write `a{0,6}` or spell the rounds out. It
  is asked after every check 6.0.0 made, so a stored row that holds one is still read, and the condition is
  Indeterminate. Write such a group out as its rounds, as `a?a?a?a?a?a?`.
  
  **A `matches` pattern is judged before the field is read.** This is a security weakness that 6.0.0 has. The operator
  checked that the field was text first, so a field that was missing or `null` answered `false` before the pattern was
  judged. A stored deny with a pattern the guard refuses, or one that does not compile, was skipped for a subject without
  the field, a `none` that held it let that subject in, and the broken row was never reported for them. Now such a rule
  is Indeterminate on every request. A pattern the guard accepts still answers `false` for a missing field. Fix any
  pattern `validatePolicy` refuses.
  
  **A field that is `NaN` is refused by every operator that compares it.** This is a security weakness that 6.0.0 has.
  `NaN` equals nothing, so `eq`, `neq`, `in` and `nin` answered as if it were any other number not in the list, and a
  list field that held `NaN` passed `in`, `nin`, `contains`, `not_contains`, `subset_of` and `superset_of` the same way.
  A weekday helper gives `NaN` for an Invalid Date, so a deny on `environment.dayOfWeek in [0, 6]` was skipped for it,
  though `gt`, `lt`, `before` and `after` already refused such a field. Now each of these throws
  `IAM_CONDITION_OPERAND_TYPE`, so the rule is Indeterminate. Make sure the numbers you put on a request are numbers.
  
  **A list the request hands a set operator may not hold text over 16,383 characters.** This is a security weakness
  that 6.0.0 has. V8 hashes no more of a text than that, so `in`, `nin`, `subset_of` and `superset_of`, which compare
  two long lists through a `Set`, put every longer text of one length in one place. On Node a `superset_of` over 2,048
  labels of 16,384 characters, from a 32 MiB body, took 1.7 seconds a check. Now these four throw
  `IAM_CONDITION_OPERAND_TYPE` for a list field, or a list a `$` reference brings, that holds such a text. A list written
  in the rule is yours and is still compared. If your requests carry such long texts in lists, shorten or hash them.
  
  **A path that finds nothing below a `Map`, a `Set`, a promise or another built-in that keeps its data inside is
  refused.** This is a security weakness that 6.0.0 has. A `Map`, `WeakMap`, `Set`, `WeakSet`, promise,
  `URLSearchParams`, `Headers`, `FormData` or `Date` holds its data where no key reads it, so a path below one read as
  missing, and a deny on `resource.attributes.meta.locked` was skipped for a `meta` handed over as a `Map`. Now such a
  path throws `IAM_VALIDATION_FAILED` with `kind: 'request'`, naming what to pass instead, as a path below text already
  did. A field the object holds as its own, or a getter of its class, such as `size`, is still read. Pass a plain object,
  as `Object.fromEntries()` gives, and await a promise before the check.
  
  **`iamEvalCondition` and `iamEvalConditionGroup` read the request as the engine does.** This is a security weakness
  that 6.0.0 has. They read the request as it was handed over, so one with no `environment`, an empty one or
  `now: null` made a deny on `environment.now after ...` read nothing and skip, and a pipeline of an app's own built on
  them opened an expired share link. A bag the engine refuses, such as a list, read as one with no fields. Now both set
  `environment.now` to the current time when the request holds none, as the engine and `iamEvaluate` do, and throw
  `IAM_VALIDATION_FAILED` for a request the engine refuses. A pinned `now` is kept.
  
  **The fix the engine names for a role id or a grant that is not well-formed text keeps a ban on.** 6.0.0 does not have
  this: it is new in 6.1.0, which refuses such rows. A store deletes a role with its grants. The message said to save the
  role under a well-formed id and delete the old one, or to revoke such a grant by its exact text, and done in that order
  a ban role was lifted for good on the file store, with nothing left to say who held it. Now the message for a role id
  says to save the role under a new id, grant that id to every holder of the old one, point the policies at it, and only
  then delete the old one, and the message for a grant says to grant it again with well-formed text first. Follow that
  order.
  
  **A `matches` pattern is judged once, however its policy is reloaded or read.** The guard takes up to tens of
  milliseconds over a pattern, and judged it again wherever a new object held it. A reload hands the engine new rows, so
  with more patterns than one cache holds, each rebuild of the table judged every pattern again, about a second for a
  policy of 1,300. And a condition kept its compiled pattern for one cache only, so two engines over the same rows, or
  `explain()` between checks, compiled every pattern again on each turn: 88 ms a check for 1,000 patterns, against
  0.2 ms. 6.0.0 paid this on every check. Now the guard keeps its verdict by the text of the pattern for the first 4,096
  patterns met, and a condition keeps its compiled pattern for up to four caches. `iamClearRegexCache()` clears both.
  Nothing to change.
- ab03904: **With a hook wired that is handed the request, the engine reads one plain copy of it, made at the call, with every
  key it holds.** This is a security weakness that 6.0.0 has. The copy a hook was handed, and the one `explain()` and the
  development interpreter read, left out a key that is not enumerable, as `Object.defineProperty` makes one, so a deny
  that read such a key never fired. With no hook wired, `authorize()` also dropped such a `scope` or environment key when
  it set the clock, and in development mode a role permission's condition with such a key was read without it, so the
  check was denied as a disagreement between the table and the interpreter. And the engine copied the request only for
  `beforeEvaluate`. The other hooks were handed the caller's own objects, so a hook that redacted the request in place
  changed the caller's objects and the next check that reused them. `permissions()` handed the caller's environment and
  attributes to the hooks when the subject could not be loaded, read the clock and spread the environment once per check,
  and handed a `beforeEvaluate` wired during the batch the cached subject. Now, with `beforeEvaluate`, `afterEvaluate`,
  `onDeny` or `onError` wired, `authorize()`, `can()`, `check()` and `permissions()` copy the request before their first
  await, each field read once and every own key kept, and every hook is handed that copy or one of its own. `explain()`
  always copies. The copy keeps a field of a list other than its items, as `tags.owner`. A list of a class, as a subclass
  of `Array` makes, or one from another realm, is copied into a new list with what its getters answer, so a deny on one
  applies and a hook's write to it reaches neither the caller nor the cached subject. Such a list whose class holds a
  field that is a value, which a condition cannot read, is refused with `IAM_VALIDATION_FAILED`. A list with holes is
  copied by the items it holds, where one of length `2 ** 32 - 1` cost seconds with a hook wired. A request whose
  environment or attributes are nested more than 1,024 levels deep, or hold a getter that throws, is refused with
  `IAM_VALIDATION_FAILED` where the copy ran out of stack. The copy does not call a getter named `then`, as an extractor's
  answer may hold, which would read it once more after the code that awaited the answer read it; a condition that reads
  such a `then` is refused with `IAM_VALIDATION_FAILED`, so the check is denied. A batch reads one clock. An app that
  relied on a hook writing to its own request objects must return the changed request from `beforeEvaluate` instead.
  
  **A check reads what decides it as it was at the call.** This is a security weakness that 6.0.0 has. With no hook
  wired, the engine copied nothing, and read the subject that `authorize()` was handed, the resource that `can()` and
  `check()` were handed, and the environment and attributes of every check, after its first await. An app that reuses one
  request object for its checks, as a session's cached subject, and changes it for the next check while one runs, had the
  one under way checked with the other's roles, grants, id or attributes, so it could be allowed what only the other may
  do. Now each check copies them one level deep at the call, also with no hook wired: the subject's id, its list of roles,
  its scoped roles and each grant in them, and its attributes, the resource's type, id and attributes, and the
  environment, each with every own key it holds. A subject or a resource of a class is read through, as before, but for
  these fields, which are read once. The engine sets its clock on its own copy of the environment, never on the caller's.
  A value nested deeper than that, as an object inside the attributes, is read when the conditions run, as 6.0.0 read it,
  so an app must not change it until the check has answered. No app needs to change.
  
  **What `beforeEvaluate` leaves out of the request it returns takes nothing away.** This is a security weakness that
  6.0.0 has for the subject's fields, and a weakness 6.0.0 does not have for the scope. A request returned without a
  `scope` was checked unscoped, so a ban held at the scope no longer applied, and one without an `environment` lifted a
  deny on it. A subject with the id it was handed but without `scopedRoles` merged the grants it was handed into its
  roles, yet a condition on a grant, as `subject.scopedRoles.0.attributes.suspended`, read none, and one without
  `attributes` lifted a deny on a field of them. Now each of these is the one the hook was handed; set it to `undefined`
  to drop it. A hook that returns nothing, or a request without a subject, is refused with `IAM_VALIDATION_FAILED` that
  names the hook, where it threw a bare `TypeError`.
  
  **A `beforeEvaluate` hook that takes a scoped grant's role out of `subject.roles`, but leaves the grant in place, is
  refused.** This is a security weakness that 6.0.0 has. A hook that set the roles from elsewhere, as from a session,
  dropped a ban the engine merged from a grant at the scope, while the grant it left in place still held it, so the
  banned user was allowed. Such a check is now denied with `IAM_VALIDATION_FAILED`, which names the role. Start from
  `req.subject.roles`, or return `subject.scopedRoles` without the grant to drop it.
  
  **A scoped grant at `''` or at no scope holds none of the roles it inherits.** This is a security weakness that 6.0.0
  has for a stored `''` row, and a weakness 6.0.0 does not have for a grant handed to `authorize()` with no scope or a
  `null` one. The engine holds such a row nowhere, yet each role it inherits that declares its own scope was held there,
  and under `scopeCombine: 'override'` that role took a ban held above it away. No app needs to change: such a row
  granted nothing on its own.
  
  **A deny on a role of an `inherits` cycle holds where the cycle carries the assigned role's own permissions.** This is
  a security weakness that 6.0.0 has. A role granted at a scope, in a cycle with a role that declares another scope, has
  its own permissions passed back to it by that role, which grants them by its own rules. The engine did not hold that
  role where they answered, nor the assigned role where they came back, so a deny on either missed there and the
  permission was allowed. Both are now held there. This grants nothing more, as each role of the cycle carries the
  other's permissions already. `getEffectiveRoles()` now lists both roles of such a cycle at those scopes. No app needs to
  change.
  
  **A scoped grant whose roles reach one another only past 32 levels of `inherits` is refused.** This is a security
  weakness that 6.0.0 does not have. A role inherits the permissions of the roles at most 32 levels below it alone, but
  the engine held a role further down wherever a role above it was held, and that role then granted there by its own
  rules. Such a grant is now refused with `IAM_INHERITANCE_TOO_DEEP`, so its checks are denied, as for a grant of a role
  whose own chain is too deep. An app with such a catalog must shorten the chain.
  
  **Loading a subject with many scoped grants walks each role's place in the catalog once.** This is a weakness that
  6.0.0 does not have. The engine walked the roles below each role, and the scopes their permissions are gated at, once
  for every grant it loaded, so a subject with many grants of a large layered catalog took most of a second to load, or
  seconds, on each cold load and on each `authorize()` of a subject the caller built. That walk is now kept per role list.
  No app needs to change.
  
  **`explain()` reads the `matches` patterns its engine compiled for the checks.** This is a weakness that 6.0.0 has. It
  compiled each pattern again on every call, and the checks between compiled them again after it, so in development a
  policy of many patterns cost a large part of a second on each call. No app needs to change.
  
  **`onMetrics` is called for a check refused for its resource.** This is a weakness that 6.0.0 has. A check with no
  resource, or one that is no object, was denied, but the engine read the resource's type to report it and threw, so
  `onMetrics` never ran and an error tracker wired there never heard of the check. Such a check now reports the resource
  as `''`. No app needs to change.
  
  **The engine times its hooks where the runtime has no `performance` global.** This is a weakness that 6.0.0 has. The
  edge middleware of Next 14.0.0 to 14.1.2 has none, so an engine with `afterEvaluate`, `onDeny` or `onMetrics` wired
  threw on every check there: production answered with an error and development denied. The engine now falls back to
  `Date.now()`. No app needs to change.
  
  **`permissions()` refuses a check whose action, resource, resource id or scope is longer than 1,024 characters.** This
  is a weakness that 6.0.0 has. The answer map is keyed by that text, and past 16,383 characters Node files every such
  key in one hash bucket, so one request of about 500 checks with a long scope cost seconds of CPU and held up every
  other request. Such a batch now throws `IAM_VALIDATION_FAILED`, which names the check, as a request's scope and id are
  held to 1,024 characters. Each check is read once, so the text keyed is the text checked. An app that passes longer
  text must shorten it.
  
  **The engine reports a condition on `subject.roles` that names a role no stored role defines.** This is a security
  weakness that 6.0.0 has. `When.role('banned ')` or `When.roles('Banned')` builds a condition that never holds, so a
  ban written that way let every banned user through, and the load-time report read `targets.roles` alone. Such a
  condition is now reported to `onPolicyError`, or logged, once per policy, rule and role, when the store holds roles.
  The report for a target that names no stored role no longer says to drop it: a policy whose targets name no role
  applies to every subject, so it says to fix the id, and to drop the entry only from a deny or beside one that names a
  stored role. No app needs to change; an app that reads the old message must read the new one.
  
  **`onPolicyError` and `onMetrics` given as methods of a class instance keep `this`, and an `onPolicyError` that throws
  is logged.** This is a weakness that 6.0.0 has. The engine took these hooks off the hooks object and called them bare,
  so a method that read its own fields threw, and at the engine's own report sites the throw was swallowed with no log.
  They are now called as methods of the hooks object, and a throwing `onPolicyError` is logged once per hook, as
  `hooks.mdx` says. No app needs to change.
  
  **A hook's promise is settled by the `then` the engine read from it once.** This is a weakness that 6.0.0 has. A
  `beforeEvaluate` result whose `then` appeared only when `await` read it a second time was adopted as a promise that
  never settled, past `hookTimeoutMs`, so the check hung. A hook promise whose `constructor` getter threw escaped the
  hook wrapper and rejected the check it belonged to. Both are now read once, inside the wrapper. No app needs to change.
  
  **An adapter's answer is settled by the `then` the engine read from it once.** This is a weakness that 6.0.0 has. The
  race against `adapterTimeoutMs` took an answer whose `then` was not there yet as a value, and the `await` after it
  adopted the `then` that appeared, which never settled, so the check hung and the timeout could no longer reject. Such
  an answer is now refused, and the check denied. No app needs to change; a custom adapter must answer a promise or a
  value, not a value that turns into a promise.
  
  **A grant boundary that names no moment no longer buys a full `cacheTTL`.** This is a security weakness that 6.0.0
  has. When `getSubjectGrantBoundary` answered `NaN`, `-Infinity`, an ISO string or anything else that is no number,
  the engine read it as no boundary and cached the subject for the full `cacheTTL`, so a grant that ended kept granting
  and a ban that started stayed off. Such an answer is now read as a failed one: the engine warns and does not cache the
  subject. A `Date` still names its moment, and `Infinity` still means never. The warning quotes the subject id and the
  error's message, so a line break in either can no longer forge a log line. A custom adapter must answer a number, a
  `Date` or `null`.
  
  **A scoped grant whose `attributes` an adapter answers as a `Map`, a list or anything else that is no plain object is
  refused.** This is a security weakness that 6.0.0 has. Such a bag holds no key a condition reads, so a per-grant deny,
  as on `subject.scopedRoles.0.attributes.suspended`, stopped applying with no error. The subject's checks are now
  denied with `IAM_VALIDATION_FAILED`, as for its own attributes. A custom adapter must answer a plain object.
  
  **Two hints the engine prints no longer point at a fix that widens access.** This is a weakness that 6.0.0 has for the
  first. For a subject that holds a role no stored role defines, as after a role row was renamed in the store, it said
  "Restore the role or revoke the grant", though revoking lifts a ban the old id still applies; it now says the grant is
  in force while a rule names the id, to restore the role or move its grants, and to revoke only a grant meant to end.
  For a scoped grant a custom adapter answered without its scope, it said such a grant belongs in `getSubjectRoles()`,
  which would make it global; it now says a scoped grant needs its scope back. No app needs to change; an app that reads
  the old text must read the new one.
  
  **A subject load the engine gave up on counts against `maxConcurrentSubjectLoads` until the store answers it.** This is
  a weakness that 6.0.0 does not have. A load whose reads ran past `adapterTimeoutMs` stopped counting, so when the store
  stopped answering, each window of that timeout started as many new loads again. An adapter that does not heed the
  abort signal holds each such read, as a socket or a place in its queue, and those grew until the process ran out of
  memory. Now such a load holds its place until the store answers its reads, so a frozen store holds at most
  `maxConcurrentSubjectLoads` of them, and a new load past that is shed and denied, as at the cap. A load past its time
  whose timeout never ran, as on Cloudflare Workers, where a timer goes with the request that set it, still stops
  counting, as it will never settle. An invalidation that drops the loads in flight no longer lets more start either. No
  app needs to change.
  
  **The compiled table reads a policy row of a class as the interpreter does.** This is a security weakness that 6.0.0
  has. A policy that holds a wildcard is copied for the table's second pass, and the copy was a spread, which keeps a
  row's own enumerable fields alone. A policy handed over as an ORM's model, whose fields are getters of its class, or
  with a field that is not enumerable, lost its `targets` there, so an allow meant for one role applied to every subject
  in production. It now reads each field of the policy by name, through the row. No app needs to change.
  
  **A `permissions()` batch waits `hookTimeoutMs` on its hooks in all.** This is a weakness that 6.0.0 has. The timeout
  was for each hook call, so a batch whose `afterEvaluate`, `onDeny` or `onError` returned a promise that never settled
  waited it once per check and hook, and one request of 1,024 checks held its caller for hours. The batch now has one
  deadline, `hookTimeoutMs` after the first hook it waits on. Each hook is still called for each check, and once the
  deadline has passed it runs on without the batch waiting for it. A single check is unchanged.
  
  **A typo in a server helper's action, resource or scope fails to compile again on a typed engine.** This is a weakness
  that 6.0.0 has. `explain()`'s receiver let TypeScript widen the engine's unions with the literal a helper was given, so
  `iamGuard(engine, 'delte', 'post')`, a `checkIamAccess`, a Next middleware rule or a `generateIamPermissionMap` row with
  a typo compiled, and the misspelt guard never matched. `explain()` now has a second signature typed on the engine's own
  parameters, and those calls are refused as before 6.0.0. A production engine still has no `explain()`, and one whose
  mode follows NODE_ENV still has one.
  
  **A deep request scope no longer costs seconds on Bun.** This is a weakness that 6.0.0 has. Under `scopeMode:
  'hierarchical'` with the default union, the engine made every ancestor of the request scope a string and put them in a
  set, which on Bun costs the square of the scope's length: one scope of 300,000 levels took 4 seconds. Each grant is now
  tested against the request scope instead, with the same answer.
  
  **A stored policy with a long rule name no longer slows every load on Bun.** The load-time report of targets no rule
  can match tried each separator of a rule's action or resource as the end of a prefix target, a new string each time,
  which on Bun costs the square of the name's length. It now tries only the lengths the policy's prefix targets have.
  
  **A subject holding many roles no stored role defines no longer warns for each on every check.** Past 1,024 such ids
  the engine forgot every one it had reported, so a subject handed to `authorize()` with more than that warned once per
  id on every call. Past the bound it now says once that it lists no more. The ids a caller hands to `authorize()` are
  counted apart from those of the subjects the engine loads, so a caller cannot use up the bound and silence a role a
  stored grant holds.
  
  **A request the engine cannot read is denied with `failure: 'input'`.** An action, type, id or scope that is not text,
  roles that are no list, or a request `beforeEvaluate` returned that way was denied with `failure: 'evaluation'` and the
  reason "Evaluation error", which reads as a fault of the engine. A development decision now says `'input'` and
  "invalid request", in `check()`, `authorize()` and the decisions a `permissions()` batch hands its hooks. The hooks that
  fire are the same as before.
  
  **`iamScopeCovers` refuses a scope mode it does not know.** A misspelt `'Hierarchical'` was read as flat, without an
  error. It now throws `IAM_ENGINE_INVALID_CONFIG`, as the engine's config does. Its JSDoc also says it reads a scope a
  role or a permission declares, not a grant: the engine holds a grant stored at `'*'` at the scope `'*'` alone, and one
  at `''` nowhere, so an app's own reach check for a grant should not use it.
  
  **A check that comes in after a grant ends no longer takes the answer of a load begun before.** This is a weakness that
  6.0.0 has. A check joined a subject load already in flight, and took its answer even when it came in after the moment
  the store said a grant changes, so a grant that had ended kept granting, and a ban that had started stayed off, for as
  long as the load took: up to twice `adapterTimeoutMs`, or without end at `0`. Such a check now loads the subject again
  when the load it joined began before a change the store named, at or before the check came in, or when the store could
  not name one. It takes that answer when its load began after the check came in, or read nothing older, and is denied
  otherwise. A load is also joined only while both the steady clock and the wall clock say it is on time, so one begun
  before the host slept is not joined after it.
  
  **`can()` lays out a subject's roles as `authorize()` does when one role held is also inherited.** A subject granted
  `member`, `suspended` and `viewer`, with `member` inheriting `viewer`, was evaluated by `can()` as `member`, `viewer`,
  `suspended`, and by `authorize()` in the order given, so a deny on `subject.roles.1` fired in one and not the other.
  Both now keep each role granted in its place.
  
  **A clock pinned in seconds is reported.** An `environment.now` in seconds compiled and ran, and compared with dates in
  milliseconds it reads as 1970, so a deny on a date before the clock never fired and an expired share link still
  opened. The engine now warns once when a `now` it is given is below `1e11`, which no clock in milliseconds reads. The
  check still runs with the clock as given.
  
  **A deny aimed at a role between a grant and a role that declares its own scope holds at that scope.** This is a
  weakness that 6.0.0 has. A role held through `inherits` that declares a scope is held there, and the roles above it,
  the one granted among them, are not. So a freeze aimed at the granted role, or at a role between, missed at that
  scope, and the permission of the role below was granted, on every path. A check that allows is now evaluated again with
  those roles held there too, and a deny it then answers stands, also for a condition that names one of them. They grant
  nothing there: their own permissions, and a policy aimed at them, still answer only where they are held. Under
  `scopeCombine: 'override'` a deny aimed at the granted role now also holds at the narrower scope a role it inherits
  declares, where that role displaces it.
- 6dd7b05: **A deny on a field of an attribute bag holds whatever kind of object the bag is.** This is a security weakness that
  6.0.0 has. A bag (`environment`, resource attributes, or subject attributes an adapter answered) that was a Map from
  another realm, or a Boolean, Date, URLSearchParams or typed-array object, was read as holding no keys, so a deny on one
  of its fields was skipped. `targets` given as an object with no own keys, such as a Map, a class with getters or a
  list, passed as readable, so the policy could apply to every request. The public evaluators now refuse such a bag, and
  such `targets` make the policy Indeterminate, which denies. A plain object from another realm, as `structuredClone`
  makes, is still read. Pass plain objects.
  
  **The fast path builds the rule index again for the same rules under another policy id.** This is a weakness 6.0.0
  does not have. The index was cached on the rules list alone, and whether a role grant whose condition throws is skipped
  depends on the policy id, so the fast path threw where the interpreter skipped the grant. Nothing to change.
  
  **`iamEvaluate` and `explainEvaluation` refuse an unknown `combine`, and every public evaluator refuses an error hook
  that is not a function.** This is a security weakness that 6.0.0 has. A `combine` of `null` or a misspelt one was
  taken, though the engine refuses it, and a hook such as a string turned the deny of a policy that threw into a
  `TypeError`. Both now throw `IAM_ENGINE_INVALID_CONFIG`; a hook of `null` or none is still taken. Pass `'and'`,
  `'allow-overrides'` or `'first-applicable'`, and a function or nothing as a hook. The evaluators' JSDoc now says they
  read `subject.roles` as given, so a ban held at a scope or on an inherited role counts only when you pass
  `engine.getEffectiveRoles()`.
  
  **A policy that holds a deny keeps its place under the reserved id `__rbac__`.** This is a security weakness that 6.0.0
  has. Under `first-applicable`, `iamEvaluate` and `explainEvaluation` ran any policy under that id last, so an allow-all
  ahead of a stored deny under it decided. Only the allow-only policy built from the roles goes last now. Nothing to
  change.
  
  **A request with no resource, or with a scope or resource id longer than 1,024 characters, is refused.** This is a
  weakness that 6.0.0 has. A missing or `null` resource threw a bare `TypeError` inside the engine, and a long scope or id
  cost seconds a check. The public evaluators and the engine's checks now throw `IAM_VALIDATION_FAILED` for such a
  request. Keep scopes and resource ids to 1,024 characters.
  
  **The interpreter and `explain()` time a decision where the runtime has no `performance` global.** This is a weakness
  that 6.0.0 has. On Next 14.0.0 to 14.1.2 middleware they threw, so every check in development mode was denied. Nothing
  to change.
  
  **`explain()` traces a policy that does not apply as not applicable, and shows a held value as what it is.** This is a
  weakness that 6.0.0 has. A roles policy with no rule for the pair was reported as `'deny'` ("No matching rules.
  Defaulted to deny") while the request was allowed, and a field that held a Date, bigint, Decimal or nested record
  showed `actual: null`, which reads as "the path does not resolve". Such a trace now carries `applicable: false` and the
  reason `Policy "<id>" targets do not match. Not applicable.` or `Policy "<id>" has no rule for this action/resource.
  Not applicable.`, and a leaf whose value has no plain form carries `actualKind`. `explainEvaluation` takes the engine's
  caches as a seventh argument. An app that matches the old reason text must match the new one, or read `applicable`.
  
  **The `When` builders refuse a wildcard, and an id or key that is not text.** This is a security weakness that 6.0.0
  has. `w.scope('*')`, `w.scopes('*')`, `w.role('*')` and `w.resourceType('billing:*')` built conditions that compare
  text, so a deny written with them never fired. So did `w.role(null)` and `w.roles(null)`, and `w.attr`, `w.resourceAttr`
  and `w.env` wrote a key that is not text, or an empty one, into the path. Each now throws `IAM_BUILDER_ARGUMENT_INVALID`.
  Name the scopes, roles and types, and leave a condition out where it should hold for all.
  
  **A rule refuses a second `forScope()`, and a policy takes a rule builder from another copy of the package.** This is a
  security weakness that 6.0.0 has. `.forScope('org-1').forScope('org-2')` kept only the second list, so a deny no longer
  denied at org-1; a second call now throws `IAM_VALIDATION_FAILED`. Name every scope in one call. `policy.rule()` did not
  know a builder from a second copy of the package, as a dual ESM and CommonJS install makes, and built the one it handed
  out; it now builds the one the callback returns.
  
  **The policy builder's examples allow what they are meant to.** This is in 6.0.0's JSDoc. An example denied every write
  on every resource every day. Each example now pairs its deny with an allow, and the class says a policy of denies alone
  allows nothing. `RoleBuilder.scope()` now says the permissions a role inherits keep their own scope.
  
  **The `matches` patterns of a policy, and of every policy one check reads, share one budget.** This is a security
  weakness that 6.0.0 has. Each pattern was held to the step limit alone, so one 2 KB stored policy cost about a second of
  CPU on every check through its user agent, and the validator screened every pattern on every call, so one policy of
  1,300 patterns cost a second a call. Now a policy or role holds at most 256 patterns (`POLICY_LIMITS.matchesPerPolicy`),
  whose steps, with what compiling them costs, stay within the limit of one pattern together. A save, an import and
  `build()` refuse one past either with `LIMIT_EXCEEDED`. A stored row past either is still read, and every evaluator, the
  compiled table included, refuses such a policy alone where it applies, before any of its patterns runs: the deny it
  holds, or the default effect. The patterns of every policy one check reads share the same budget, so a policy that
  would take the check past it is refused the same way; the policy built from the roles is left out. A policy that holds
  a literal pattern is no longer answered from a table cell; it is read in order with the other policies the table cannot
  hold. Each distinct pattern is screened once and its verdict kept, so an adapter that parses its rows on every read no
  longer screens them all again. A pattern that does not compile is now `ERR_REGEX_INVALID`, also when it holds a misread
  modifier group, which is new since 6.0.0. An app with such a policy must drop patterns or write simpler ones; until then
  the policy denies where it applies.
  
  **`validatePolicy` warns for a `$` path inside an `in` or `nin` list.** This is a weakness that 6.0.0 has. Such an entry
  is compared as the text it is, so a deny written as `in ['$subject.id']` never fired, and nothing said so. The warning,
  `UNRESOLVABLE_VALUE`, points at `eq` or `isOwner()`. Nothing to change.
  
  **`validateRoles` reports a value that is not a list.** This is a weakness that 6.0.0 has. It threw a bare `TypeError`;
  it now returns `INVALID_TYPE`. Nothing to change.
  
  **`validateRole` and the role builder refuse a role with a blank name.** This is a weakness that 6.0.0 has. Every save
  refused it already, so the role was refused only once it was saved. They now report `MISSING_FIELD` at `name`. A stored
  row without a name is still read. A role built without `.name()` is still named by its id. A config preloaded through
  the validator must give each role a name.
  
  **`validateRole` refuses a key a role or a permission does not have.** This is a security weakness that 6.0.0 has. A
  permission with `effect: 'deny'`, a misspelt `conditions` or a misspelt `scope` was saved and granted, so a deny granted
  and an owner-only or scoped grant became unconditional or global. A misspelt `scope` or `inherits` on the role did the
  same. Such a row is now refused with `UNKNOWN_FIELD` on a save and on a read, so a store that holds one, in a file,
  Redis or HTTP store or in a SQL store's permissions column, cannot be read after the upgrade, and every check is denied
  until the row is fixed. Run `validateRole` over your stored roles before you upgrade, and drop or fix each key it names.
  
  **The unreachable target check reads rule patterns, and its hints no longer widen access.** This is a security weakness
  that 6.0.0 has. A target covered only by a rule pattern, such as `posts:comments` under a rule on `posts:*`, was refused
  as `UNREACHABLE_TARGET`, and one such stored row made the store unreadable. The hint "Add a rule that allows it" made the
  policy the only vote on a pair no role grants, which let everyone in, a subject with no roles included, and "Narrow the
  target to validate it" lifted a change freeze on the pairs dropped. The check now covers a pair as the engine's matchers
  do, and the hints say to add an allow only where a role grants the pair, and to validate a narrowed copy. Nothing to
  change.
  
  **`validatePolicy` with declared roles reports a condition on a role it does not declare.** This is a security weakness
  that 6.0.0 has. A `subject.roles` `contains` or `in` condition, as `w.role('banned ')` writes, on a role nothing declares
  never holds, so a deny written with it never fired. It is now `UNREACHABLE_TARGET`, as a role in `targets.roles` is. An
  app that validates against its vocabulary must fix such a condition.
  
  **The engine refuses a stored role whose scope is not text.** This is a security weakness that 6.0.0 has. A number or a
  list as the scope of a role or of a permission split the compiled table, which in hierarchical mode allowed below it,
  from the interpreter, which denied. Such a role now cannot be read, so every check is denied until it is fixed. A scope
  left out or `null` is none, as before. Only a memory seed or a custom adapter can hand such a row over.
  
  **A save refuses a row nested more than 100 levels deep, on every runtime.** This is a weakness that 6.0.0 has. On Bun,
  whose copy and JSON go about 40,000 levels deep, a role with metadata nested 30,000 deep was saved, and the file store's
  indented JSON grew to 1.8 GB. A save now refuses it with `LIMIT_EXCEEDED` at the metadata, before it copies or writes
  the row, as MySQL refuses deeper JSON. 6.0.0 saved metadata up to about 2,200 levels deep on Node; such a save is now
  refused. A stored row is still read. Keep free-form data such as metadata a few levels deep.
  
  **The JSDoc of `POLICY_JSON_SCHEMA` names every refusal only the validator makes.** It left out the refusal of `before`
  and `after` text that is no date, which is new since 6.0.0, so a form built on the schema took what the save refused.
  Nothing to change.
- 7c2bc21: **A stored row that holds a pattern refused only for what it costs on Bun is still read.** 6.0.0 does not have this:
  the refusal of a pattern that repeats a group a round of which can read nothing, such as `(?:a?){6}[a-z]+[a-z]$`, is
  new in 6.1.0, and the row validator treated it like a refusal 6.0.0 made too. So a policy or role 6.0.0 had stored with
  such a pattern made the adapter refuse the row, and every check denied, for everyone. Now `validatePolicy`,
  `validateRole` and the writes still refuse it with `ERR_REGEX_CATASTROPHIC`, while an adapter reads the stored row and
  only that condition is Indeterminate: a deny on it denies every request it targets, and an allow on it grants nothing.
  Nothing to change, but write such a group out as its rounds, as `a?a?a?a?a?a?`.
  
  **A refused attribute bag is named the way a path below the same value is.** 6.0.0 has this. A bag such as
  `environment` or resource attributes handed over as a `Map`, `Set`, `WeakMap`, `WeakSet`, promise, `URLSearchParams`,
  `Headers`, `FormData` or `Date` is refused with `IAM_VALIDATION_FAILED`, and its issue now says what the value is and
  what to pass instead, as `` `environment` is a Map, whose entries no path reads; pass Object.fromEntries() of it ``,
  where it said `is a Map, not an object`. Nothing is refused that was not before. Update anything that matches the old
  text.
  
  **The Redis adapter's fix for a role id that is not well-formed text keeps a ban on.** 6.0.0 does not have this: it is
  new in 6.1.0, which refuses such rows. The message said to save the row again under a well-formed id and delete this
  one, and deleting a role takes its grants, so a ban role fixed in that order was lifted for good. Now the message for a
  role says to save it under a well-formed id, grant that id to every holder of the old one, point the policies at it,
  and only then delete the old one. Follow that order.
- 9f6b942: **The Nest guard checks a handler that a decorator above `@IamAuthorize` wrapped.** This is a security weakness that
  6.0.0 has. A decorator listed above `@IamAuthorize` that wraps the method in a new function and copies none of its
  metadata, as a hand-written timing or retry decorator does, left a handler the guard read as undecorated, so the
  route ran unchecked. `@IamAuthorize` now also records its metadata by the class and the method, and the guard reads
  that when the handler carries none. An override declared with no decorator of its own is still undecorated. The guard
  denies, and reports to `onError`, a handler it cannot tie to one requirement: one that two decorated methods share,
  and one whose own metadata differs from the one recorded for its method, as a wrapper that sets a requirement of its
  own does. A second `@IamAuthorize` above such a wrapper, and metadata that is not an object the guard can read, such
  as `null` or an array, are refused when the class is defined, with `IAM_SERVER_OPTION_INVALID`. No app change is
  needed; an app with such a wrapper above a decorator gets its routes checked.
  
  **The Nest guard denies what it refuses on its own reading, whatever `onError` answers.** This is a security weakness
  that 6.0.0 has. The guard sent `@IamAuthorize` metadata it could not read, and an id the default reader or
  `iamResourceIdOf` refused, to `onError`, so an `onError` that answered `true`, to let requests through while a store is
  down, let those through too, signed-out requests included. Such a refusal is now denied whatever `onError` answers;
  `onError` still hears of it. An `IAM_VALIDATION_FAILED` for the request is refused the same way wherever it is thrown,
  by the app's own `getResourceId` or `getScope` as well. `onError` still decides any other failure. An app whose
  `onError` answers `true` should check that it meant it only for failures.
  
  **The Nest guard refuses access metadata it does not read.** This is a security weakness that 6.0.0 has.
  `IAM_ACCESS_METADATA_KEY` set on a controller class, through `@SetMetadata`, was ignored, so the requirement meant for
  every route of the controller applied to none. Set above `@IamAuthorize` on a method, it was dropped. The guard now
  denies a decorated route of a controller that carries the key, and a handler whose two entries differ, and reports it
  to `onError`. Put `@IamAuthorize` on each method instead.
  
  **A Nest meta key with two letters swapped is refused.** 6.0.0 refuses no misspelt key at all. The near-miss check
  caught a key one letter away from a known one, but not one with two letters swapped, so `{ actoin: 'approve' }` kept in
  a constant fell back to the action the method implies, and a clerk approved. Such a key is now refused when the
  class is defined. Correct the key.
  
  **The Nest guard refuses a decorated handler outside HTTP.** This is a security weakness that 6.0.0 has. The guard
  read every context as HTTP. On a microservice message, the request it read was the message's own data, so the sender
  picked its subject; on a gateway it was the socket, and on a GraphQL field resolver the parent row, whose `user` field
  was taken for the caller. A decorated handler on any context whose `getType()` is not `http` is now denied, whatever
  `onError` answers, and `onError` hears of it with the type named. Check such a handler with `engine.can` inside it.
  
  **Nest no longer logs each signed-out request as an unhandled error.** 6.0.0 has this. The guard's default 401 and the
  admin operations' 401, 403 and 400 answers were plain errors, which Nest's exception filter logs as an unhandled ERROR
  with a stack trace, so anyone signed out could fill the logs. They are now Nest's own `HttpException`, with the same
  status and body, where `@nestjs/common` can be loaded from the package. A 500 is still logged. No app change is needed.
  
  **The Nest guard can be registered with `useClass`.** 6.0.0 needed a cast to pass the guard to `@UseGuards`. Nest
  builds a function handed to `@UseGuards` or to `useClass` as a class when the app starts, and the guard was an arrow
  function, so such an app did not start. The guard is now a function Nest can build, whose instance checks each request
  the same way, and its type says so, so `@UseGuards(guard)` and `{ provide: APP_GUARD, useClass: guard }` take it with
  no cast. No app change is needed.
  
  **A route id a file system folds further is refused before any extractor runs.** The refusal of such an id, as the
  long-s spelling of `secret.txt`, ran after the app's `getScope` and `getResourceAttributes`, so a loader that failed on
  it, as one that cannot find it does, turned the refusal into a failure, and on Nest an `onError` that answers `true`
  let the request through. The Express, Hono, Nest and Next guards now refuse it right after the default read. 6.0.0
  refuses no such id at all. No app change is needed.
  
  **A Next middleware rule is read by name, and a sticky pattern stays anchored.** This is a security weakness that 6.0.0
  has. A rule whose pattern has the `g` or `y` flag was copied with a spread, which sees only its own keys, so a rule
  built from a class with getters or from `Object.create(defaults)` lost its action and scope: a reader passed a
  `manage` rule, and a user banned at the rule's scope passed. The copy also dropped `y`, which anchors the pattern where
  the path starts, so a lax sticky rule listed first matched a path a stricter rule after it was meant to check. Each
  rule is now read once, by name, at setup, and a `y` pattern matches only where the path starts. A change to a rule
  after setup no longer reaches the middleware.
  
  **The Express and Hono access middleware can load the row, and keep their case checks.** This is a security weakness
  that 6.0.0 has in part. A rule on the row's attributes needed a `getResource` of the app's own, as the pages showed,
  and on Express such a `getResource` lost both case checks: an upper-case type was read as sent, so a viewer read
  `/api/ADMIN/1` past a deny on `admin`, which 6.0.0 has, and an upper-case id was checked only as sent, so
  `/users/EXPORT` got past a deny on `export`. Both middlewares now take `getResourceAttributes`, async allowed, which
  loads the row by the type and id read from the path and keeps both checks; an id checked in lower case as well gets
  the row loaded for that id. Beside a `getResource` of the app's own it is refused at setup. An app with a
  `getResource` that only adds attributes should move them to `getResourceAttributes`, and take owner, status and org
  from the row, never from the body, the query or a header.
  
  **Attributes answered where no rule reads them are reported.** 6.0.0 has this. A guard's `getResourceAttributes`
  answers the attributes themselves, while a middleware's `getResource` answers a resource that holds them, so code
  copied between them nested the bag under `attributes`, or put an attribute beside `type`, and a deny on it, such as a
  locked post, never fired. Each guard and middleware now says so once, on the console. Answer the attributes where
  the message says.
- 4750c3f: **A server option is checked wherever the options object holds it.** The integrations refused an unknown option key
  only when it was an own key of a plain object, so a misspelt key on options built from a class, held by a getter, a
  method or a prototype, was taken in silence, and the option the app meant to set stayed at its default. Every
  integration now reads the options the same way: a key it does not read is refused at setup with
  `IAM_SERVER_OPTION_INVALID`, wherever the object holds it. A Next middleware rule and a Nest `@IamAuthorize` meta built
  from a class are checked the same way. An app whose options carry a key the integration does not read must remove or
  correct it.
  
  **Under `trustProxy`, the client address comes from the framework alone.** This is a security weakness that 6.0.0 has.
  `iamExtractEnvironment(req, { trustProxy: true })` fell back to the client's own `X-Forwarded-For` whenever the
  framework's `req.ip` was `undefined`, as Express's is once the client has gone or on a Unix socket, so the client
  picked the address an IP rule saw. Hono's `trustCloudflareHeaders` fell back the same way when `cf-connecting-ip` was
  missing. A request that has an `ip` field, as Express, Nest and Fastify requests have, is now read from that field
  alone, and one without `cf-connecting-ip` gets no IP on Hono. Only a request with no `ip` field, such as a fetch
  `Request`, is read from the headers. An app that relied on the header fallback must set its framework's trust-proxy
  setting, so that `req.ip` holds the client.
  
  **`environment.ip` holds each address in one spelling.** This is a security weakness that 6.0.0 has. The address was
  passed on as written, so a deny on `1.2.3.4` missed the same client reported as `::ffff:1.2.3.4` by a dual-stack
  listener, as `1.2.3.4:5678` by a proxy that keeps the port, or as IPv6 in capitals or with its zeros written out. The
  integrations now take off the port and the brackets, give an IPv4-mapped address as the IPv4 address, and write IPv6
  in lower case with its longest run of zero groups as `::`. Text that names no address, such as `unknown` or
  `01.2.3.4`, gives no IP. The normaliser is exported from `@gentleduck/iam/server/generic` as `iamNormalizeIp`, for an
  app's own `getEnvironment`.
  
  This changes what a condition on `environment.ip` must say. A condition written in another spelling, often to match
  what the listener reported, now matches nothing, so a deny written that way stops firing on upgrade and lets the
  client in. Rewrite each one before upgrading:
  
  - `'::ffff:10.0.0.5'` becomes `'10.0.0.5'`, and a `matches` pattern or `starts_with` on `'::ffff:'` drops it, as
    `'^::ffff:10\\.'` becomes `'^10\\.'`.
  - `'10.0.0.5:443'` becomes `'10.0.0.5'`, and a pattern that asks for a port drops that part.
  - `'[2001:db8::1]'` and `'[2001:db8::1]:443'` become `'2001:db8::1'`.
  - `'2001:DB8::1'` becomes `'2001:db8::1'`, and `'2001:0db8:0000:0000:0000:0000:0000:0001'` becomes `'2001:db8::1'`.
  - An attribute an app compares with `'$environment.ip'`, such as a subject's last address, must be stored in the same
    spelling; `iamNormalizeIp` gives it.
  
  `validatePolicy` now warns for such a condition, an operand of `eq`, `neq`, `in`, `nin`, `starts_with`, `ends_with` or
  `contains`, or a `matches` pattern that asks for `::ffff:`, a bracket, a port or IPv6 in capitals, and names the
  spelling to write. It is a warning, so a stored row still loads. The builder, `preloadEngine` and import report no
  warnings, so run `validatePolicy` over the stored policies to find them.
  
  **A trust option that is not a boolean is refused.** `trustProxy` and Hono's `trustCloudflareHeaders` read anything but
  `true` as off, so `'true'` from an env file gave no IP and an IP deny never fired. A value that is not a boolean, and a
  key other than `trustProxy` in `iamExtractEnvironment`'s options, are now refused with `IAM_SERVER_OPTION_INVALID`.
  Hono's `trustCloudflareHeaders: true` beside an app's own `getEnvironment`, which it never reached, is refused too: read
  `c.req.header('cf-connecting-ip')` in that `getEnvironment`, or leave it out.
  
  **An admin DELETE with no browser headers must say it sends JSON.** This is a security weakness that 6.0.0 has. The
  admin routers' CSRF check let through a request of any method that was not a body method and carried neither
  `Sec-Fetch-Site` nor `Origin`. Behind Hono's `methodOverride`, a cross-site `HEAD /subjects/u/roles/r?_method=DELETE`
  was replayed as a DELETE and revoked the role. A DELETE, and any other method that is neither safe nor a body method,
  with neither header is now refused with 403 unless it sends `Content-Type: application/json`. The shipped HTTP adapter
  sends it. A non-browser client that sends a DELETE without that header must add it, or the app sets `csrfCheck: false`
  and checks the request itself. A content type such as `application/x+json` no longer passes as JSON.
  
  **The admin routers' CSRF check must answer `true`.** This is a security weakness that 6.0.0 has. A `csrfCheck` that
  answered anything truthy let the request through, so a check that returned a request object or a string passed. Only
  `true` passes now; anything else is refused with 403, and the first such answer is logged.
  
  **An admin assign body with a key the router does not read is refused.** This is a security weakness that 6.0.0 has.
  The routers read `roleId` and `scope` and dropped any other key, so a client that meant to grant for a window, with
  `expiresAt` say, got a grant that never ends. Every router now answers 400 with the code `INVALID_FIELD` for a key other
  than `roleId` and `scope`. A body field is read only when the body holds it as its own key, so a value on the
  prototype of a parsed body no longer counts. An app that sends other keys must stop sending them.
  
  **`includeErrorMessage` must be a boolean.** This is a security weakness that 6.0.0 has. Any truthy value, `'false'`
  from an env file included, put the engine's error message in the admin routers' 500 answers. Only `true` does now, and
  a value that is not a boolean is refused at setup with `IAM_SERVER_OPTION_INVALID`.
  
  **The notice for an admin `authorize` that answers `true` says what to return.** It now says to return the actor, such
  as `{ id }`, when the caller is allowed, and still `false` otherwise.
  
  **`createIamSubjectCan` takes the scope by name.** Its positional form took the scope and the attributes after the id,
  so a call that skipped one put the next in its place. `can.with(action, resourceType, { resourceId, scope, attributes })`
  names each; a key it does not read, `environment` included, is refused. The positional form
  still works and is deprecated.
  
  **A throwing `onDenied` on Hono and Next goes to `onError`.** An `onDenied` that threw answered the fixed 500 there,
  past the app's own `onError`, while Express sent it to `onError`. All three now hand it to `onError`, and its error is
  logged when `onError` is the default.
  
  **The admin routers' reads answer with `Cache-Control: no-store`.** This is a security weakness that 6.0.0 has. A
  shared cache could keep one admin's answer, a subject's roles or the policy list, and hand it to the next caller. Every
  read now sets `no-store`. On Nest over Fastify, which hands the guard no response, add `@Header('Cache-Control',
  'no-store')` to the admin controller's read routes.
  
  **Every admin router ships a route that revokes a scoped role.** The routers could grant a role in a scope and not
  revoke it there, so an app wrote its own route, with its own gating, or left the grant in place. Express and Hono now
  serve `DELETE /subjects/:id/roles/:roleId/scopes/:scope`, Next has the `revokeScopedRole` operation and Nest the
  `revokeScopedRole(req, id, roleId, scope)` method, each gated as the other writes are. An app's own route for it can go.
  
  **An Express admin write that a timeout answered meanwhile is audited as it went.** A write that landed after a request
  timeout had answered was recorded as failed, and one that failed then sent a second answer. The audit event now says
  whether the write ran, the router sends nothing more once the response went out, and the error still reaches `onError`.
  
  **Nothing an Express hook does can throw where nothing catches it.** Once the response went out, a hook that answered
  from a timer, an `onError` that answered after the default 500, or one that answered twice wrote to a sent response,
  and Node's throw stopped the process. Each such call is now dropped and logged once. On a body still being written, as
  a handler that streams one leaves it when it fails, a refused header call cuts the response off, and a response the
  hook leaves unfinished is cut off once its time is up, so a half-written body is never ended as if complete. A response
  answered in full is never changed.
  
  **A guard reads the id only from a route it can prove runs it.** This is a security weakness that 6.0.0 has. A guard
  mounted with `app.use`, in front of `express.static` or Hono's `serveStatic` or a router, checked the request with no
  id, so a deny on one file or one post never applied there. On Express, a route that ran earlier and called `next` left
  its own `req.route` behind, and a guard after it read that stale route. The guards' default id reader now refuses the
  request through `onError` with a hint to pass `getResourceId` whenever it cannot prove which route and which part of
  the path the handler acts on. An app that guards such a request must pass `getResourceId`, naming the file the handler
  sends: decode the path, add `index.html` for one that ends in `/`, and fold it to lower case on a file system that folds
  case. These shapes now refuse by default:
  
  - Express: a guard mounted with `app.use`, with or without a mount parameter; a guard called from a function of the
    app's own rather than handed to Express; a route left set by an earlier route that called `next`, or by the same
    guard on a route; a route whose parameters are not all in `req.params`; a list of routes with a wildcard; an
    optional wildcard that matched nothing, as `/files{/*rest}` on `/files`; a route that names `:id` beside a part that
    spans segments, as `/:id/*rest`, or a part of its own beside a parent's `:id` merged by `mergeParams`.
  - Hono: a guard on a pattern that spans segments, as `app.use('/posts/*')`, `app.use('*')` or `app.use(guard)`, with
    any route other than its own twin after it, whatever that route's method; a route that names `:id` beside a part that
    spans segments that matched something, as `/files/:id/*`.
  - Next: `[id]` beside a catch-all segment that matched something, as `[id]/[...rest]`.
  - Nest: `:id` beside a wildcard that matched something, as `files/:id/*`.
  - Every framework: an id a file system may fold further than lower case does, as the long-s spelling of `secret.txt`,
    a ligature, a capital sharp s, or a name in decomposed form, and an id that holds a character some file systems
    drop, such as a zero-width joiner, a byte order mark or a soft hyphen; the Express middleware refuses those too.
  
  A route's own `:id` and a route's own wildcard are read as before. An id with a capital letter is now checked as sent
  and in lower case on every framework, each with the attributes `getResourceAttributes` loads for it, and both must
  allow, since a file system that folds case serves `secret.txt` for `SECRET.TXT`. A rule on such an id must name it in
  lower case, or the app passes `getResourceId`. The hint for a parameter the guard cannot place no longer says to name
  it `id`, which on a mount parameter checked the org id as the file id, and Hono's hint no longer says to end the route
  in `/*`, which made the id hold the rest of the path.
  
  **A request with no path, or a mount's own index page, is no longer the home page.** This is a security weakness that
  6.0.0 has. A request with no path was read as `/`, the type `root`, and so was the empty path below a mount point, as
  `/admin` under `app.use('/admin', mw)` on Express or `app.use('/admin/*', mw)` on Hono, so a grant on the home page or
  on one area's index opened them. Both are now refused. An app that grants such an index page must guard it with
  `iamGuard` and the type named. `iamDefaultResource(undefined)` gives the refusal type too. The Express gates' default
  answers now fall back to `statusCode`, `setHeader` and `end` on a plain `node:http` response, where they threw.
  
  **A pathless Nest route under a prefix is no longer the home page.** This is a security weakness that 6.0.0 has for a
  controller bound to a host. A controller with no literal path of its own was the type `root` under a RouterModule path,
  a global prefix, a URI version or a host, so a user who may read the home page read those routes, `:id` routes
  included. Such a route is `root` only at the root of the app now, and is refused elsewhere: give it
  `@IamAuthorize({ resource })`.
- a073c7b: **A Drizzle grant bound that no read can place now denies.** This is a security weakness that 6.0.0 has. A stored
  `startsAt` or `expiresAt` that read as `NaN` made its row inactive, which lifts a ban for good: a hand-written forever
  such as `'infinity'` or INT64 max in a SQLite integer column did it, and so did a Postgres bound past the range a `Date`
  holds. Such a bound now throws `IAM_DRIZZLE_TIMESTAMP_UNREADABLE` from every read and from the grant boundary. The
  Postgres reader takes only `DateStyle` ISO: the German and Postgres styles print a zone by name, and a POSIX zone such as
  `UTC-8` prints as `UTC`, so their bounds were read off by the offset. The grant boundary also names a bound that passed
  in the last second, so a grant that ended between the engine's two reads is no longer cached as live for a full TTL. An
  app that runs Postgres sessions in another `DateStyle` must set `DateStyle` to ISO; a row holding a forever must hold a
  real date or `NULL`.
  
  **A Drizzle grant whose start is still ahead is held like an active one.** This is a security weakness that 6.0.0 has.
  Such a grant was taken for an elapsed one, deleted and written again with whatever window the next call named, so a
  booked ban could be replaced by a one-second one. An exact repeat is now a no-op and any other window or bag throws
  `IAM_ASSIGN_GRANT_HELD`. Only a grant whose end has passed is cleared. Nothing to change.
  
  **Drizzle compares role ids, policy ids and scopes exactly on every dialect.** This is a security weakness that 6.0.0
  has. On a `citext`, `collate nocase` or `uuid` column of an app's own, a grant at another spelling of its scope or role
  was stored folded and reported done, while the engine matches roles and scopes exactly, so the check never saw the ban.
  A replace import deleted a deny whose id changed only in case, and a merge of `p1` and `P1` kept the allow. Such grants
  are now refused with `IAM_ENGINE_PARAM_INVALID`, reason `collides`, and a row the write stored in another spelling is
  deleted again. A policy or role stored only under another case reads as absent, a save or delete under another case is
  refused, and `idsKeptAsOne` asks Postgres and SQLite too, so such an import is refused before any write. Batches
  compare their subjects as the column does before they write, and credit a row the column matched in another spelling.
  An app whose ids differ only in case on such a column must rename them; a `uuid` column must be given lower-case ids.
  
  **A Drizzle grant keeps the window and bag it asks for, or is refused.** This is a security weakness that 6.0.0 has. A
  window or a bag on a table without that column was dropped and the grant stored permanent, so "admin for one hour" was
  admin forever; a bag on a grant with no scope was stored where no read returns it. Both are now refused with
  `IAM_ASSIGN_OPTIONS_UNSUPPORTED`. A bound outside years 1 to 9999, or one a column of whole seconds would move by up to
  999 ms, is refused with `IAM_ASSIGN_WINDOW_INVALID_DATE` instead of a raw driver error. `attributes: null` is taken as no
  bag, where it wrote the grant and then threw. An app on tables without the window columns must add them or stop passing
  windows.
  
  **Large Drizzle grant and revoke batches stay under the driver's limits.** This is a weakness that 6.0.0 has. A batch over
  SQLite's 32,766 bound parameters, Postgres's 65,535 or SQLite's expression depth failed with a raw driver error after
  the adapter had cleared ended grants. Batches are now split into statements under those limits. A batch refused after
  its insert deletes the grants it stored, a revoke with no scope is credited before the narrower rows it covers, and
  both name only key columns in `RETURNING`, so a write that landed is never reported failed. Nothing to change.
  
  **A Drizzle scope move keeps the grant it moves.** This is a security weakness that 6.0.0 has. A move onto a scope that
  already held the grant dropped the moved row, so a ban ending tonight moved onto a grant that never ends became that
  grant, and a booked ban at the target was deleted to make room. The move is now refused with `IAM_ASSIGN_GRANT_HELD`
  when any held row at the target differs from any source row, and drops the source only when they match. It clears only
  target rows whose end has passed, by their id, so a grant stored there meanwhile stays, and on Postgres and MySQL it
  reads with `FOR UPDATE` inside one transaction. It answers `false` when its write touched no row, as after a racing
  revoke, so no `role.scope-changed` event names a grant that is gone. Without `ops.isNull` it throws
  `IAM_ENGINE_INVALID_CONFIG`, where every move answered `false` while the engine reported it applied. A move to no scope of
  a grant with a bag, and a target scope holding U+0000 or a leading U+FEFF, are refused. An app must pass
  `ops: { eq, and, isNull, or }`. On SQLite, and on drivers with no transaction such as neon-http, run the move inside
  `engine.withTransaction` to make it atomic.
  
  **A SQL write onto a corrupt attribute bag no longer drops its deny keys.** This is a security weakness that 6.0.0 has.
  A bag the read refuses, a nested value 6.0.0 stored or a hand edit, was merged onto `{}` by the next write of any key, so
  a `suspended` beside it was erased and the user let in. Drizzle and Prisma now refuse such a write with
  `IAM_ATTRIBUTES_CORRUPT`, unless it names every key the read refuses: then the keys that still read are kept. A bag that
  does not parse, or is no object, is repaired by hand. An app with such bags must repair them before it writes to them,
  or write `null` to each nested key.
  
  **A SQLite BLOB in an attribute column reads as corrupt.** This is a security weakness that 6.0.0 has. node:sqlite hands
  a BLOB over as bytes, which read as a bag of byte indices, so the deny on `suspended` missed with no report and the next
  write erased it. A stored bag now reads only as a plain object: a BLOB bag throws `IAM_ATTRIBUTES_CORRUPT`, and a grant's
  BLOB bag is reported and dropped. Nothing to change, unless such rows exist: they must be written as text.
  
  **An attribute key or value that a store would refuse or cut is refused before the write.** This is a weakness that
  6.0.0 has. U+0000 or half a surrogate pair failed the whole write on Postgres or MySQL with raw driver text, a suspension
  sent in the same call with it, and node:sqlite cut such text short. Every adapter now refuses it with
  `IAM_ATTRIBUTES_INVALID`, reason `not-storable`, naming the key. Drizzle's `setSubjectAttributes` also refuses a subject id
  holding U+0000 or U+FEFF. An app must strip such text from attribute values.
  
  **A Postgres attribute write no longer loses a write that ran at the same time.** This is a security weakness that 6.0.0
  has. The read, merge and upsert lost a suspension written at the same moment as a subject's first bag, and no row lock
  reaches a row not yet there. On a `jsonb` bag column with `json: 'native'`, Drizzle now merges in the upsert itself, and
  a bag kept as a jsonb string merges as the object it holds. Every Drizzle JSON value on Postgres is written as its JSON
  text cast to the column's type, so bun-sql stores objects a GIN containment search finds, not strings. Prisma keeps its
  read, merge and upsert: run concurrent attribute writes there in a Serializable transaction with a retry.
  
  **Drizzle on `withReplicas` writes against the primary.** This is a security weakness that 6.0.0 has. The attribute merge
  read the replica's bag, which lacked the suspension the call before wrote, and a grant cut short during the lag read "no
  grant" and stayed permanent. Every write, and each read it depends on, now goes to `$primary`. Checks still read the
  replica and the engine caches that answer for `cacheTTL`: give the adapter the primary where that lag is not acceptable.
  
  **The Drizzle adapter reads its options by name and refuses an unknown one.** This is a security weakness that 6.0.0 has.
  `withClient` rebuilt the transaction adapter from a spread of the caller's config, so a config built from a class or
  `Object.create(defaults)` fell back to dialect `pg` and `json: 'native'` inside `withTransaction`, and on an unmigrated
  MySQL table `ALICE` read `alice`'s grants. A misspelt `dialect` or `json` fell back the same way with no error. The
  constructor now reads each option by name and throws `IAM_ENGINE_INVALID_CONFIG` for an unknown option, a missing `db`,
  `tables` or `ops`, and a `dialect` or `json` it does not speak. An app must remove any other key from the config.
  
  **Prisma checks every value a MySQL varchar(191) column would cut.** This is a security weakness that 6.0.0 has. Only the
  import's row check counted, so a longer subject id, role id, scope or actor on a grant, a scope move, a save or a bag was
  cut by the database, which could fold two grants into one or move a ban to a shorter scope. Each is now refused with
  `IAM_ENGINE_PARAM_INVALID`, reason `too-long`, counted in characters as MySQL counts them, so an id of 191 astral
  characters fits where it was refused. Nothing to change.
  
  **A Prisma scope move onto a held scope keeps the target grant.** This is a security weakness that 6.0.0 has. The move
  deleted the target row and then updated the source, so a crash or a check between the two found the grant at neither
  scope, and a revoke of the source between them took the subject's last grant. The move now deletes the source and keeps
  the target. Nothing to change.
  
  **Prisma refuses a grant or a bag the column keeps under another id.** This is a security weakness that 6.0.0 does not
  have. A Postgres `uuid` subject column stores a capitalised id in lower case, so a ban given to such an id was stored,
  reported done and never read. The row is now deleted again and the write refused with `IAM_ENGINE_PARAM_INVALID`, reason
  `collides`. A `uuid` column must be given lower-case ids.
  
  **Prisma grant batches no longer leave rows the engine was told were not written.** This is a weakness that 6.0.0 does not
  have. A batch whose role was deleted right after it committed was refused with `IAM_ROLE_NOT_FOUND` but kept its other rows,
  with no event for them; those rows are now taken away too. Where `$transaction` refuses an interactive transaction, as
  Neon's HTTP adapter and the old Data Proxy do, every batch threw; it is now written row by row, and a refused row takes
  back the rows the call wrote before it, so the batch is atomic only where interactive transactions run. Inside a
  transaction of the app's own, a grant another connection committed meanwhile now throws an error that asks for the
  transaction to run again, where MySQL threw a misleading `collides` and Postgres raw text. An app must retry its
  transaction on that error.
  
  **A Drizzle grant key over what a Postgres index holds is refused before the write.** This is a weakness that 6.0.0 does not
  have. Each part passed its column's check, and Postgres refused the key they make together, or a long subject id alone, with a
  raw 54000. A grant, a scope move and a bag now refuse it with `IAM_ENGINE_PARAM_INVALID`, reason `too-long`, and a 54000
  at a grant write gets the same code. Nothing to change.
  
  **Drizzle's `deleteRole` finishes across a role saved and saved back.** This is a weakness that 6.0.0 has. A `saveRole`
  that changed a role just before the rewrite's write and back just after looked like a row that cannot compare, so the
  call gave up and left that role's edge to the deleted role. The rewrite now compares `updatedAt` too and writes such a row
  again. Nothing to change.
  
  **MySQL tables fill `created_at` and `updated_at` in UTC.** This is a weakness that 6.0.0 has. The `CURRENT_TIMESTAMP(3)`
  default wrote the session's local time, while drizzle writes and reads UTC, so on a host not on UTC a grant's
  `created_at` was off by the zone. Both default to `UTC_TIMESTAMP(3)` now. An app on MySQL must generate a migration,
  which sets the new default on existing tables.
  
  **The Prisma adapter's example writes through the engine.** It called a `createRole` that does not exist and wrote past
  the engine's caches; it now saves the role with `engine.withTransaction(tx).admin.saveRole`.
- 4046e7e: **An engine config built from a class or from `Object.create(defaults)` keeps every option.** This is a security
  weakness that 6.0.0 has inside `withTransaction`. The engine copied its config with a spread, which keeps only own
  enumerable keys, so a config class with getters, such as a Nest config service, or one that inherits its defaults lost
  `scopeMode`, `scopeCombine`, `hooks`, `invalidator` and `cacheTTL`. Each default left in place could widen access:
  `scopeCombine` fell back to `'union'`, which hands a subject every ancestor scope's roles, a `hooks` getter that added a
  ban never ran, and with no invalidator a peer kept a revoked grant. In 6.0.0 the engine read its own fields by name,
  but each transaction's engine was built from a spread of the config and lost the same options. Now the engine reads
  each option once, by name, wherever the config holds it, own, a getter, or inherited, and never from
  `Object.prototype`; every transaction's engine is built from that copy. Nothing to change.
  
  **The engine refuses a config key it does not read.** This is a security weakness that 6.0.0 has. A misspelt key, such
  as `scopecombine`, `cacheTtl` or `invalidatr`, a hook written at the top level instead of inside `hooks`, or an engine
  option written on `createIam`'s input was ignored, and the default it left in place could allow: a misspelt
  `scopeCombine` handed a subject every ancestor scope's roles, and with `cacheTtl: 0` a grant revoked in the store by
  another process stayed cached for 60 s.
  TypeScript catches such a key only in an object literal written at the call. Now `new IamEngine`,
  `access.createEngine` and `createIam` throw `IAM_ENGINE_INVALID_CONFIG` with the key as `field` and the option it was
  most likely meant as in a new `nearest` field, and `null` for `scopeMode` or `scopeCombine` is refused rather than
  read as the default. If your config is a class, a field or getter on it that is no engine option, such as an injected
  service kept as a field, is refused too: make it a `#private` field, or pass the engine a plain object of options. A
  config spread from a wider object must leave the other keys out, and `createIam` takes only `actions`, `resources`,
  `scopes`, `roles` and `context`.
  
  **A misspelt hook, or a hook that is not a function, is refused.** This is a security weakness that 6.0.0 has.
  `hooks: { beforeEvaluat }` was accepted and never called, so a deny the hook was meant to feed never fired, and a hook
  that is no function failed only when it was called. Now the constructor refuses a hook name the engine does not
  call, naming the nearest one, and a hook that is neither a function nor `undefined`, with `IAM_ENGINE_INVALID_CONFIG`
  and `field: 'hooks.<name>'`. If your hooks object is a class, every method on it is taken as a hook: move a helper
  method off it.
  
  **A list with a hole gets one answer on every path.** A list built by index with a slot never filled, such as
  `labels[1] = 'public'`, was read as a list by `can()`, which skipped the hole and allowed, while `explain()`, and the
  same engine once it had a `beforeEvaluate` hook, denied. 6.0.0 read such a list as a list on every path. Now no path
  does: a hole holds no value, so a condition on the attribute fails as it does on any value of no attribute type. Build
  attribute lists without holes.
  
  **The drizzle-orm peer range starts at 0.30.5.** The three shipped Drizzle schemas call `$onUpdate`, which first ships
  in drizzle-orm 0.30.5, so on 0.30.0 to 0.30.4, which the range admitted, importing a schema throws and the app never
  starts. 6.0.0 has the same range. If you are on one of those releases, upgrade drizzle-orm.
  
  **The fail-open warning is reported once per process.** Under `allowFailOpen`, every `withTransaction` built an engine
  that printed the warning again, which 6.0.0 did too, and buried other warnings. It is now printed once, by the first
  engine configured with `defaultEffect: 'allow'`, as the development-mode warning is. A log alert that counted those
  warnings now sees one.
  
  **The type docs say what the code does.** The `'and'` row of `PolicyCombine` said every policy must allow. A policy
  with no rule for the pair does not vote, the roles' policy included, so where no role grants a pair a policy's allow
  decides alone, and deleting a role or its last grant of such a pair grants it to every subject the policy matches; the
  hover now says so. The permission map type now says a missing key was not checked, so read a key with `=== true` or a
  client's `can()`, never `!== false` or `in`. `before` and `after` take a finite number or date text, not any ISO-8601
  string, and a rule's `priority` is required.
- f5d0c88: **A condition group with two keys is refused.** The engine read the first of `all`, `any` and `none` in a group and
  passed over the rest. Written as one group, "owners may edit, except drafts" is `{ all: [isOwner], none: [isDraft] }`,
  and owners could edit their drafts, because the `none` never ran. No error was reported, in either mode, and `explain()`
  gave the same wrong answer. The compiled table read such a group the same way, so `{ all: [], none: [x] }` became an
  allow with no condition at all. The save path, `validatePolicy`, `validateRole` and the built-in database adapters
  already refused these groups. So this affected rows that reached the engine without them: a memory adapter seed,
  `loadPolicies` or `loadRoles`, a custom adapter, or a row written around the library.
  
  Now three shapes throw `IAM_CONDITION_GROUP_INVALID`, the shapes the validators refuse. A group with more than one of
  `all`, `any` and `none` has `reason: 'several-keys'`. A group with another key beside its one, such as a typo like
  `nnone`, has `reason: 'unknown-keys'`. A condition that also carries one of the three has `reason: 'leaf-and-group'`.
  The interpreter, the compiled table, `explain()` and the `iamEvaluate` functions all refuse them. A rule that holds one
  is refused like any other rule the engine cannot read: its policy denies when it has a deny rule, and otherwise votes
  its default effect. A role permission that holds one grants nothing, and `onPolicyError` reports it.
  
  **Check before you upgrade.** A policy or role that relied on the first key winning in silence is now refused, and must
  be rewritten with nested groups, such as `{ all: [isOwner, { none: [isDraft] }] }`. To find such rows, run
  `engine.preload({ validator: true })`, or `validatePolicy` and `validateRole` over your store. The type of a group now
  rules out a second key as well, so TypeScript flags a group written with two keys when it compiles. With
  `exactOptionalPropertyTypes` off, which is TypeScript's default, code that narrows a group with `'all' in group` must
  test `group.all !== undefined` instead, because `in` no longer narrows it to the list. Two shapes the engine refuses
  still compile: a second key set to `undefined`, as in `{ all: [x], any: undefined }`, unless that option is on, and a
  condition in a list that also carries `all`, `any` or `none`.
  
  **An item in a list that is not an object is refused by its code.** `null`, `undefined`, a string or a number as an
  item of `all`, `any` or `none`, such as `{ all: [null] }`, threw a bare `TypeError`. It granted nothing, but
  `onPolicyError` got an error without a code. It now throws `IAM_CONDITION_GROUP_INVALID` with `reason: 'unknown-keys'`,
  as a group that is not an object does, in the engine, `explain()` and the `iamEvaluate` functions. A hole in a list,
  such as `{ none: [ , ] }`, was passed over, so `{ all: [ , ] }` and `{ none: [ , ] }` were true for every request, and
  an allow written with one let everyone through. A hole is now refused the same way. Only code makes a hole, JSON never
  does, and the validators already refused all of these, so this concerns the same rows as above.
  
  **What the checks cost.** Reading every key of a group costs time when a policy is first indexed: about 10 to 12
  microseconds more for a policy of 100 rules, each with `{ all: [] }`. `bun run bench evaluate` shows it as 30 against 18
  microseconds. It is paid once each time a policy is loaded, not on a check. A check costs about what it did in 6.0.0,
  and one that meets conditions allocates about 40 percent less.
  
  **A deeply nested role no longer denies every check in development.** Development mode builds a policy from your roles
  and freezes it. The freeze recursed without a bound, so a role nested about 2,500 groups deep, from an adapter that does
  not validate on read, overflowed the stack. Every check, for every person, then denied. The freeze now stops at the depth
  the evaluator reads, so such a role fails its own grant and nothing else, as it already did in production. A memory
  adapter seed that deep is refused by its constructor instead.
  
  **A refused `matches` pattern costs the guard once.** The engine kept only the patterns it accepted, so a refused one, from
  a row that skipped the validator, went through the whole guard again on every check that met it. The slowest take the
  guard tens of milliseconds each time. A pattern that does not compile is now refused before the guard runs, in
  microseconds, and the slowest known are of that kind. A refused pattern is kept beside the regex cache, and each engine
  keeps its own. Each cache keeps the first 256 refused patterns it meets and then takes no more, so one met after that is
  still judged on every check that meets it. To find such rows, run `engine.preload({ validator: true })`, or
  `validatePolicy` and `validateRole` over your store. `iamClearRegexCache()` clears the process-wide refusals along with
  the cache.
- 2c9fd69: **The server docs no longer take the scope from a header the client sends.** The Express, Hono and Nest pages and the
  server reference read the scope from an `x-org-id` or `x-tenant` header, while the guards check a record by its id
  alone. A member of one org could name that org and pass the check for a record of another org, unless the handler looked
  the row up inside the org itself. The samples now take the scope from the session. The docs say that a scope the request
  names, in a header, the path, the query or the body, is only a claim, and that the record must belong to the scope it is
  checked in. The `getScope` comments your editor shows say so as well, and no code changes. If you copied one of those
  samples, take the scope from your session, and check that each handler loads the record inside the org the check ran in,
  or that a policy denies when the record's org differs from `$scope`. `SECURITY.md` has a new section on this, "Scope
  sourcing".
  
  **One id per file holds only where the file system tells every spelling of a name apart.** The server overview promised
  one id per file however the path is written. That holds for slashes and dots only. macOS and Windows ignore case, and so
  do some Linux mounts, such as a CIFS share, a vfat or exFAT disk, an ext4 casefold folder or a folder Docker mounts from
  a Mac. macOS also ignores Unicode normalization. So `SECRET.txt` opens `secret.txt` under another id, and a deny on
  `/secret.txt` misses it. The docs now key such rules on the file's record id, or on its real path with each name checked
  against what its directory lists. `fs.realpathSync.native` alone is not enough on Linux, where it keeps each name as the
  request spelled it. A hard link is a second real path, so only the record id covers it. If you serve files from macOS,
  Windows or such a Linux mount with rules on the file's path, check which id your rules name.
  
  **A Next middleware rule does not see where a rewrite goes, and never gates a server action.** Middleware runs before
  the rewrites in `next.config`, so a `/admin` rule does not cover the admin page that a rewrite serves at `/dashboard`,
  nor a route handler that a rewrite reaches. Nor does a rule guard a server action: Next runs an action posted to any
  page whose Server Components import its module, not only to its own page. The Next page and the server reference now
  say so. If your app rewrites a path to a guarded page or route handler, give each rewrite source a rule of its own
  inside the middleware's `matcher`, or check where the code runs: in the page with `checkIamAccess`, and in a route
  handler with `withIamAccess`. Check inside every server action with `checkIamAccess`, on the org or row it takes.
- 57e4690: **A Drizzle move to the scope a grant already has no longer deletes it.** `updateAssignmentScope` with the same
  `fromScope` and `toScope` took the grant for the row already at the target, deleted it, and returned `true`. So
  `engine.admin.updateAssignmentScope('alice', 'editor', 'org-1', 'org-1')`, or a `moveRoleScopes` row that changes
  nothing, took the role away. This happened on every dialect, in 6.0.0 too. The grant now stays as it is, and the actor,
  when one is named, lands in `updated_by`. The memory, file and Prisma adapters already kept it. If your app may have
  made such a move on Drizzle, check the grants of the subjects it moved, and grant again what is missing. A
  `role.scope-changed` event whose `fromScope` and `toScope` are the same, or both absent, marks one.
  
  **A move to a scope that the column takes for the grant's own no longer deletes it either.** On a scope column that
  ignores case, `updateAssignmentScope('alice', 'editor', 'org-1', 'ORG-1')` found the grant itself at `ORG-1`. On
  Drizzle it deleted the grant as one already held there, and returned `true`. On Prisma the delete at `ORG-1` took the
  grant, and the move returned `false`. That is a Postgres `citext` or a SQLite `COLLATE NOCASE` column of your own, and
  on MySQL a table made before 6.1.0, with either adapter. MySQL's default `utf8mb4_0900_ai_ci` also takes a scope with
  an accented letter for the same scope without the accent, and a collation that pads, such as `utf8mb4_unicode_ci`, the
  one Prisma makes, or `utf8mb4_general_ci`, takes `org-1 ` with a trailing space for `org-1`, so those moves lost the
  grant as well. This happened in 6.0.0 too. Both adapters now tell the rows at the target from the source row by the
  grant each row stores, so the grant stays, and takes the scope as written. If your app may have moved a grant to a
  scope that differs from its own only in case, accents or trailing spaces on such a column, check the grants of those
  subjects, and grant again what is missing. On Drizzle, a `role.scope-changed` event whose two scopes differ only in
  case, accents or trailing spaces marks one. On Prisma the move reported `false`, so the engine sent no event: look in
  your app's own records of the moves.
- 2fc6a4f: **`authorize()` now matches roles reached through `inherits` in `targets.roles`, for allows and denies alike, as `can()` always did.**
  It took the subject you built as it was, so a policy that targets a role, or a condition on `subject.roles`, saw only
  the roles you listed. A deny on `viewer` did not stop a subject you gave `['editor']`, where `editor` inherits
  `viewer`. This affects any app that builds the subject itself, such as one that projects a session into it as the
  duck-auth guide does, and that has a policy on a role another role inherits. `authorize()` now adds every role the
  given ones inherit, from the role list the engine loads, and with a scope it does the same for each of
  `subject.scopedRoles`, each inherited role held at its own declared scope, as `can()` does. So an inherited role that
  declares a scope of its own is held at that scope even when none of the scoped roles you passed is in it, and its
  permissions and the policies that target it apply there. Say `editor` inherits `org2-admin`, declared at `org-2`, and
  you pass `editor` in `org-1` only: a check in `org-2` now gets what `org2-admin` grants. Look for roles that inherit a
  role scoped elsewhere. Under `scopeCombine: 'override'` an inherited role held at a scope narrower than the grant that
  confers it displaces that grant there, as in `can()`, so a deny that targets the conferring role no longer applies there
  in `authorize()` either. The roles you gave keep their places and the inherited ones come after them, and
  `beforeEvaluate` sees them. Roles that are not a list of text are still left for `beforeEvaluate` to repair, and what it
  returns gets the inherited roles too. With no `beforeEvaluate`, a subject whose roles inherit nothing is passed on as it
  was. Check your allow policies too: one that targets an inherited role applies now, as it does in `can()`. A subject
  holding a role more than 32 levels below another is denied, and `onError` gets `IAM_INHERITANCE_TOO_DEEP`. If you closed
  the roles yourself with `resolveEffectiveRoles`, you may stop. A production check still allocates no more than in 6.0.0,
  and most allocate less, as the engine no longer calls the step that fires `afterEvaluate`, `onDeny` and `onMetrics` when
  none of them is wired. In `authorize()` a subject whose roles inherit others gets a new role list, and with a scope new
  scoped roles. For a scoped role that inherits another, a production `authorize()` still allocates a little less than in
  6.0.0, 3,690 bytes against 3,850, and takes about a sixth longer, as it holds the inherited role that 6.0.0 dropped.
  With nothing cached, as at `cacheTTL: 0`, `authorize()` reads the role list once, as 6.0.0 did, and closes the subject
  over it. It then allocates about an eighth more than in 6.0.0 and takes about a tenth longer, as it checks the lists it
  loads and works out every place an inherited role is held. With `beforeEvaluate` wired too, it reads the list before the
  hook, to close the roles the hook sees, and again after it, so a write that lands while the hook runs applies to the
  check. It then allocates about three fifths more than in 6.0.0 and takes about seven tenths longer.
  
  **`explain()` and `policyCombine: 'first-applicable'` refuse a role and policy set too large for the table.** Past a
  million action and resource pairs, building the compiled table throws `IAM_TABLE_TOO_LARGE` and every check is
  denied. `explain()` builds no table, so it answered such a set anyway and could report as allowed what every check
  denied. So did each check under `'first-applicable'`, which has no table. Only development is affected, and only rows
  written outside `engine.admin` get there. `explain()` now throws `IAM_TABLE_TOO_LARGE`, and `'first-applicable'`
  denies every check with it and reports it once, as the table build does.
  
  **In development, a write to a decision no longer changes later checks.** The `rule` on the decision that `check()` and
  `authorize()` return, and that `afterEvaluate` and `onDeny` get, was the cached policy's own rule, and so were the rules
  in an `explain()` trace. A hook or a caller that wrote to it, such as one that redacts condition values before logging
  them, changed every later verdict for every subject until the policies were loaded again. A hook that wrote
  `decision.allowed` also changed what `check()` and `can()` returned. Now the caller gets a copy, and the hooks share one
  of their own. A rule, a group or a condition that your adapter made of a class, such as an ORM's model, is copied into a
  plain object too: its own fields, and those the engine reads of it, also through the getters of its class. Its methods
  are not on the copy, so a hook that called one must read the field instead. An object of a class in `metadata` is kept,
  unless a condition holds it too. The verdict, and whether `onDeny` fires, come from the engine's own result. So in both
  modes `onDeny` now fires on every deny, also when an `afterEvaluate` hook wrote `allowed`, where production used to skip
  it. Production returns what it returned before. The caller's copy is made as part of the evaluation. A rule that cannot
  be copied, such as one whose adapter reads a column in a getter that throws, makes `check()` and `authorize()` deny with
  `failure: 'evaluation'`, and `onError` gets the error. 6.0.0 made no copy, so such a rule decided as any other.
  `explain()` throws the error. `can()` copies nothing for itself, so it answers from the verdict, and `permissions()`
  does the same. There such a rule fails only the hooks' copy: neither hook fires, and `onError` gets the error once per
  check.
  
  **A subject the hooks cannot copy is reported to `onError`.** A subject whose adapter reads an attribute in a getter
  that throws cannot be copied for the hooks. The copy that `onError` was to get then threw inside the hook's wrapper, so
  `onError` was never called and the console blamed it, and `permissions()` rejected with the getter's error. 6.0.0 did
  the same. Now `onError` gets the error with a subject that holds the id and the roles alone, for that check's other
  errors too, and `permissions()` resolves. A check that was evaluated keeps its verdict, and neither `afterEvaluate` nor
  `onDeny` fires for it. With `beforeEvaluate` wired the check is denied, as before, since the hook's copy is what gets
  evaluated.
  
  **A role scoped to a value that starts with `$` covers what is below it at any length.** In `'hierarchical'` mode,
  `rolesToPolicy` tested what is below such a scope with a `matches` pattern, and a pattern is refused past 128
  characters, as is an input past 2,048. The table compares the text and allowed. So in development such a check was
  denied with `IAM_ENGINE_INTERPRETER_DISAGREEMENT`, and `explain()` reported a deny, for an 88-character `$` scope or a
  request scope over 2,048 characters. Production was right. The test now compares text, with a value marked in memory
  as not a reference. A copy of the generated policy made through JSON or `structuredClone` loses that mark and reads
  the value as a reference again. That value is the scope and a `.`, a path with an empty segment, which now resolves to
  nothing (see below). So such a copy denies below the scope, where the pattern 6.0.0 wrote allowed. If you store what
  `rolesToPolicy()` returns, build it again from the roles when you load it.
  
  **A `$` reference with an empty segment resolves to nothing.** This holds for every condition, as for the copy above. A
  value such as `$resource.attributes.tenant.` or `$subject..id` read the field named `''`, and now makes its condition
  Indeterminate, so a policy with a deny rule denies and `onPolicyError` is called. `resolveConditionValue` returns `null`
  for one. A presence test (`exists`, `not_exists`) reads no value and is unchanged. `validatePolicy` now warns about such
  a reference with `UNRESOLVABLE_VALUE`. Look for a condition value that starts with `$` and ends with `.` or holds `..`.
  
  **A condition field with an empty segment is Indeterminate too.** A field such as `resource.attributes.tenant.` read the
  key named `''`, which the request supplies. So `deny if resource.attributes.tenant. neq 'acme'` let a resource with
  `tenant: { '': 'acme' }` through. 6.0.0 did the same. Now such a field reads nothing, as such a reference does, and its
  condition throws `IAM_CONDITION_OPERAND_TYPE` for every operator, presence tests included, in the table and in the
  interpreter alike. So a policy with a deny rule denies, any other votes its `defaultEffect`, and `onPolicyError` is
  called. `resolve()` returns `null` for such a path. `validatePolicy` warns about such a field with `UNRESOLVABLE_FIELD`,
  and the engine reports it once when it loads the policy. Both now say that the condition is Indeterminate. Look for a
  condition field that starts or ends with `.` or holds `..`.
  
  **An adapter method that throws before it returns a promise no longer leaves a rejection that nothing handles.** The
  engine started the `adapterTimeoutMs` timer before it called the adapter. When a method of an adapter of your own threw
  at once, such as one that checks its connection first, the check still failed closed, but the timer ran on, and when it
  ran out it rejected a promise that nothing held. Node ends the process on that by default, so an outage of the store
  could end the app a few seconds later. 6.0.0 did the same. The timer now starts once the call has returned, and a method
  that throws at once gives back a rejection, so it leaves no timer behind. The reads started beside it in the same load
  are held now too: one that then failed was a rejection nothing handled as well, and ended the process. A
  `getSubjectGrantBoundary` that throws at once now goes on as one that rejects: the check answers with the roles the load
  read, and the subject is not cached.
  
  **An admin write that lands after `adapterTimeoutMs` no longer leaves the old answer cached.** The engine clears its
  caches and publishes when the call times out, but the write can still land later. A check run in between cached the old
  rows again, on this engine and on every engine that heard the event, so a revoke that landed late kept its grant until
  `cacheTTL` ended. 6.0.0 did the same. When an admin write that timed out settles after all, fulfilled or rejected, the
  engine now clears every cache again and publishes `{ kind: 'all' }`. So each admin write that times out, as in an outage
  of the store, also drops every cache on every engine once it settles. An admin read gets no such clear.
  
  **An admin write that the adapter gave up on itself no longer leaves the old answer cached either.** An adapter with a
  timeout of its own can reject before `adapterTimeoutMs` runs out. On a write, the HTTP adapter's default `timeoutMs` of
  5,000 ties the default `adapterTimeoutMs`, whatever `retries` says, and wins when its first try goes out and `headers`
  is not a function. Any shorter `timeoutMs` wins. The engine then saw a plain failure and had nothing to wait for, and
  when the server applied the write
  afterwards, a revoked grant stayed cached on every engine until `cacheTTL` ended. 6.0.0 did the same. Now a write that
  fails with no coded refusal, or that settles late with one, is followed by one more clear of every cache, published,
  twice `adapterTimeoutMs` later, or 10 seconds when it is `0`. So in an outage of the store, each admin write that fails
  also drops every cache on every engine once more, and the checks after that read the store again. When the adapter gives
  up first, the write went out at most `adapterTimeoutMs` before, so a store still working on it may take three times what
  you allow one call. A coded refusal, such as `IAM_ROLE_NOT_FOUND` or a 4xx answer, applied nothing and gets no such
  clear, but an HTTP 5xx answer does, as a gateway that gave up may still see its store apply the write. Keep an
  adapter's own timeout for a write above `adapterTimeoutMs`. `IamHttpAdapter` sends a write again only when it cannot
  have reached the server, after a refused connection or a name that does not resolve, and never after a timeout or an
  answer, so for it that is `timeoutMs`, whatever `retries` says. Then the engine's timeout fires first, and its clear
  follows the write's own answer.
  The admin docs now say what to do after a write times out, and that a grant that timed out can land after a newer revoke
  and win in the store, which the caches then follow.
- 4dcfc02: **The Drizzle schemas load with `require()` on Node 18, 19 and 21, on Node 20 before 20.19 and on Node 22 before
  22.12.** 6.0.0 made the id of an assignment row with `uuid` 14, which ships ES modules alone. `require()` cannot load
  an ES module on those versions, so there `require('@gentleduck/iam/adapters/drizzle/pg')`, `mysql` and `sqlite` threw
  `ERR_REQUIRE_ESM`, though `engines` allows them. That hit a CommonJS app, and a TypeScript one compiled to CommonJS,
  the moment it loaded a schema. The package no longer depends on `uuid`. Each schema makes its UUIDv7 ids itself, as
  RFC 9562 lays them out, and the ids one copy of the module makes still sort in the order it made them. An app that
  loads both the CommonJS and the ESM build holds two copies. Their ids stay unique, but two that the two copies make in
  the same millisecond can sort out of order. Ids already stored stay as they are.
  
  **An app that imports `uuid` must now depend on it.** The package no longer installs `uuid`. An app that imported it
  without listing it in its own dependencies, because it came with `@gentleduck/iam`, may not resolve it after the
  upgrade. Add `uuid` to the app's `package.json`.
  
  **On Node 18 an `import` of a schema needs one flag to make an id.** Node 18 has no `globalThis.crypto` unless it starts
  with `--experimental-global-webcrypto`. Under `require()` the schemas take the random bytes from Node's `crypto` module
  instead. Under `import` they throw an error that names the flag when they make an id. 6.0.0 threw a
  `ReferenceError` there. Ids never fall back to `Math.random`.
  
  If you bundle the CommonJS build of a schema for a browser with webpack, it now warns that it cannot resolve `crypto`.
  The warning is harmless: a browser has `globalThis.crypto`, so that code never runs there.
- 30e06a4: **A failing Express hook no longer stops the process.** The Express gates and admin router called `onDenied`, `onError`
  and `onUnauthorized` without awaiting them or catching what they threw. Express 4 ignores the promise a middleware
  returns, so a hook that threw stopped the process under Node's default rule for an unhandled rejection. On Express 5 an
  async hook that rejected did the same, as an audit write to a sink that is down does. Every hook is now awaited and
  caught. A failing `onDenied` or `onUnauthorized` hands its error to `onError`, so the request gets a 500 by default, as
  on Hono and Next, and the default `onError` logs the hook's error with `console.error` first. A failing `onError` gets
  the default 500, and its error goes to `console.error` too. A hook that fails after it has answered keeps its answer.
  One that fails halfway through its answer has the response cut off, so the client is not left waiting. A hook or an
  extractor that throws a value with no text, such as an object with no prototype, no longer stops it either: turning that
  value into an error threw again inside the gate's catch. On every framework, `onError` now gets an `Error` that reads
  `a value that cannot be turned into text`.
  
  **An Express hook that sends nothing gets the default answer.** A hook that only logs, or only sets a status, left the
  request open until the client gave up. A hook may still answer after it returns, as `res.render` always does on
  Express 5 and as code that answers from a callback does, so the gate now gives it a second. If it has sent nothing by
  then, the gate sends 403, 401 or 500 for its outcome, as Hono and Next do. An answer that comes later than that is
  dropped and logged with `console.warn`, instead of throwing and stopping the process. A late `res.sendFile`,
  `res.download` or `res.render` is dropped too, and a callback given to it is called without an error, since Express
  would refuse the file, or hand a view it cannot find to its error handler, and close the connection. A file the hook
  started to send, or a view it started to render, within the second gets one more second. If one of your hooks answers
  more than a second after it returns, as one that waits on a slow callback can, it now loses its answer to the default:
  make the hook `async` and await that work, since the gate waits for an async hook. A stream keeps its answer only if its
  headers go out within the second, which they do with its first chunk. One whose first chunk comes later gets the
  default, and its `stream.pipeline` ends with `ERR_STREAM_PREMATURE_CLOSE`. The `stream/promises` form rejects with it,
  and left unawaited and uncaught, that rejection stops the process. A hook that streams must send its headers within the
  second, for example with `res.flushHeaders()` before it pipes, or await the pipeline in an `async` hook. A
  `stream.pipeline` to the response after the default went out throws `ERR_STREAM_UNABLE_TO_PIPE` inside the hook's own
  timer, where the gate cannot catch it, and that stops the process. Before a stream it starts that late, a hook must
  check `res.writableEnded`.
  
  **An admin `authorize` must return `true` or an actor to let a caller in.** The admin routers of all four frameworks
  took any truthy answer as a yes. In development mode `engine.check()` answers a decision object, which is truthy even
  when it denies, so `authorize: (req) => engine.check(...)` let every caller into the admin API. So did a Hono or Next
  `authorize` that answered a 403 `Response`, and a Nest one that returned `new UnauthorizedException()`. Now only
  `true`, or an object that names the caller, such as `{ id }`, admits. A bare string, a subject id included, admits only
  with `allowStringActor: true` on the router; see the entry "An admin `authorize` must say who acts". Anything else is refused with 401: a number,
  an array, a blank string, an `Error`, a boxed primitive such as `new Boolean(false)`, an object with an `allowed`, `ok`,
  `success` or `decision` field (a decision, a `Response`, a result object, an `explain()` result), and a plain object
  that is empty or holds only booleans (a `permissions()` map). The first such answer logs one `console.warn` that says
  what to return instead. If your `authorize` returns `engine.check(...)`, return `engine.can(...)`, which is a boolean in
  both modes, or `{ id }` when it allows. If it returns a number such as a database's `1`, compare it, as in
  `row.is_admin === 1`. If it returns your own user object and that object has one of those fields, or holds only
  booleans, it is now refused: return `{ id: user.id }` instead.
  
  **The Express, Hono, Next and Nest gates await an async extractor.** `getAction`, `getResource`, `getEnvironment`,
  `getScope` and `getResourceId` are typed as synchronous, but one that is `async` in plain JavaScript or through a cast
  handed the engine its promise, so the check was denied or ran without the value, and a promise that rejected stopped the
  process. Each is now awaited when it answers a promise, and a rejection reaches `onError`. One that answers
  synchronously still does not wait a turn. Checking the answers costs a few bytes per allowed check with a real engine,
  at most 21, on Next's `createIamNextMiddleware`, measured with each gate alone in its process; the server reference
  gives the numbers for every gate.
  
  **Nest awaits an async error builder before it throws.** The guard's `onUnauthorized` and the admin operations'
  `onUnauthorized`, `onForbidden` and `onError` return the error to throw. One that is `async` in plain JavaScript or
  through a cast threw its promise, which Nest answers with a 500, and a promise that rejected stopped the process. The
  error it resolves to is now thrown, and a builder that fails throws its own error.
  
  **The Nest guard awaits an async `getUserId`.** It read the promise as no subject, so every request got a 401, and a
  promise that rejected went unhandled. It now reaches `onError`, as on the other frameworks.
  
  **An async `getMutationActor` is awaited.** The admin routers read its promise as no actor, so every write was
  recorded as nobody's, and a promise that rejected stopped the process. It is now awaited, and one that rejects refuses
  the write, as one that throws already did.
  
  **An async `redactPath` is awaited before the audit hook runs.** The hook got its promise for `event.path`, and a
  promise that rejected stopped the process. The hook now sees the path it resolves to, and one that rejects is treated
  as a redactor that throws: the hook is skipped and the error goes to `onAuditHookError`.
  
  **An async `onAuditHookError` that rejects is caught.** Its rejection went unhandled and stopped the process. It now
  gets the same last-resort `console.error` as a sink that throws.
- 084013e: **The HTTP adapter no longer sends a write again after a 5xx, which could bring a revoked grant back.** This is a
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
- c2dc9de: **A save checks the copy it stores.** This is a security weakness that 6.0.0 has. `engine.admin.savePolicy`, `saveRole`
  and `import`, and the `savePolicy` and `saveRole` of every built-in adapter, checked the row they were given and then
  stored a copy of it. The memory and file adapters keep a `structuredClone`, and the Redis, HTTP, Drizzle and Prisma
  adapters send JSON. Both keep only an object's own enumerable data. A condition written as a class with getters, made
  with `Object.create`, or holding a key that is not enumerable passed the check and was stored without that data.
  
  What that did depends on the key. A grant whose `conditions` was a getter was stored with no conditions, and a policy
  whose `targets` was one was stored without them, so it applied to every request. Both read back as valid rows, on every
  adapter, and grant more than the row as written. A condition group came out as `{}`, which reads as no condition: the
  memory adapter, and the file adapter until it read its file again, let everyone through a rule meant for owners only.
  The other adapters refuse such a row when they read it, so their checks failed with `IAM_UNREADABLE_POLICY` or
  `IAM_UNREADABLE_ROLE` instead. This affected you if your code builds policies or roles from class instances or other
  objects that are not plain, and saves them. Rows written as plain objects, as the builders write them, were stored as
  written.
  
  Now each save copies the row, refuses it when the copy lost a key the row shows, validates the copy, and stores or sends
  that same copy. `engine.admin` hands your adapter the copy it checked, not your object. A refused row throws
  `IAM_VALIDATION_FAILED` with the issue `INVALID_TYPE` at the key the copy lost, and nothing is written. In `replace`
  mode, `import` refuses it before it deletes anything. A memory adapter seed is checked the same way, so a seed whose copy
  would lose a key throws from the constructor. The seed is still not validated otherwise, except that a row nested deeper
  than that check walks, 64 steps or about 30 condition groups, throws with `LIMIT_EXCEEDED`. No check reads that deep.
  
  **A save refuses an operand that JSON would write as `null`.** This is a security weakness that 6.0.0 has too. The
  validators accepted `NaN`, `Infinity` and `-Infinity` as a condition's operand, alone or in a list, and passed over a
  hole in a list. Every adapter but memory writes a row as JSON, which writes each of them as `null`: the Redis and HTTP
  adapters, the Drizzle and Prisma JSON columns, and the file adapter once it reads its file again. `eq null` and
  `in [null]` match a subject that lacks the attribute, so an allow on `subject.attributes.team` with `eq NaN`,
  `in [Infinity, 'eng']` or a list with a hole before `'eng'` was stored as a rule that also let in every subject with no
  team. The memory adapter answered the rule as written, so the same row decided differently by store.
  
  Now the validators refuse such an operand with the issue `OPERAND_TYPE_MISMATCH` at its `value`, so every save and
  `import` refuses it and nothing is written. The evaluator refuses it too, with `IAM_CONDITION_OPERAND_TYPE`, so a row
  seeded into the memory adapter past the validator is Indeterminate when a check reads it, as an operand of the wrong
  type is. A `$`-reference that resolves to such a value is refused the same way. A literal `null` is kept as it is.
  
  **A row that is not plain data is refused with its code.** 6.0.0 failed closed here, but without a code or a path. A
  save of a `Proxy`, or of a row holding a function or a symbol, threw the runtime's own `DataCloneError`. A `bigint` in
  `metadata`, or an object that holds itself, threw a bare `TypeError` from `JSON.stringify` on the five adapters that
  write JSON. Both came from the adapter, so in `replace` mode `import` had already deleted the stored rows it did not
  bring. Now each is refused with `IAM_VALIDATION_FAILED` and the issue `INVALID_TYPE` at the first such value, and
  nothing is written: `engine.admin` refuses it before it calls the adapter. The memory adapter refuses a row JSON cannot
  write too, so that it stores what the others store, and a memory adapter seed that no copy can be made of throws
  `IAM_VALIDATION_FAILED` from the constructor.
  
  **Check after you upgrade.** Stop every 6.0.0 process that writes to the store first, an admin API, an import or a script among them, and check once all of them run this version: a 6.0.0 process still writes the rows below, and the upgraded ones answer from them. A save that passed before can now be refused, if the row held getters, inherited keys or
  keys that are not enumerable, an operand JSON would write as `null`, or a value that is not plain data, as above. Write
  such rows as plain objects; a class whose fields are its own is fine. Rows already stored by 6.0.0 were stored as
  copies, so the lost data is not in them. Look for a condition group that is `{}`, and for a grant or a policy that lost
  its `conditions` or `targets`. `engine.preload({ validator: true })`, `validatePolicy` and `validateRole` refuse a group
  that is `{}`. A missing `conditions` or `targets` is valid, so compare those rows with the code that wrote them. A row a
  JSON adapter stored under 6.0.0 holds `null` where such an operand was, and `null` is a valid operand. Look for
  `eq null`, `neq null` and a `null` in an operand list, and compare them with the code that wrote them too.
- b5df843: **`drizzle-kit generate` now writes a first MySQL migration that MySQL takes.** With drizzle-kit 0.31, the unique index
  of the MySQL schema on `iam_assignments` came out with its `coalesce(scope, '')` quoted as column names. MySQL refused
  that migration with ERROR 1064, and `drizzle-kit migrate` stopped without a message and made no tables. So the Drizzle
  quick start gave a MySQL user no tables. This happened in 6.0.0 too. The schema now declares the expression so that
  drizzle-kit writes it right, and the index is the same. If you fixed that line by hand on 6.0.0, there is nothing to
  do: a migration generated over your 6.0.0 snapshot leaves the index alone. drizzle-kit still writes the line wrong in
  a migration that adds this index to a table that already exists, so write such a line by hand, as the Drizzle page
  shows. Use `drizzle-kit generate` and `drizzle-kit migrate` on MySQL, not `drizzle-kit push`: push makes the tables in
  an empty database, but once the index exists, every push stops with `Expected string, received null`, since
  drizzle-kit 0.31 cannot read the expression back. 6.0.0 had the same problem, and there push made no tables at all.
- 57b2d6b: **On MySQL, ids that differ only in case or accents no longer share grants.** The Drizzle schema left every id and scope
  column on MySQL's default collation, `utf8mb4_0900_ai_ci`, which ignores case and accents. So `ALICE` held the roles
  and read the attributes of `alice`, and so did a spelling with an accented letter. On a database whose default is
  `utf8mb4_unicode_ci` or `utf8mb4_general_ci`, as many made before MySQL 8 are, so did `alice ` with a trailing space.
  `revokeRole('DAVE', ...)` removed the grant of `dave`, and saving a role as `ADMIN` overwrote `admin`. This affects
  apps that keep their grants in MySQL, when two subjects, roles or policies can have ids that differ only that way, such
  as ids a user picks. The Drizzle adapter on Postgres and SQLite is not affected. Their shipped `text` columns compare
  exactly, and a table of your own there, such as one with a `citext` or an integer id column, keeps comparing ids as its
  columns do, for reads and writes alike.
  
  The eight id and scope columns now use `utf8mb4_0900_bin`, so `alice`, `ALICE` and `alice ` with a trailing space are
  three different ids. That collation needs MySQL 8.0.17 or later. On MySQL the adapter also checks every row it reads
  and keeps only the id it asked for, so a database that is not migrated yet stops sharing grants across spellings as
  soon as you upgrade. Where the row of another spelling cannot safely read as no row, the adapter refuses with
  `IAM_ENGINE_PARAM_INVALID` and `reason: 'collides'`. Reading attributes stored only under another spelling of the
  subject throws, so every check for that subject is denied. Saving a role, a policy or attributes, and deleting a role
  or a policy, throw while another spelling of the id is stored.
  On Prisma and Drizzle, half of a surrogate pair is not another spelling: the database keeps it as U+FFFD, so a delete
  or a scope move by either form reaches that row. So does a scope move on Redis, which moves a grant in one script that
  names the grant as given, and Redis keeps that as U+FFFD too. Without `eval` Redis refuses the move.
  Moving a grant to another scope throws while a grant of another spelling sits at either scope, and returns `false`
  when only another spelling holds the grant. Revokes still reach every spelling, and a grant that collides with another
  spelling is skipped, so migrate.
  
  **Migrate MySQL, and look for colliding ids before you upgrade.** Run the three queries under "Upgrading MySQL to exact
  ids" on the Drizzle adapter page. Rewrite the rows of one user or role stored under two spellings to the spelling your
  app passes, or delete them. Leave the rows of two users whose ids collide until the migration, as that page says.
  Rewriting them to one spelling would give one user the grants of the other. Check the spelling your app passes too. As
  soon as you upgrade, a spelling other than the stored one reads no grants, and every check for it is denied while its
  attributes are stored under the other spelling. After the migration those attributes stop applying, and a missing
  `suspended` can widen access. Then `drizzle-kit generate` writes the `ALTER TABLE` lines. Put `SET FOREIGN_KEY_CHECKS`
  around them and rebuild `uq_iam_assignments_subject_role_scope`, as that page shows. Without the `SET` lines
  `drizzle-kit migrate` prints no error, exits with code 1 and leaves 2 of the 8 columns changed; add them and run it
  again. Apply it, then check that every grant still has its role, as the last step on that page shows: with the checks
  off, MySQL does not check the foreign key again, so a grant that names its role in another spelling points at no role
  after the migration.
  
  **Prisma on MySQL had the same problem.** Prisma creates MySQL tables in `utf8mb4_unicode_ci`, which ignores trailing
  spaces as well, and Prisma cannot set a column's collation. The Prisma adapter now checks the ids of the rows it
  reads, on every database, as the Drizzle adapter does on MySQL. Grants of another spelling are skipped, and reading
  attributes, saving or deleting under another spelling of a stored id throws `IAM_ENGINE_PARAM_INVALID` with
  `reason: 'collides'`. A scope move throws it too while a grant of another spelling sits at either scope, and returns
  `false` when only another spelling holds the grant, of the subject, the role or the scope. 6.0.0 moved a grant stored
  as `EDITOR`, or at `ORG-1`, when asked to move `editor` at `org-1`. Revokes still reach every spelling until the
  columns change. The tables `schema.prisma` makes on Postgres and SQLite compare exactly, so nothing changes there. A
  column of your own that does not, such as `citext`, or a `uuid` column given an id in capitals, now gets those
  refusals. Use one that ignores case only if your app treats two spellings as one person: the lockout below can happen
  there too, and only a column that compares exactly ends it. The Prisma adapter page gives the SQL for a new migration,
  and the steps for tables that already hold rows: look for colliding ids before you upgrade, and once the migration is
  applied, check that every grant still has its role.
  
  **Until the migration runs, someone else can lock a user out.** On a MySQL table not yet migrated, with either adapter,
  a subject that has no attributes of its own is denied every check while attributes are stored under an id that differs
  from its own only in case or accents. On a table whose collation ignores trailing spaces, such as the ones Prisma makes
  or a Drizzle table made under `utf8mb4_unicode_ci`, a trailing space is enough. That includes checks that only test
  roles. Its own `setAttributes` throws the same refusal. In an app that lets people choose their ids, another user
  can cause this: sign up as `ALICE`, and once the app stores attributes for that id, `alice` is locked out if she has
  none stored. 6.0.0 read those attributes as hers, which is what this release fixes, and reading none could let her past
  a deny that tests one, so the adapter refuses instead. The migration ends it. If people choose their ids in your app,
  run it before the upgrade or in the same deploy. Deleting the other user's attributes is not a safe way around it: the
  app may store them again, and until then a deny that tests them no longer applies to that user.
  
  **Under 6.0.0, two users whose ids differ only in case or accents shared one bag of attributes.** On a table that
  ignores trailing spaces, so did two ids that differ only in those. 6.0.0 read and wrote the two ids as one subject, so
  the bag stored under one spelling may hold what your app set for the other user, such as a `suspended` an admin set.
  After the migration it belongs only to the id it is stored under. If an admin suspended `alice` while the bag was
  stored as `ALICE`, then after the migration `alice` is no longer suspended, and `ALICE` is. Right after the migration,
  set the attributes of both users again from your app's own records, deny attributes such as `suspended` first, and
  check their grants against those records too. Step 1 of "Upgrading MySQL to exact ids" on the Drizzle adapter page
  says how to find such pairs.
  
  **On MySQL, an id longer than 191 characters is refused instead of cut.** `assignRole` used `INSERT IGNORE`, which
  stored the first 191 characters of a longer subject id or scope. The grant went to whoever holds that prefix, and
  `revokeRole` with the same long id then removed nothing. Every Drizzle write now refuses an id, a scope or an actor
  longer than its column before it writes anything, with `IAM_ENGINE_PARAM_INVALID` and `reason: 'too-long'`. The limit
  comes from the column's type, so the Postgres and SQLite schemas, which use `text`, have none. The grant insert is now an
  `ON DUPLICATE KEY UPDATE` that changes nothing, so a repeated grant is still a no-op and every other error throws. A
  grant that a CHECK or the foreign key refuses, such as one for a subject id of only spaces, now throws where
  `INSERT IGNORE` skipped it.
  
  **Look for grants 6.0.0 already cut.** This lists the grants whose subject id or scope is exactly 191 characters, which
  may be a longer one cut short:
  
  ```sql
  SELECT id, subject_id, role_id, scope FROM iam_assignments
    WHERE CHAR_LENGTH(subject_id) = 191 OR CHAR_LENGTH(scope) = 191;
  ```
  
  Review every row, and revoke the ones your app did not mean, with the id as stored. The Drizzle adapter page has the
  same step under "Upgrading MySQL to exact ids".
- ca69cf6: **Deleting a role on Redis takes it from every holder, behind an ioredis `keyPrefix` and on a Redis Cluster too.**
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
- bb173f0: **A second invalidation in the same millisecond is no longer dropped as a replay.** With `secret` set, the Redis
  invalidator signs every envelope, and each node applies a signature once. The signed payload had no nonce, so one event
  published twice in the same millisecond was signed alike, and every peer dropped the second publish as a replayed
  envelope. Ordinary admin writes do that, such as revoking two roles of one person in a row, or assigning a new role and
  revoking the old one. A peer that had read the person between the two writes kept the state after the first one, a
  revoked role included, until its `cacheTTL` ran out. The publisher also logged its own echo as a replay.
  
  Every signed envelope now carries a `nonce` of 16 random bytes in its payload, so no two publishes share a signature.
  Receivers never read it and verify the payload as it arrives. Nodes on 5.13 and 6.0.0 accept the new envelopes and this
  release accepts theirs, so a rolling upgrade needs no flag. Until every node is upgraded, an old node's two identical
  publishes in one millisecond still count as one. A `replayed envelope (this signature was already applied)` drop while
  old nodes remain can be that case.
  
  **Two invalidators on one channel each report their own drops.** The 60-second window that coalesces drop reports was
  kept for the whole process, per channel. With two invalidators on one channel, such as one per engine, the first to drop
  a message used up the window, and the other's `onMessageDropped` heard nothing for 60 seconds. Each invalidator now keeps
  its own windows, one for inbound drops and one for publish failures, on the same schedule. Without the hook, such a
  process now logs one warning per invalidator instead of one per channel.
  
  **A captured envelope with its signature spelled another way is no longer applied again.** This is a weakness of 6.0.0.
  The replay check remembered each signature as it arrived, but one signature can be spelled in many ways that all verify.
  Hex reads `A-F` as `a-f`, and `Buffer.from(sig, 'hex')` reads a character above U+00FF by its low byte, so U+0161 reads
  as `a`, and about 248 characters read as each digit. Each spelling counted as a new signature, and there are far more of
  them than anyone could send, so anyone who can publish on the channel could apply one captured envelope again as often
  as they could send it inside the 30-second window, without the secret. The cap of 5,000 signatures per node bounded the
  memory this took, not the number of copies. It affected every app that sets `secret`. An envelope only clears caches, so
  the cost was load on the store, never a wrong allow. A `sig` that is not 64 hex digits is now dropped as
  `signature mismatch` before the HMAC is computed, and the check remembers the signature as the node computes it, so a
  copy with its `sig` in another letter case is dropped as `replayed envelope (this signature was already applied)`. Nodes
  on 6.0.0 and this release send lower-case hex and keep accepting each other's envelopes, so nothing changes in a rolling
  upgrade. If such drops come in volume, someone is repeating captured envelopes on your channel: tighten the Redis ACL.
  
  **A copy of an envelope from a node whose clock runs ahead is no longer applied again.** This is a weakness of 6.0.0. A
  node remembered each signature for 30 seconds after it arrived, but it checks the window against the envelope's `ts`. An
  envelope from a node whose clock ran 10 seconds ahead still passed the window for 40 seconds after it arrived, so a copy
  sent in the last 10 of them was applied again, without the secret. The further ahead the clock, up to the 30 seconds the
  window allows, the longer that gap. A node now keeps each signature until its envelope can no longer pass the window: 30
  seconds after its `ts` or after it arrived, whichever is later. As above, the cost was load on the store, never a wrong
  allow. Kept longer, the signatures of envelopes from a clock running ahead fill the cap of 5,000 a little sooner. Past
  the cap the oldest signature goes, as in 6.0.0, and a copy of it still inside its window is applied again: one more
  cache clear. Refusing new envelopes instead would leave caches stale.
- 15b40d4: **Hono and Nest apps under a prefix are checked as the real type.** The Hono middleware read the whole path, so under
  `app.use('/api/*', ...)`, the way the docs mount it, and under `app.route('/api', ...)` or `basePath('/api')`, every
  request was checked as the type `api`, with the real type as its id. The Nest guard with `@IamAuthorize()` read the type
  from the matched route, which starts with the global prefix, so under `app.setGlobalPrefix('api')` every route was `api`
  too, `v1` under URI versioning, and the module's path under `RouterModule`. A deny on `admin` never fired for
  `/api/admin/1`, where Express, mounted with `app.use('/api', ...)`, refused it.
  
  The Hono middleware now reads the path below the point where `app.use()` or `app.all()` mounts it, as Express reads
  `req.path`. A route registered for one method is a route of its own, even when its pattern ends in `/*`:
  `app.get('/api/admin/:id', mw, handler)` and `app.get('/files/*', mw, handler)` read the path below the base path of
  their app, as an Express route does, and `app.post('/api/*', mw)` reads the whole path, as before. Hono registers
  `app.use()` and `app.all()` the same way, one route for every method per handler, so for a pattern that ends in `/*` the
  middleware looks at the routes that matched after it. A route below the mount point, such as `app.get('/api/admin/:id')`
  after `app.use('/api/*', mw)`, makes it a mount point, beside other middleware too. A handler on its very pattern with
  nothing below, as in `app.all('/files/*', mw, handler)`, makes it a route of its own, so `/files/report.pdf` is checked
  as `files` with the file as its id, as in 6.0.0. Mounted on every path with `app.use('*', ...)`, it reads the whole
  path, as before. A mount point with a regular expression, an optional parameter or a wildcard can cover more than one
  segment, so it is refused: pass `getResource` there. On a Hono 4 that records no base path on its routes, a route of its
  own reads the whole path, as before. The Nest guard now reads the type from the paths of the controller and the
  handler, without the prefix, the version and the module path, on Express and on Fastify alike.
  
  **Some Hono shapes keep the 6.0.0 reading.** `app.use('/api/*', mw)` followed only by `app.all('/api/*', proxy)`, by
  Hono 4's `app.mount('/api', ...)` or by Hono 5's `app.all('/api/*', mount(...))`, looks the same to the middleware as
  `app.all('/api/*', mw, proxy)`. Hono keeps nothing that tells the two apart, so `/api/admin/1` is still checked as `api`
  with the id `admin`, and a deny on `admin` does not apply there. The routes that matched each request decide, so with
  `app.get('/api/admin/:id')` and `app.all('/api/*', fallback)` after the guard, `GET /api/admin/1` is checked as `admin`,
  and `DELETE /api/admin/1`, which only the fallback matches, as `api`. Mount such a guard with
  `app.route('/api', new Hono().use('*', mw))` or `app.basePath('/api').use('*', mw)` instead, which reads below `/api`
  whatever follows it. On a Hono 4 that records no base path on its routes, pass a `getResource` that reads below `/api`;
  the Hono page shows one. A later route with a literal segment where the mount point has a parameter keeps the 6.0.0
  reading too, beside other middleware: after `app.use('/orgs/:orgId/*', mw, logger)`, `app.get('/orgs/acme/posts')` is
  checked as `orgs`, with `acme` as its id. A sub-app at `/orgs/:orgId` reads it as `posts`. The Hono page lists these
  shapes under "Shapes Hono registers alike".
  
  **Before you upgrade, check every policy written for the type of a prefix.** A policy for the prefix type, such as
  `api`, stops matching. An allow on it stops allowing. A deny on it stops protecting the routes below the prefix, and a
  broader allow, such as `read` on `*`, decides them instead. A deny on `admin` refused `/admin/users/5` under
  `app.use('/admin/*', ...)`, `app.all('/admin/*', ...)`, `app.route('/admin', ...)` or `basePath('/admin')` on Hono, and
  under `app.setGlobalPrefix('admin')` or a `RouterModule` path `admin` on Nest. After the upgrade that request is checked
  as `users`, and the deny does not apply. Write such a deny for each real type below the prefix, or name the resource on
  those routes (`iamGuard` on Hono, `@IamAuthorize({ resource })` on Nest), then confirm with the log below. A Nest route
  with no literal path of its own under such a prefix, a `RouterModule` path, URI versioning or a host has no real type to
  write a deny for: it is refused, so give it `@IamAuthorize({ resource })`.
  
  On Hono, a deny on `files` also stops protecting `app.all('/files/*', mw, handler)` on a request that a later route
  below it matches, such as `app.get('/files/:name')`, even when that route never runs. Hono registers it as it registers
  `app.use('/files/*', mw, logger)`, so `/files/report.pdf` is then checked as `report.pdf`. The same goes for
  `app.use('/files/*', mw)` in front of `serveStatic()`. Register such a guard for the methods it serves, as
  `app.get('/files/*', mw, handler)`, which always reads `files`.
  
  A Nest catch-all route under a global prefix or a module path, such as `@Get('*')` with `@IamAuthorize()` under
  `setGlobalPrefix('api')`, took its type from them. It now has no type of its own and is refused, as it already was
  without a prefix. Rewriting a policy does not help there: name the resource, as in
  `@IamAuthorize({ resource: 'files' })`.
  
  A Hono `Context` built with Hono's own class outside `app.request()`, as some unit tests do, carries Hono's
  `routeIndex` but no route, so the middleware now refuses it. Test through `app.request()`. A plain object with no
  `routeIndex` still has its whole path read.
  
  To see what each request is checked as, log `req.resource` from the engine's `afterEvaluate` hook. The Hono and Nest
  pages show how.
  
  **The Nest guard names the file a wildcard route matched.** `@Get('files/*')` gives the path as `params['*']` on
  Fastify, and as the list `params.path` on Express, where Nest renames the route `/files/{*path}`. The guard read only
  `params.id`, so the check ran with no id on both platforms and a deny on `secret.txt` never fired. The guard now reads
  the wildcard when the route names no `:id`, and refuses a path with an empty, `.` or `..` segment, or with a `\`, as it
  does for the list `/files/*id` gives on Express. `/files/` itself names no file. A wildcard of another name, such as
  `files/*rest`, is still not read: name it `id`, or pass `getResourceId`.
  
  **A Nest route path written in router syntax names no type.** With `@IamAuthorize()`, `@Controller('posts{/:slug}')`
  was the type `posts{`, which a deny on `posts` does not cover, while Express's middleware checks `/posts/1` as `posts`.
  A first literal segment with router syntax in it, such as a group `{}`, a regular expression, a modifier `?`, `+` or
  `!`, or a parameter inside the segment, as in `v:version`, is now refused. Name the resource on such a route:
  `@IamAuthorize({ resource: 'posts' })`.
- f99130e: **A role saved while `deleteRole` runs on Prisma is no longer written back as it was before.** This is a weakness of
  6.0.0. `deleteRole` read every role once, then upserted each role that inherited the deleted one whole, as it had read
  it. A `saveRole` that landed meanwhile on such a role was undone in every field. A permission or an inherit it took
  away came back, and so did a scope or a condition it took off, so the role's holders got the wider grant back. A role
  another admin deleted meanwhile was stored again, with its permissions. The
  adapter now writes `inherits` alone, with `accessRole.updateMany`, and only where the row still holds the `inherits` it
  read. `updateMany` creates no row, so a role deleted meanwhile stays deleted. A row that changed is read again and
  written from what it holds now, five times at most. Then `deleteRole` warns through `console.warn`, as
  `[@gentleduck/iam:prisma] unfinished sweep "roles:<id>": <message>`, and rejects. The role and its grants are gone by
  then, so call `deleteRole` again to take away the edges that are left.
  
  **How Prisma compares `inherits` depends on the database.** Postgres compares the shipped `String[]` column as arrays,
  in order. MySQL compares a `Json` column as a set, so a save meanwhile that only reorders the parents, or names one
  twice, is written over, with the same parents. SQLite compares a `Json` column as the text it holds, so a row another
  writer stored with other spacing never equals what was read from it. There the adapter compares the row's `updatedAt`
  instead. That misses any write that leaves `updatedAt` as it was: a second save within the same millisecond, or a
  write in SQL that does not set it. Such a write made meanwhile is undone, with no warning. So on SQLite, after a
  `deleteRole` that ran while something else wrote roles, read the roles that inherited the deleted one again, and save
  again what is missing. A SQLite table without `updatedAt` cannot be compared that way: `deleteRole` warns and rejects.
  Save that role again through the adapter, then call `deleteRole` again.
  
  **A Prisma client of your own needs `accessRole.updateMany`.** `IamPrisma.ILike` gains it as an optional method, so a
  client of your own without it still type-checks. Every Prisma client has it. Without it `deleteRole` cannot take the
  deleted role out of the roles that inherit it, so it rejects before it deletes the role or its grants, where 6.0.0
  upserted those roles. Add `updateMany` to such a client.
  
  **An inherit taken away while `deleteRole` runs on Drizzle no longer comes back.** This is a weakness of 6.0.0.
  `deleteRole` read every role once, then set the `inherits` of each role that inherited the deleted one over whatever
  the row held by then. An inherit that a `saveRole` took away meanwhile came back, and with it the permissions of that
  parent for the role's holders. The rewrite now reads the text each `inherits` column holds with the row, and the
  `UPDATE` holds only where the column still holds that text, exactly. That covers every form the adapter reads: a JSON
  array, a JSON string holding the list, which `json: 'string'` stores in a `jsonb` or `json` column, and a text column
  of your own. The row is read again after each write, and a row that changed is written from what it holds now, five
  times at most. Then `deleteRole` reports it through `onPolicyError`, with `rowId: "roles:<id>"`, and rejects, so call
  it again. A row read again unchanged after a write that missed it cannot be compared, as with a SQLite text holding a
  byte that is not UTF-8. `deleteRole` reports that row at once and rejects: save that role again, then call `deleteRole`
  again. A permission saved meanwhile was already kept on 6.0.0, and a role deleted meanwhile already stayed deleted,
  since Drizzle wrote `inherits` alone.
  
  **A role row that cannot be read or written no longer stops the rewrite on Prisma and Drizzle.** This is a weakness of
  6.0.0. The rewrite stopped at the first role row it could not read or write, and rejected. The roles after that row
  kept their edge to the deleted id, so a role saved again under the id reached their holders. The rewrite now goes on
  with the other roles, and rejects with the first error once they are written. A row it cannot read is reported, and
  `deleteRole` rejects with `IAM_UNREADABLE_ROLE`. Fix or delete that row, then call `deleteRole` again, since the row
  may inherit the deleted role too.
  
  **Check after the upgrade.** If anything could write roles while a `deleteRole` ran on 6.0.0, check the roles that
  inherited the role it deleted. On Prisma, a save made meanwhile to such a role may be undone in every field, back to
  what `deleteRole` read: the permissions with their scopes and conditions, the role's scope, its inherits, name and
  metadata. So a save that scoped the role or a permission, or made a permission owner-only, was rolled back, and the
  wider grant holds again. A role deleted meanwhile may be back too: delete it again. On Drizzle, look for an inherit
  taken away meanwhile that is back.
  
  On either adapter, a 6.0.0 `deleteRole` that rejected partway, for any reason, left the edge on the roles after the
  row where it stopped. To find such edges, fix or delete any role row the adapter cannot read, since `listRoles` throws
  on one. Then run `validateRoles(await adapter.listRoles())` from `@gentleduck/iam/core/validate` and look for issues
  with code `DANGLING_INHERIT`, or run the query below for your database. Call `deleteRole` with the missing id to take
  those edges away. If a role has been created under that id since, the edges no longer dangle, so neither check shows
  them, and `deleteRole` would delete the new role. Look at each role that inherits that id instead, and save the ones
  that should not inherit the new role without it.
  
  ```sql
  -- Postgres, Drizzle (jsonb)
  SELECT r.id, x AS missing FROM iam_roles r
    CROSS JOIN LATERAL jsonb_array_elements_text(
      CASE jsonb_typeof(r.inherits) WHEN 'string' THEN (r.inherits #>> '{}')::jsonb ELSE r.inherits END) AS x
    WHERE NOT EXISTS (SELECT 1 FROM iam_roles p WHERE p.id = x) ORDER BY 1, 2;
  -- Postgres, Prisma (String[])
  SELECT r.id, x AS missing FROM iam_roles r CROSS JOIN LATERAL unnest(r.inherits) AS x
    WHERE NOT EXISTS (SELECT 1 FROM iam_roles p WHERE p.id = x) ORDER BY 1, 2;
  -- MySQL, Drizzle or Prisma
  SELECT r.id, j.x AS missing FROM iam_roles r,
    JSON_TABLE(IF(JSON_TYPE(r.inherits) = 'STRING', CAST(JSON_UNQUOTE(r.inherits) AS JSON), r.inherits),
      '$[*]' COLUMNS (x varchar(191) PATH '$')) j
    WHERE NOT EXISTS (SELECT 1 FROM iam_roles p WHERE CAST(p.id AS BINARY) = CAST(j.x AS BINARY)) ORDER BY 1, 2;
  -- SQLite, Drizzle or Prisma
  SELECT r.id, j.value AS missing FROM iam_roles r,
    json_each(CASE json_type(r.inherits) WHEN 'text' THEN json_extract(r.inherits, '$') ELSE r.inherits END) j
    WHERE NOT EXISTS (SELECT 1 FROM iam_roles p WHERE p.id = j.value) ORDER BY 1, 2;
  ```

## 6.0.0

### Major Changes

- 8905c88: **The 32-role limit is gone, and so is everything that served it.** The compiled table holds any number of roles, so
  there is no slower path left to fall back to. If your code names one of these, delete that code. Nothing replaces them:

  - the error code `IAM_ROLE_LIMIT_EXCEEDED`
  - `healthCheck().compiledTable`. A table that cannot be built turns `ok` to `false`.
  - the console warning about more than 32 roles, if one of your log alerts looks for it

  **Production no longer falls back to the interpreter.** The interpreter is there for development: `explain()`,
  `policyCombine: 'first-applicable'`, and the double-check of the table. `permissions()` and `preload()` no longer turn
  your roles into the policy rules that only it reads, so both do less work after a role or policy changes.
  `stats.get().rbacPolicy` and `stats.get().mergedPolicies` count those rules and stay at zero in production. Take them
  off your production dashboards.

  **`permissions()` reports a broken policy once.** When the table cannot be built, `onError` and `onPolicyError` used to fire
  for every check in the batch. They now fire once. `onDeny` still fires for every check.

  **5.x gets no more fixes.** Security fixes go to the latest minor version only, and that is now 6.0.

- 010ae67: **`iamEvaluateFast` is gone.** Use `iamEvaluate(...).allowed`, which takes the same arguments and gives the same answer.
  The engine stopped calling it when the compiled table took over. Three things to know when you switch:

  - `iamEvaluate` also builds the reason for its answer, so it takes longer: about 0.2us instead of 0.04us on one small
    policy. If you have a single policy, `iamEvaluatePolicyFast` is still there. It returns `null` when the policy does
    not apply.
  - `iamEvaluateFast` could pass over a deny whose `conditions` it cannot read, and allow. `iamEvaluate` denies.
  - With `first-applicable`, `iamEvaluateFast` combined the policies as `and`. `iamEvaluate` takes the first policy that
    applies.

  **The rules in what `iamIndexPolicy` returns no longer carry `resources`.** Nothing read that set. Each one still has its
  `rule`, so use `rule.resources`.

- e925527: **Twenty security weaknesses of 5.x are fixed.** Each of them now refuses what it used to let through, so look at what
  changes for you. The first one can concern any app with a route that matches a whole path, and the fourth any app that
  reads attributes from a database.

  **A request that holds something else than text is denied.** A route that matches a whole path, `/files/*id` in Express
  5 or `[...id]` in Next, gives its parameter as a list, and the guards passed that list on as the resource id. A list
  equals no text, so a deny that names an id was skipped, while an allow on the type still applied. The guards now join
  the list with `/`, so the id is the path the route matched, and rules on it apply. A path with an empty, `.` or `..`
  segment, or with a `\`, is refused, because `path.join` opens `x/../secret` as `secret` where a deny on `secret` does
  not look. That goes for a route's `:id` as well, where a `%2F` arrives as a `/`. The guards join the list for the
  route's own `id` only. A list that your `getResourceId` returns, such as `?id=42&id=1` or a body field sent twice, is
  denied. To give a parameter of another name the same checks, read it through `iamResourceIdOf` from
  `@gentleduck/iam/server/generic`, as in `getResourceId: (req) => iamResourceIdOf(req.params.postId)`.

  The engine denies such a request wherever it comes from, and `onError` gets `IAM_VALIDATION_FAILED`. The `action`, the
  resource `type` and `id`, the `scope` and the `subject.id` must be text, and the subject's roles a list of text. Only a
  subject id given to `can()` or `check()` is denied as before, without `onError`. `explain()`, `explainEvaluation()` and
  the `iamEvaluate` functions throw, and so does `permissions()` for a check with a field that is not text. 5.x threw a
  `TypeError` there that named no field. **Look for numbers in your own calls before you upgrade**: an id from the
  database needs `String(row.id)`. An id or a scope you leave out, or `null`, is fine. If you wrote your own adapter,
  `getSubjectRoles` must return the ids of the roles, not their rows.

  **A role assigned at an empty scope is held nowhere.** The adapters refuse to store one, so one in the store is a scope
  that went missing, and an empty scope in a request most often is one too. In `hierarchical` mode 5.x took `''` for the
  parent of a scope such as `.x`, and granted the role there. `getEffectiveRoles(id, '')` listed the role as well, while a
  check at `''` left it out. Now none of them does, and `iamScopeAncestors('.x')` ends at `.x`.

  **A field that a class defines counts in a condition.** In 5.x a condition read only the fields an object holds itself.
  The models of an ORM keep theirs in getters of their class, so a deny that asks about such a field missed it, while an
  allow on the type still applied. A request body with a `__proto__` key can also put a value above an object, where your
  app reads it and the engine did not. A getter of the object's class counts now, also in the copies the engine makes. Any
  other inherited value makes the condition throw `IAM_VALIDATION_FAILED`, so its policy denies if it holds a deny rule,
  and `onPolicyError` names the field. What every object inherits, such as `toString`, and a method are still no fields.

  **A condition refuses a field it cannot compare.** In 5.x a field of another type than the rule's answered `false`.
  Databases hand over such fields all the time: a Postgres `numeric` or `bigint` arrives as text, a MySQL boolean as `1`,
  a timestamp as a `Date`. So a deny on `amount gt 1000` was skipped for an amount of `'5000'`, and a deny on `locked eq
true` for a `locked` of `1`. A `Date` read as no field at all, so an allow on `deletedAt not_exists` let a deleted row
  through. Now a field that is there and of a type its operator cannot compare makes the condition throw
  `IAM_CONDITION_OPERAND_TYPE`, so its policy denies if it holds a deny rule, and `onPolicyError` names the field. That
  goes for `eq` and `neq` too, and for a list that holds none of the type it is compared with. A number that is `NaN` was
  refused only by `gt`, `gte`, `lt`, `lte`, `before` and `after`; 6.1.0 refuses it in every operator that compares it.
  A value that a `$`-reference reads from the request is held to the same rule, so `deny if environment.now after
$resource.attributes.expiresAt` no longer passes over an `expiresAt` of `''`. A missing field answers as before, and a
  `Date` is there for `exists` and `not_exists`. **Convert what your database returns before the check**: numbers to
  numbers, keeping a `NULL` as `null` and refusing one past `Number.MAX_SAFE_INTEGER`, since a bare `Number()` makes
  `NULL` into `0` and rounds a larger `bigint`; ids as text, as `subject.id` is; and a `Date` with `getTime()` or
  `toISOString()`. A rule that compared
  another type by chance, an allow too, now makes its policy deny, or vote its `defaultEffect` if it holds no deny rule,
  and `onPolicyError` shows where.

  **A `matches` pattern that can keep a check busy for long is refused.** The guard knew the usual slow patterns, such as
  `(a+)+`, and let others pass. `^(\d+)(\d+)(\d+)x` takes a second on 2,048 digits, and `^(\w\d?)+$` or `^(.*,){11}P` do
  not come to an end at all. The whole process waits that long, and whoever sends the value decides when. The guard now
  works out how many steps a pattern can take, and refuses one that can need more than about a second. It counts what V8
  takes longer over too: a class of more than 16 ranges, a backreference that ignores case, and compiling a pattern with
  very many ways to read 8 characters in a row, such as 30 optional letters. A `^` after a part that can read a character,
  as in `a?^b`, is refused as well, since V8 is slow to compile what comes before it. Write the `^` first. A part that
  repeats and reads no character, such as `(?:\b)+`, is refused too. It means the same written once, and Bun runs every
  step of a pattern that holds one about six times slower. The guard also no longer gets stuck itself: a pattern such as
  `a+((|)(|)(|))a+`, with forty of the `(|)`, kept `validatePolicy()` busy for hours.

  **Two long lists no longer keep a check busy.** `in`, `nin`, `subset_of` and `superset_of` looked each element up with
  `includes`, so a check cost the product of the two lengths. A request can carry both lists, one in a body and one that a
  `$`-reference reads: two lists of 100,000 numbers took 1.4 seconds, and of 260,000 numbers nine. Once both lists hold
  more than 64 elements they are now compared through a `Set`, which matches as `includes` does, and the same checks take
  milliseconds.

  **The compiled table has a size limit.** It holds a cell for each pair of an action and a resource that a role or a
  policy names, about 21 bytes each, in every process that checks. The pairs grow with the square of the names, so one
  policy of 130 KB that `admin.savePolicy` accepted made every process take half a gigabyte, and one of 671 KB within
  every limit of `validatePolicy` could ask for about twenty gigabytes. The table now holds at most `IAM_MAX_TABLE_PAIRS`,
  1,000,000 pairs. Past that it is not built, and every check is denied with `IAM_TABLE_TOO_LARGE`. `admin.savePolicy`,
  `admin.saveRole` and `admin.import` refuse the write that would get there, with `IAM_VALIDATION_FAILED` and the issue
  `LIMIT_EXCEEDED`. To count, each of them now reads the stored policies and roles once, so a loop that saves thousands of
  rows one at a time is slower: use `admin.import` for those. A stored row the adapter cannot read is left out of the
  count, so it does not stop the write that repairs it. Ten actions on a hundred resources are 1,000 pairs. A policy with
  a wildcard in a rule or in `targets` stays out of the table and is read through an index of its rules, and that index
  went around the limit: one such policy within every limit of `validatePolicy` took about 90 MB in every process, and
  each further one as much again. The index now counts toward the limit as well. Each rule, each action or resource it
  files a rule under, and each pair of them counts as twelve pairs, since one takes up to twelve times a cell's room. That
  leaves room for about 83,000, and `IAM_TABLE_TOO_LARGE` counts them as `indexed`. The admin also refuses a write that
  would take the store past `maxPolicies` or `maxRoles`, after which the engine loaded no row and denied every check as
  well.

  `validatePolicy()` reports such a pattern as `ERR_REGEX_CATASTROPHIC`. In a check its policy denies if it holds any deny
  rule, and `onPolicyError` names the field. **Run the new `validatePolicy()` over your stored policies before you put
  this version into production.** A pattern with two `.*` or `.+` and no `^` is the one most likely to be refused now,
  such as `.*foo.*bar` or `prod.*-.*eu`. `matches` looks anywhere in the value, so `foo.*bar` finds what `.*foo.*bar`
  finds. Otherwise start the pattern with `^` if the text is at the start, or say what stands between the repeats, as in
  `prod[^-]*-.*eu` or `<script[^>]*>`.

  Node 24 and 25 read some `(?i:...)` patterns wrong, so a rule written with one can match the wrong values, and Deno
  misreads others. 6.1.0 refuses every such group, and the page on conditions says what to write instead.

  **An `operator` or an `algorithm` that is not text is refused.** A stored condition can hold the list `["matches"]`
  where the text `matches` belongs. The engine ran the operator but skipped the checks on it, so a pattern could come from
  the request, and an operand of the wrong type could make an allow apply or a deny go missing. A policy whose `algorithm`
  is the list `["deny-overrides"]` allowed in production when its rules named a wildcard such as `*` and the allow had the
  higher priority. Both now make the policy fail, as a misspelled name does: it denies if it holds any deny rule, and
  `onPolicyError` names the value.

  **A person whose role inherits another from more than 32 levels up is denied.** The engine follows `inherits` 32 levels
  up. It left out the roles past that without a word, so a deny on such a role did not apply, while the roles below it
  still granted everything. Now it does not decide from a list that misses a role: every check for that person is denied,
  and `onError` gets the new code `IAM_INHERITANCE_TOO_DEEP`, which names both roles. `resolveEffectiveRoles()`,
  `getEffectiveRoles()` and `explain()` throw it. Nobody else is affected. `validateRoles()` reports the same roles as
  `INHERITANCE_TOO_DEEP`, so you can look for them before you upgrade.

  **`validateRoles()` does not hang on roles that share their parents.** It tried every way up through `inherits`, and
  when each role inherits both roles of the next level, the ways double with every level: 44 such roles took a second, and
  66 would take half an hour. Such a list now takes a few milliseconds. This matters when you call it on roles from a form
  or an import. A circle of 35 roles or more gets its `CIRCULAR_INHERIT` warning too, and one of 33 is no longer reported
  as too deep.

  **A deleted role takes its grants with it on every database.** The Drizzle adapter left that to the foreign key on
  `iam_assignments.role_id`, and the refusal of a role that is not stored as well. SQLite checks a foreign key only on a
  connection that runs `PRAGMA foreign_keys = ON`, and `bun:sqlite` and the `sqlite3` shell do not. There the grants of a
  deleted role stayed, and went back to everyone who held it once a role was created under the same id. A grant of a role
  that did not exist yet was stored too, and applied once the role was created. Prisma's `relationMode = "prisma"` checks
  no foreign key on a create either. Both adapters now delete a role's grants themselves and look a role up before they
  grant it, and again after, so a grant made while the role is deleted does not stay either. On MySQL such a grant was
  skipped without a word, and is now refused with `IAM_ROLE_NOT_FOUND`. **If you ran SQLite without that pragma, or Prisma
  in that mode, delete the grants already left behind**: they are the rows of `select * from iam_assignments where role_id
not in (select id from iam_roles)`.

  **A Next middleware rule applies under a `basePath` or a locale.** `createIamNextMiddleware` matched its rules on the
  path in the URL. Next serves the `/admin` page for `/fr/admin` under the Pages Router's `i18n`, and for `/app/admin`
  under `basePath: '/app'`, so a `/admin` rule let those requests through unchecked. The rules now see the path Next
  routes on, `req.nextUrl.pathname`, and the path in the URL as well, so a rule you wrote with the `basePath` or a locale
  still applies. Where the two paths match different rules, both must allow. With a `basePath` and `i18n` together, Next
  16 leaves both in that path for every locale but the default one. **Pass your `basePath` to `createIamNextMiddleware` if
  you use both**, and it takes them off.

  **The admin routers refuse a write that a page on another site could send.** The default `csrfCheck` refused
  `Sec-Fetch-Site: cross-site` and let everything else through. A page on a sibling subdomain sends `same-site`, and an
  older browser sends no `Sec-Fetch-Site`, so either could post an HTML form to the admin routes with the admin's cookies
  and grant itself a role. The default now refuses `same-site` too. Without `Sec-Fetch-Site`, the `Origin` must name the
  host the request went to, and a request with neither header is taken for a server, as before. A `POST`, `PUT` or `PATCH`
  must also be sent as `application/json`, which no form can do. **Send your admin writes with `Content-Type:
application/json`**: `fetch` with a string body sends `text/plain` unless you set it, and `IamHttpAdapter` already sets
  it. An admin UI on another subdomain is refused now. Allow its origin as well as the default, with `csrfCheck: (req) =>
iamDefaultCsrfCheck(req) || ADMIN_ORIGINS.has(origin)`.

  **The Express middleware refuses a resource in a case Express may route elsewhere.** Express matches routes without
  regard to case, so `/ADMIN/1` runs the `/admin/:id` handler, while `iamAccessMiddleware` checked the resource `ADMIN`. A
  deny on `admin` was skipped wherever a broader grant applied. The middleware now refuses a type it reads from the path
  when that type holds an upper-case letter, also in an app that sets `case sensitive routing`, since a router made with
  `express.Router()` ignores case inside it. The id keeps its case, as the handler gets it. **If your routes use upper
  case, pass `getResource`.**

  **The Nest guard reads the route on Fastify.** `@IamAuthorize({ infer: true })`, the default, took the path and the
  route template from `request.path` and `request.route`, which Express's request has and Fastify's does not. On
  `@nestjs/platform-fastify` every route was the resource `root`, so a deny on any other resource never applied, and an
  ambiguous path such as `/public/../admin` was not refused. The guard now reads `request.url` and
  `request.routeOptions.url` there.

  **A hook that only logs no longer lets a request through on Hono, Next and Nest.** On Hono, and in Next's
  `createIamNextMiddleware`, the request went on to the route when `onDenied`, `onError` or `onUnauthorized` gave no
  response, as a hook that only logs does. The types ask for a `Response`, so such a hook took plain JavaScript or a cast.
  It now gets the default response, and so do the hooks of `withIamAccess` and of both admin routers. Nest's guard let the
  request through when its `onError` returned anything truthy, such as the winston logger that `logger.error()` returns.
  Only `true` allows now, and the hook may be async.

  **A grant no longer outlives its role on Redis.** `assignRole` checked that the role was there, then added the grant. A
  `deleteRole` that ran in between removed the role and its grants before that grant existed, so it stayed, and whoever
  later created a role with the same id gave it back. `assignRole` now looks again after adding the grant, and when the
  role is gone it takes the grant back and throws `IAM_ROLE_NOT_FOUND`.

  **A policy can no longer take the id of the one built from the roles.** `explain()` and `first-applicable` tell the
  policy built from the roles by its id, `__rbac__`, which `validatePolicy` accepted for any policy. One saved under it
  went after the roles' allow under `first-applicable`, so its deny was missed, and a rule of it that threw was skipped.
  `validatePolicy` now answers `RESERVED_ID`, which is a new code, and the engine refuses such a policy in the store like
  any other row it cannot read: every check is denied until it is deleted. **Look for a policy with the id `__rbac__`
  before you upgrade.** Save its rules under another id and delete it. The admin's writes still work while one is stored,
  so you can also do this after the upgrade.

  **What a hook writes to the request stays with that check.** The engine keeps a person's subject for `cacheTTL`, and the
  hooks got the request that holds it. A `beforeEvaluate` that pushed a role onto `req.subject.roles` for one request gave
  it to that person on every later check until the cache ran out, and one that spliced a role out took it away as long.
  `afterEvaluate`, `onDeny` and `onError` could do the same, and so could a caller writing to what `explain()` returned.
  The types mark the subject read-only, so this took plain JavaScript or a cast. Each check now hands its hooks a copy of
  the subject, as deep as a condition can read. An object of a class among the attributes is not copied, so replace it
  rather than change it. The copy is made only when a hook runs, and adds about half a microsecond to a check for a
  subject with a dozen attributes.

  **Engines that share one Redis invalidator hear each other's writes.** The invalidator drops its own messages when the
  bus brings them back, and engines that share it send theirs under the same id. So a role revoked through one engine
  stayed granted in the others until their `cacheTTL` ran out. `publish` now hands the event to every engine on the
  invalidator first, whether or not Redis takes it. If you wrote your own invalidator and it drops its own messages, do
  the same in its `publish`.

- 05f19af: **Check your stored rows before you upgrade.** A role or policy with a broken shape now stops the table from being built,
  and every check is denied until you fix it. 5.x refused some of these rows and passed over others, so a deny could go
  missing without a word, and production and development could give different answers. These are refused now, with any
  number of roles:

  - a role without a text `id` or a list of `permissions`, or whose `inherits` is not a list of text
  - a permission whose `action` or `resource` is missing or not text
  - a policy without a list of `rules`, or a rule without a list of `actions` and `resources`
  - `actions`, `resources` or `targets` that hold anything but lists of text
  - a row that is not an object at all, such as `null`

  `explain()` throws for such a row, and `policyCombine: 'first-applicable'` denies, though neither of them uses the table.
  The `iamEvaluate` functions, which run without an engine, throw `IAM_POLICY_COMPILE_FAILED` too, and
  `resolveEffectiveRoles()` throws for a role whose `inherits` it cannot read. `validateRoles()` names a role with a broken
  permission as well.

  The file, HTTP, Redis, Prisma and Drizzle adapters already refuse such a row when they read it, so this is about
  `IamMemoryAdapter` and adapters of your own. These lines name every broken row, and they run on 5.x too:

  ```ts
  import { validatePolicy, validateRole } from "@gentleduck/iam/core/validate";

  for (const role of await adapter.listRoles()) {
    const { valid, issues } = validateRole(role);
    if (!valid) console.log(role, issues);
  }
  for (const policy of await adapter.listPolicies()) {
    const { valid, issues } = validatePolicy(policy);
    if (!valid) console.log(policy, issues);
  }
  ```

  A table that cannot be built is also printed now, once, when you set no `onPolicyError`. The line names the policy or the
  role, or its place in the list when it has no `id`. A policy without `rules` used to deny every check without a word.

  **Drizzle refuses a policy whose `targets` it cannot read.** A column holding `''`, `0` or `false` was read as no
  targets, so a policy meant for one role applied to everybody. The lines above do not find such a row on 5.x. Store
  `null` for no targets.

  **Conditions that cannot be read never grant.** On a role permission, `conditions` of `''`, `0` or `false` counted as no
  conditions, so everyone with the role got the permission. They now skip it, like any other `conditions` that cannot be
  read. Leaving `conditions` out, or `null`, still means there are none, and so do `{}` and `[]`, which hold no condition.

  **The file adapter refuses a store whose `assignments` or `attributes` is not an object.** It read such a field as empty,
  so a deny that looks at a role or an attribute stopped applying, and the next write replaced the field in the file.
  `policies` and `roles` were refused already. A list is refused too, also an empty one: write `{}`, or leave the field
  out.

  **A broken rule is not passed over.** In an `allow-overrides` policy with a wildcard, production could allow on one rule
  and never look at a deny whose `conditions` it cannot read. Development denied. Both now deny, and `onPolicyError` gets
  the error.

  **`admin.saveRole()` finishes when another stored role is broken.** It saved the role and then threw, so your other
  servers were not told. That save is often the one that repairs the row.

### Minor Changes

- fbd5665: **Any number of roles runs at full speed.** The compiled table could hold 32 roles. One more, and every check went to
  the interpreter, which is far slower and gets slower with every role you add. The table now holds any number of roles,
  and a check looks only at the ones the person holds, so its cost does not grow with the catalog.
  `IAM_ROLE_LIMIT_EXCEEDED` is no longer thrown and `healthCheck().compiledTable` is no longer set.

  **The first check for a person costs the same however many roles you define.** Loading a person used to go through the
  whole role catalog. The catalog is now indexed once, when it is loaded. `resolveEffectiveRoles` also accepts a map of
  roles by id, for code that resolves many people against one catalog.

  **`preload({ validator: true })` accepts a large role catalog.** It threw once your roles had more than 1,000
  permissions between them, because it also validated the policy the engine generates from them. It now validates what
  you stored: every policy and every role.

  **A `beforeEvaluate` hook that loses the role list is refused.** If the hook returns a request whose `subject.roles`
  is not an array, the check is denied and `onError` gets `IAM_VALIDATION_FAILED`. Some of these used to count as
  holding no roles, which skipped every deny that targets a role. `explain()` throws the same error.

  **An `undefined` in `subject.roles` is refused.** A role list that holds anything but text, an `undefined` or an
  object included, denies the check in both modes, and `onError` gets `IAM_VALIDATION_FAILED`, as for the other fields
  of a request. Wildcard grants, and with more than 32 roles every grant, used to be lost with it.

  **With more than 32 roles, look at how many actions and resources you have.** The table takes 21 bytes for every
  action paired with every resource. 200 actions and 500 resources take 2 MB. Roles that each bring their own action and
  their own resource take far more: 84 MB for 2,000 of them, 525 MB for 5,000. If yours do, let them share action names
  before you upgrade.

  **A stored role means the same thing everywhere.** Development, `explain()`, wildcard grants and production with up to
  32 roles did not always agree about a role with an unusual value. Now they do:

  - A role's `id` and `scope` are plain text. A scope such as `$subject.attributes.org` is not looked up in the request.
    For a grant that follows the person's own org, use a condition:
    `{ all: [{ field: 'scope', operator: 'eq', value: '$subject.attributes.org' }] }`.
  - A `scope` of `null` is no scope, so the grant counts in every scope.
  - One condition where `conditions` needs a group is read as that condition.
  - `conditions` that cannot be read skip that one permission. They used to make `preload()` throw and `permissions()` deny
    the whole batch. In development, and with more than 32 roles, they also denied every check for everybody, and
    `explain()` threw. `preload({ validator: true })` still throws and names the role.

  **A deny that targets an inherited role applies when that role's `scope` is `'*'`.** Take a person who holds `editor` in
  one org, where `editor` inherits `base`. With `scope: '*'` on `base`, 5.x dropped `base` from the person's roles there.
  What `base` grants still worked, but a policy with `targets: { roles: ['base'] }` did not apply to them. `'*'` now means
  what it means everywhere else: every scope. 5.x also found `base` for a request that sends `'*'` itself as its scope, and
  let it through. That person holds no role in a scope called `'*'`, so the request is now denied.

  **A request with `scope: null` is a request without a scope.** Under `scopeMode: 'hierarchical'`, 5.x could throw on one
  and deny it.

  **`onMetrics` reports every fail-open allow.** With `defaultEffect: 'allow'`, production left `failOpen` at `false`
  when the answer came from a wildcard policy whose rules did not match and whose conditions use `matches` or a `$` value.

### Patch Changes

- afc5fe6: **The Subjects panel keeps to one person.** It kept the attributes of the subject you loaded when you typed another id,
  so "save" wrote them to the new one. Another id starts empty now. After a save the panel shows what is stored. Saving
  merges, so a key you took out of the JSON is still there, and it used to look gone.

  **The Decision panel names the request it evaluated.** Its header took the action, the resource and the subject from the
  form, so after you typed the next request it showed the old verdict beside the new one.

  **Roles and traces show every row once.** Two permissions on the same action and resource, or two conditions on the same
  field, were told apart by neither panel. After you picked another role, one of them could stay on screen as if that role
  had it.

  **A blocked panel reads nothing.** Outside development `<IamPoliciesPanel>` and `<IamRolesPanel>` rendered nothing, but
  on their own they still loaded every policy and role. The metrics panel kept polling.

  **Smaller things in the devtools.**

  - The arrow keys move the resize edge the way they point. They moved it the other way in both versions.
  - In v2 the left and right arrows open the next panel. They only moved the focus.
  - "copy entry" does nothing where the browser has no clipboard, as over plain http. It threw an error into your page.
  - A panel you made large on a big screen fits a smaller one. Its header, with the close button, was out of sight.
  - Closing v2 puts the focus back on the launcher.
  - In v1 a permission that only has a scope can no longer be opened. There was nothing inside.

- 70d2db3: **`explain()` agrees with the engine about a condition that cannot be evaluated.** The engine reads the conditions of a
  group in order and stops as soon as the answer is known. `explain()` read on, and when a later condition failed, it called
  the whole policy an error. With `any: [<true>, <broken>]` the engine allowed and `explain()` said denied. It now gives the
  engine's answer, and leaves out a failing condition that the engine never asked.

  **The summary says why a policy voted as it did.** `explain().summary` printed "no matching rules" for a policy that could
  not be evaluated. It now prints the `reason` of every policy that applies, and how many of its rules matched.

- f86a149: **A check does less work.** The compiled table keeps the votes of a check in one number instead of several lists. With
  14 or 32 roles a check takes between the same time and 40% less than in 5.13.0, depending on what the roles grant.

  **The people who ask most are no longer the slowest to check.** The subject cache moved an entry to the end of a `Map`
  on every read, and that gets slower the more often one key moves. With 1,000 people cached, which is the default limit,
  a check for one busy person goes from 1.8us to 0.4us. With 10,000 cached it goes from about 30us to 0.4us. The order is
  now a linked list, so `IamLRUCache.entries()` yields entries in the order they were stored, not last read.

  **A grant that asks nothing is found first.** When one held role grants something outright and another grants it under a
  condition, production no longer runs the condition. If that condition is broken, `onPolicyError` no longer hears about it
  on a check that did not need it.

- 00d50c5: **The console no longer says a malformed row was dropped.** The file, Redis, HTTP and Drizzle adapters refuse a policy
  or role row they cannot read, and the read throws. For roles that is so since 5.11.0. The warning they print when you
  set no `onPolicyError` still said `dropped malformed row "<id>"`. It now says `malformed row "<id>"`. If a log alert
  looks for the old words, change it.
- d80040a: **A changed role or policy is seen within one `cacheTTL`.** When something else changes your store, the engine has to
  notice by itself within one `cacheTTL`. It could take two. If the cached roles lapsed while the policies were still
  being read, or the other way round, what was built from the old list was kept for another full `cacheTTL`. A right you
  had taken away lasted that much longer. Everything built from a list now lapses with that list. That also holds when an
  adapter of your own answers `getSubjectGrantBoundary` with something that is no moment, such as `NaN`.

  **Development no longer reports a disagreement that is not there.** It checks the table against the interpreter. When
  the store changed between the two, they could read different rows, and the check was denied with
  `IAM_ENGINE_INTERPRETER_DISAGREEMENT`. Both now read the same rows. So in development too, `stats.get().rbacPolicy` and
  `stats.get().mergedPolicies` count only what `explain()` and `'first-applicable'` read.

  **A policy that your adapter edits in place is read again after `invalidate()`.** If the policy had a wildcard, an edited
  rule kept the actions, resources and conditions it had before.

- 299cf9c: **A wildcard grant costs the same however many roles have one.** A role permission on `*`, or on a pattern such as
  `posts:*` or `org.*`, stayed outside the compiled table. Every check went through all of them, so each role that had one
  made it slower. They are now looked up by pattern. With 14 to 32 such roles a check is two to six times faster, and with
  10,000 it costs about what it does with 14.
- df2a49f: **Under NestJS 12, a refusal answers with its own status again.** Nest 12 reads more from a thrown error than Nest 11
  did, and ours did not have it. A request without a user, a refused admin call, a failed CSRF check and a malformed
  document were all answered with a 500 instead of 401, 401, 403 and 400. They were refused all the same. If you build the
  error yourself in `onUnauthorized`, `onForbidden` or `onError`, return an `HttpException`, or set `status`, `statusCode`
  and a boolean `expose` on it.

  **A failed admin read in NestJS goes through `onError`.** `listPolicies` and `listRoles` let the engine's error out as it
  was thrown. They now answer a fixed 500 with the original as `cause`, as the mutations do and as the other three adapters
  do.

  **The audit trail calls an `IamError` an `IamError`.** `event.error` said `KitErrorImpl`, an internal class name.

  **`createIamVueAccess` takes Vue's own functions in TypeScript.** It asked for `computed` and `h` without using them, and
  its type for `h` did not fit Vue's, so the call the docs show did not compile. Both are optional now. `ref`, `inject`,
  `provide` and `defineComponent` are enough.

  **The server helpers take an engine in development mode in TypeScript.** Nearly all of them asked for one in production
  mode, so with `mode: 'development'` a call like `iamGuard(engine, 'read', 'post')` did not compile without a cast. It
  worked at runtime.

  **A generated `PrismaClient` fits `IamPrismaAdapter` in TypeScript.** It did not, on Prisma 6 or 7, so
  `new IamPrismaAdapter(prisma)` needed a cast. `IamPrisma.IRoleRow.inherits` is `unknown` now instead of `string[] | null`,
  because a database without arrays keeps it as JSON.

  **A role you revoke stays revoked while Redis is migrated.** With `migrateLegacyAssignments: true`, a role revoked
  between the adapter's read and its migration script was written back. The script now rewrites only what is still there.

  **A production bundle blocks the devtools.** A bundler writes `NODE_ENV` into the code, and the guard did not see it
  there. So in a browser, an engine with `mode: 'development'` showed the devtools in production too. They now render
  nothing in a production bundle, whatever the engine's mode, as the docs say.

  **A broken `onPolicyError` is logged once.** When the hook itself throws, the engine logged that on every check. Now it
  does so once per hook.

  **Four messages say what happens.** If a log alert looks for the old words, change it.

  - A condition on a path that can never resolve: the warning said the rule never fires. With `neq`, `nin`,
    `not_contains` or `not_exists` the condition always holds, so an allow grants everybody.
  - A target role that nothing defines: the warning said the policy applies to nobody, also when it targets other roles.
  - `UNREACHABLE_TARGET` said the policy denies such a request. It only never allows it.
  - Drizzle without `ops.isNull`: the warning said a move falls back to revoke and assign. Nothing is moved without it.

## 5.13.0

### Minor Changes

- 1e8409a: **The HTTP adapter refuses every IP literal outside the public internet as its `baseUrl`.** Its SSRF guard knew
  loopback, RFC 1918, link-local and unique-local, and let the other non-public ranges through: CGNAT
  `100.64.0.0/10`, where `100.100.100.200` is Alibaba Cloud's metadata server, site-local `fec0::/10`, multicast, and
  the reserved, benchmarking and documentation ranges. The SIIT form `::ffff:0:a.b.c.d` went past its IPv4 unwrapping
  as well, so `http://[::ffff:0:7f00:1]` reached `127.0.0.1`. Literals are now classified by the same table
  `@gentleduck/auth`'s outbound guard uses.

  **Breaking: an IPv6 address that carries an IPv4 is refused, whatever IPv4 it carries.** A mapped, compatible, 6to4
  or NAT64 address was judged by the IPv4 inside it, so one carrying a public address passed, and a SIIT or Teredo
  address passed unexamined. Each is now refused whole, so no unwrapping can miss a private address inside one. Write
  the IPv4 itself, or set `allowPrivateHosts: true`.

  Names are still not checked: a `baseUrl` of `localhost` or `metadata.google.internal` passes the guard as before.
  Constrain them with `allowedHosts`.

## 5.12.0

### Minor Changes

- d59f7ef: Security and correctness fixes from the ongoing audit, grouped by what goes wrong
  if you do not take them.

  **An async CSRF check could not refuse anything.** The admin router's CSRF
  phase (`express`, `hono`, `nest` and `next` all share it) called `csrfCheck(req)`
  and tested its return value directly. A synchronous predicate worked; an async
  one did not — a `Promise` is always truthy, so a check that would have resolved
  to `false` let the mutation through anyway, and one that rejected produced an
  unhandled rejection on top of the same bypass. `csrfCheck` is now awaited, and
  its type is `(req) => boolean | Promise<boolean>`, matching `authorize`'s
  existing shape. If your `csrfCheck` is already synchronous, nothing changes.

## 5.11.0

### Minor Changes

- 919e62e: Security and correctness fixes from the ongoing audit, grouped by what goes wrong
  if you do not take them.

  **A request could reach a protected route with no decision made.**
  `createIamNextMiddleware` tested each rule against the caller's own `RegExp`
  object. A pattern carrying `/g` or `/y` advances `lastIndex` and keeps it on the
  shared rule, so every second request matched no rule at all — and a middleware
  that matches no rule returns `null`, which the documented caller turns into
  `NextResponse.next()`. Where a broader rule followed, the request was authorised
  under the wrong one instead. The stateful flags are now stripped once, when the
  middleware is built.

  **A read-only subject could delete.** In Nest, `@IamAuthorize({ resource })` with
  no `action` and no `infer` resolved to the literal `'read'` on every HTTP method,
  so a DELETE route was guarded by a read check: the viewer got through and the
  editor who actually held `delete` was refused. The action now falls back to the
  request method, as `createIamNextMiddleware` already did. On a GET route the
  derived action is still `read`, so this can only turn wrong allows into denies.

  **An unauthenticated Nest request could look the same as a denied one.**
  `iamNestAccessGuard`'s `canActivate` can only return `boolean`, and Nest maps a
  plain `false` to its own default `ForbiddenException` (403) — so a request
  carrying no valid subject id was indistinguishable from one the engine actually
  denied, unlike every other adapter's "401 without a user, 403 on deny" contract
  (already pinned for Express by this package's own tests, just never checked for
  Nest). A client that redirects to login on 401 but shows "access denied" on 403
  got the wrong one for every logged-out visitor. The guard now throws the same
  `statusCode`-carrying error the admin gate already uses for this, via a new
  `onUnauthorized` option.

  **Your denies could go missing while your grants survived.** Over HTTP, a list
  endpoint answering with anything but a bare array — an envelope such as
  `{"policies": [...]}`, a proxy's `{"status":"ok"}`, a JSON `null`, an empty body
  — was read as an empty list. That is not fail-closed: `loadAllPolicies` merges
  the RBAC policy built from `/roles`, a separate read, so every role grant stayed
  and only the explicit denies vanished. A single unreadable _row_ already refused
  for exactly this reason; losing the whole list now refuses too. Note that
  `engine.healthCheck()` probes `listPolicies`, so an affected node had also been
  reporting healthy on an empty policy model. A `baseUrl` ending in a bare `?` or
  `#` — what a URL builder emits for empty search params — also slipped past its
  own validation and sent every request into the query string, which is one way to
  reach that empty body.

  **A grant you issued could silently not exist.** In the drizzle adapter an
  assignment's identity is `(subject, role, scope)` and does not include its
  window, so re-granting a role whose window had elapsed hit the unique index and
  did nothing — no error, no role, and an audit log that recorded `role.assigned`
  regardless. An elapsed row is no longer treated as a duplicate. The same applied
  to `assignRoleMany`, and to `updateAssignmentScope`, which on a move onto an
  elapsed target deleted the _live_ source row and returned `true`. A live
  duplicate is still a no-op, so idempotence is unchanged.

  **A corrupt role row could turn a deny into an allow.** Every adapter refused a
  malformed _policy_ row but skipped a malformed _role_ row, on the grounds that a
  role's permissions only grant. They do — but the role **id** is what a deny
  selects on, through `targets.roles` and through `subject.roles contains "x"` in a
  rule condition. Skipping the definition drops the id out of the subject's
  effective roles (the `inherits` edge that reached it becomes dangling and is
  pruned), so those denies stop applying while the grants from the subject's other
  roles stand. A subject holding `super` (which inherits `admin`) and `staff` went
  from denied to allowed on `delete post` purely because the `admin` row failed to
  parse. The `targets.roles` spelling was at least reported by
  `reportUnreachableRoleTargets`; the condition spelling produced no warning at all
  beyond the row-level parse error. Malformed role rows are now refused like policy
  rows, in all five adapters.

  **A grant you issued could be impossible to revoke.** The HTTP adapter validated
  role ids that travel in the URL path but not the one `assignRole` sends in the
  body, so a server-owned id containing `/` assigned cleanly and then failed every
  `revokeRole` with "role id cannot contain a path separator". Nothing in
  `validateRole` forbids that id, and the shared helper already documents that
  "reads and writes share it, so a write cannot store an id no read can fetch" —
  `assignRole` was the one call site that skipped it.

  **Stored data could be read as absent.** The redis adapter tested read values for
  truthiness, so an empty string — a stored blob, not a missing key — bypassed the
  corrupt-row guards. Subject attributes came back as `{}`, dropping every
  attribute from the decision, and `getPolicy`/`getRole` reported "no such row"
  where `listPolicies` threw on the same bytes. These now test for `null`.

  **A revocation could be cached over.** `admin.setAttributes` was the only admin
  write that did not go through `writeThenInvalidate`, so a call that rejected or
  timed out but still landed left the old attributes cached for a full `cacheTTL`
  — and subject attributes feed ABAC conditions, so a downgrade that landed kept
  allowing. `admin.import()` had the same gap in a different shape: it invalidated
  only on the success path, so a failure partway through left the rows that did
  land absent from every cache, and in `replace` mode the deletes had already run,
  so store and cache disagreed in both directions. Both now invalidate whatever the
  outcome.

  **A signing secret nobody set could look configured.** The redis invalidator
  accepted `secret: ''` as a key. `createHmac('sha256', '')` is legal, so with the
  documented `secret: process.env.IAM_INVALIDATE_SECRET` wiring, an environment
  variable that exists but is empty ran the channel "signed" with a key anyone can
  forge — and the "accepting unsigned pub/sub" warning stayed silent, because a
  secret was present. Peers holding a real key dropped this node's publishes, so
  fleet invalidation died one-way with both ends looking configured. An empty
  secret is now refused at construction.

  **A re-subscribe could leave the fleet silently deaf.** Tearing the redis
  invalidator down while a subscribe was still in flight cleared `subscribed` but
  left `subscribing` set, so the next `subscribe()` returned early and never
  re-registered with the client — after which the in-flight promise set
  `subscribed` back to `true`. The node then reported a subscription it did not
  have, `publish`'s opportunistic retry short-circuited on the same flag, and
  `healthCheck` omits the invalidator field when status says subscribed, so it kept
  serving stale allows after a fleet-wide revoke with no path back. This is not a
  race — a fully synchronous client hits it too — and it is reachable from
  `dispose()` plus re-construct, or from `setInvalidator` re-attaching one
  instance.

  **A permissions endpoint could crash your UI.** React and Vue `usePermissions`
  stored the fetch body as-is; a JSON `null` reached `iamPermissionGranted` and
  threw out of render. Both now keep a frozen copy, matching `IamAccessClient`,
  `fromServer`, React's `AccessProvider` and Vue's `createAccessState`.

  **Smaller fixes.** A `baseUrl` of the form `http://[::127.0.0.1]` arrives from
  Node as `[::7f00:1]` and was the one spelling of loopback the SSRF guard let
  through; it now unwraps the hex tail like the mapped, 6to4 and NAT64 forms beside
  it. A deny policy whose `actions` end in `.*` never matches at request time and
  was also never reported as dead, because the dead-target reporter read `.*` as a
  prefix on both axes while `matchesAction` honours `:*` only; the reporter now
  agrees with the matcher. An engine that hit the role limit could latch itself
  onto the interpreter permanently using a role count the store had already
  retired, and now carries the same generation guard as the compiled table beside
  it. And the role-cache invalidation path no longer moves the hit/miss counters
  that feed `cacheHitRate`, so a replica applying broadcasts does not drift its own
  reported rate. Every `engine.admin` write now checks `actor` the way it checks the
  ids beside it, so a JavaScript caller's non-string actor is refused before the write
  instead of reaching the adapter's provenance columns and the mutation event.

  Also removed two dead branches: an unreachable empty-scope check in the file
  adapter that duplicated the shared guard called two lines above it, and two arms
  of `IamAdminAudit.Target` that nothing emits.

  **The error surface changed shape.** Every `IamXxxError` class this package used
  to throw — `IamRegexInputTooLargeError`, `IamConditionGroupError`,
  `IamOperandTypeError`, `IamPatternRefusedError`, `IamUserSourcedPatternError`,
  `IamRoleLimitExceededError`, `IamPolicyCompileError`, `IamValidationError` — is
  gone, root export included. Every one of those throws, and every other throw
  across the package, is now a single `IamError` carrying a `.code` from the new
  `IAM_ERRORS` map. `.name` is `'IamError'` on all of them, so code that switched
  on `.name` to tell error kinds apart stops distinguishing anything; code that
  read `.message` now gets the bare code (`'IAM_CONDITION_OPERAND_TYPE'`, not the
  old field/operator sentence) — `explain()`'s `conditionError` trace field
  inherits this, so a rule that Indeterminates now traces to the code alone,
  not the old prose. Whatever the deleted classes carried as properties
  (`.policyId`, `.field`, `.reason`, and so on) lives in `.meta` instead, read
  with the new `metaOf(err, code)` — root-exported alongside `IamError`,
  `IAM_ERRORS`, `hasIamErrorCode`, `throwIamError`, `asIamError` and
  `rethrowIamError`. `hasIamErrorCode(err, code)` replaces every adapter's old
  bespoke `isXxx`/`instanceof` check for matching an error thrown by a
  separately-installed copy of this package.

  **Behaviour and type changes to be aware of.** The Nest action fallback and the
  drizzle re-grant semantics both change observable behaviour, in the fail-closed
  direction in the first case and from a lost write to a completed one in the
  second. The HTTP list change turns a silently empty catalog into a thrown error,
  which is the point, but a server answering with an envelope will now fail loudly
  where it used to fail quietly. The same applies to role rows across every
  adapter: `listRoles` and `getRole` now reject where they used to skip the row or
  answer `null`, so a store with a corrupt role row stops serving decisions instead
  of serving one with the denies missing. An empty `secret` on the redis
  invalidator is now a constructor error. `iamNestAccessGuard` now throws instead
  of resolving `false` when no valid subject id is found; a caller relying on
  Nest's default 403-via-`false` for that case needs an exception filter (or a
  custom `onUnauthorized` returning what it wants) — the same shape
  `createIamAdminOperations` already requires. An `actor` that is empty, longer than
  1024 characters or not a string now throws `IAM_ENGINE_PARAM_INVALID` from
  `engine.admin`; the server admin routers already drop an empty one. `IamAdminAudit.Target` narrows from five members to
  `'policy' | 'role' | 'role-assignment'`; consumers receive these events rather
  than construct them, so a narrowing removes switch arms that could never be hit,
  but it is a public type change. The release bump is left as it stands for you to
  decide.

## 5.10.0

### Minor Changes

- bde674e: Authorization-correctness audit: behaviour fixes and the documentation defects
  that were hiding them.

  ### The permission map allowed what `can()` denied

  `permissions()` evaluated every check against a resource with no attributes,
  while keying the answer by `resourceId`. A caller reads that key as an answer
  about that instance, but a rule conditioned on `resource.attributes.*` could not
  fire, so a deny written that way was invisible: `read:post:42` came back `true`
  for the very row `can()` refuses.

  `IamClient.IPermissionCheck` now takes an optional `attributes`, and each check
  is evaluated against the attributes it carries. A check that omits them is
  unchanged, and still answers about an instance that has none — now stated in the
  reference instead of being inferred from the key.

  The route guards had the same hole, and it was not structural. NestJS's
  `iamNestAccessGuard` already accepted a `getResourceAttributes`; the express and
  Hono `iamAccessMiddleware`s already took attributes synchronously through
  `getResource`. The rest could not be told at all. Express and Hono's `iamGuard`,
  `withIamAccess` and `createIamNextMiddleware` now take the same
  `getResourceAttributes` option Nest has; `checkIamAccess` and the checker
  `createIamSubjectCan` returns take the attributes as an argument. Supplying them
  costs a load the guard exists to skip, so it stays opt-in: omit the callback and
  the guard remains the coarse gate on type, id and scope, with the
  attribute-dependent rule re-checked by `can()` once the row is in hand. All
  eight surfaces are now pinned against one policy so they cannot drift apart.

  ### A dot in the resource type retired a `:*` deny

  `resources: ['posts:*']` is documented to cover everything under `posts:`, and
  it did — until the resource type contained a dot anywhere. The three evaluators
  each switched to a dot-only matcher whenever either side contained a `.`, and
  that matcher ignores `':*'` entirely. So a deny rule covering `posts:comment`
  silently stopped covering `posts:comment.reply`: adding a dot to a resource
  type removed it from every colon-wildcard rule in the policy set.

  The policy-target level never switched, so the policy was still selected while
  its own rule missed — the inconsistency that made it invisible.

  All three evaluators (interpreter, compiled table, `explain()`) now use the
  documented matcher, which reads the separator from the _pattern_ and treats one
  in the request as data. `.*` subtree matching, bare-literal behaviour and the
  "a `:` pattern never matches a `.` type" rule are unchanged and pinned.
  `matchesResourceHierarchical` stays exported as the strict dot-only variant and
  is documented as no longer used by the engine.

  ### A route guard named the wrong row, or none

  The guards that read the resource id read one path param, `id`, and could not be
  told otherwise. On a nested route that names a different row: `/orgs/:id/posts/:postId`
  guarded as a `post` sends the **org's** id as `resource.id`, so a rule denying a
  particular post, or comparing `resource.id` against what the subject owns, was
  answered about the wrong instance. Express and Hono's `iamGuard` and
  `withIamAccess` now take the `getResourceId` option Nest already had; the default
  is unchanged.

  `createIamNextMiddleware` had no id at all. It matches a path prefix and knows
  the rule's resource type, so a rule reading `resource.id` could not fire and the
  request passed — the same fail-open shape as an attribute rule with no
  attributes. It now takes `getResourceId` too, with no default, because only the
  rule's own path shape says which segment is the id.

  The resolved id is also handed to `getResourceAttributes` on every guard, so a
  loader can fetch the row the check is actually about rather than re-deriving it.

  ### A Server Component check ignored the environment

  `checkIamAccess` and `getIamPermissions` passed `undefined` where every other
  integration passes a request-derived environment, and neither accepted one. A
  policy keyed on `environment.ip`, `environment.userAgent` or a custom key read
  as a non-match, so a deny that fired in Next middleware was inert in a Server
  Component asking the same question. Both now take an `environment` argument and
  forward it.

  ### A wedged database hung every admin call forever

  `adapterTimeoutMs` is documented as a per-adapter-call timeout and was wired
  only into the decision path. Against an adapter that never answers, `can()`
  returned `false` as designed while every `engine.admin` call — including
  `admin.listPolicies()`, the _same adapter method_ `can()` bounds — never
  settled. An admin route or dashboard hit a wedged database and hung, with no
  error, no audit event, and nothing to say whether the write had landed.

  All seventeen admin operations now run under the same timeout and reject with
  the call named. Reads pass the abort signal through, so an adapter that honours
  it cancels the query. Writes take no signal, so the timeout frees the caller
  while the write runs on: a rejection means "not confirmed" rather than "not
  applied", and every admin write is idempotent by id. The transaction-bound
  admin stays unbounded on purpose — aborting mid-transaction leaves the
  transaction for the caller to roll back — and that exclusion is now pinned by a
  test rather than left to be rediscovered.

  ### An admin write over HTTP was recorded as nobody's

  The admin routers authenticate a caller and hand it to their own audit hook.
  They never handed it to `engine.admin`, so the engine's `onMutation` fired with
  no actor and the SQL adapters wrote `created_by` / `updated_by` as null for
  every request-driven write — the columns the drizzle and prisma schemas ship for
  exactly this. An operator who wired `onMutation` instead of `onAdminMutation`
  had no attribution at all, and nothing said so.

  All four routers now forward a string `authorize` answer to `engine.admin`. An
  object answer — a claims object, the documented common case — still names no one
  to the engine, because its actor is a string and picking a field would be a
  guess; the new `getMutationActor` option picks it. A value that names no one,
  blank or non-string, is discarded rather than written.

  `admin.import` had the same defect one layer down: it stamped its mutation
  events with the actor it was given and passed nothing to `adapter.savePolicy` /
  `saveRole`. It was the only admin write in the package that did. Fixed, and
  every engine-side write is now pinned against a recording adapter so a new one
  cannot be added without provenance.

  ### `preload({ validator: true })` never ran the validator

  The flag loaded the lazy validate chunk and then dropped it on the floor: the
  module was imported, `validatePolicy` and `validateRole` were never called, and
  `preload()` resolved. Since `engine.admin` is the only thing that validates —
  all six adapters call the same write gate, the read path validates nothing — a
  row that entered storage another way (a migration, a seed script, a restore, a
  direct SQL insert, another service writing the same table) was loaded and
  evaluated exactly as stored, and nothing in the package could tell an operator.

  Which matters because the two failure modes differ. A condition the evaluator
  refuses is Indeterminate and the policy denies: loud, fail-closed, visible on
  the first request. A row that merely never matches — an action carrying a
  trailing newline from a CSV import, an unreachable resource pattern — just
  misses, so a **deny** in that shape silently never fires and the request is
  allowed.

  `preload({ validator: true })` now reads the roles too and validates every
  stored policy and role, throwing once with the exact number of offending rows
  and up to ten named with their reason. Only `type: 'error'` issues fail the
  boot; a `BROAD_ALLOW` warning does not. Without the flag `preload()` reads no
  roles and runs no validator, so the cost stays opt-in.

  ### A route guard could not name the tenant it was deciding in

  The access request has four dimensions — action, resource type, row, scope —
  and the scope was the one no guard could derive from the request. `iamGuard`
  (express and hono), `withIamAccess` and `createIamNextMiddleware` took only a
  fixed `scope` fixed at mount time, so on the canonical multi-tenant route,
  `/orgs/:orgId/posts/:postId`, every check ran with `scope: undefined` even
  though the tenant was in the path. Only the nest guard could already read one
  per request.

  Running unscoped is not neutral in either direction. A scoped assignment —
  `assignRole('u1', 'editor', { scope: 'org-1' })` — only enriches the subject
  when the request carries a matching scope, so the grant did not apply and the
  guard denied a caller who genuinely held the role. A rule conditioned on
  `scope` is the opposite: the field resolves to `null`, the condition does not
  match, and a **deny** in that shape silently never fired.

  All four now take `getScope`, matching the extractor the two
  `iamAccessMiddleware` surfaces already had and the shape nest already used. A
  fixed `scope` still wins where both are given, so existing mounts keep their
  meaning, and the resolved scope is handed to `getResourceAttributes` so an
  attribute loader can read the row from the right tenant.

  ### A fail-closed deny told the observers nothing

  `afterEvaluate`, `onDeny` and `onMetrics` fired for every verdict the evaluator
  produced — and for none of the verdicts the engine produced without reaching
  it. A malformed `subjectId` was refused silently, with no hook at all. An
  adapter that would not answer fired `onError` and then denied, unobserved.
  `permissions()` returned an all-`false` map on a batch load failure after one
  `onError`, and a `false` per check that threw with only a metric.

  These are exactly the denials worth watching. During an adapter outage the
  engine refuses every request while `iamCreateMetricsAggregator().snapshot()`
  held `total` and `deny` flat — an authorization failure that reads on a
  dashboard as a traffic drop rather than a deny spike, and a security log fed by
  `onDeny` that records nothing for the whole window.

  Every verdict now reaches the observers. `decision.failure` names the path:
  `'input'` for a malformed subject id, `'resolution'` for a subject or policy
  load that threw, `'evaluation'` for a throw mid-check. `permissions()` emits one
  per map entry, because there is one verdict per map entry, and
  `{ telemetry: false }` still reports the deny while skipping the metric, as it
  already did on the evaluated path. A malformed id does not also fire `onError`:
  it is input, not a fault.

  ### A mistyped `scopeCombine` widened the role set

  `policyCombine` has a boot-time guard because both evaluators branch on one
  literal and fall through to the most permissive option for anything else. The
  two scope settings have the identical shape and had no guard at all.

  `scopeCombine` is the sharper of the two, because its fall-through is the
  _wider_ branch. A subject holding `admin` at `org-1` and `viewer` at
  `org-1.team-a`, checked at `org-1.team-a` under `scopeMode: 'hierarchical'`,
  resolves to `['viewer']` with `'override'` and to `['admin', 'viewer']` with
  anything that is not that exact string — so `'overide'` in a config file
  silently handed the caller every ancestor scope's roles, and `can('delete')`
  flipped from `false` to `true`. `scopeMode` falls through to `'flat'`, which is
  narrower, but it still means a hierarchical deployment quietly stops honouring
  descendant scopes.

  Both are now refused at construction with the same message shape as
  `policyCombine`, so a bad value is a failed start rather than a quiet change of
  meaning.

  ### A mistyped `mode` turned every deny into an allow

  `IConfig.mode` was assigned with a bare `?? 'production'` and never checked,
  while every site that reads it compares `this._mode === 'production'`. So
  `'prodution'` did not fail, and did not run production either — it selected
  development behaviour at all nine sites at once.

  The worst of those is `check()`. In development it answers an `IDecision`
  object instead of a bare boolean, and that object is truthy even when it
  denies, so `if (await engine.check(...))` admitted every denial. TypeScript
  could not catch it: `TMode` is a type argument that `mode` does not have to
  agree with, so the call site still read as `boolean`. `explain()` also became
  callable, exposing policy ids, rule ids and condition values in what the
  operator believed was production, and the existing
  `mode: 'production'` + `policyCombine: 'first-applicable'` guard was bypassed,
  because the typo is not the string that check compares against.

  `mode` is now refused at construction with the same message shape as
  `policyCombine`, which also closes the `first-applicable` bypass.

  ### `constructor` and `toString` were usable as condition operators

  `evalCondition` dispatched with a bare `ops[cond.operator]` and then checked
  `typeof op !== 'function'`. `ops` is an object literal, so every
  `Object.prototype` member is a function on it and passed that check.
  `constructor` returned a boxed object and `toString` returned the string
  `"[object Undefined]"` — both truthy — so the condition reported as satisfied
  without ever comparing anything.

  A rule carrying one fired unconditionally: an allow rule granted, and a deny
  rule guarded by `none` was retired. It happened in both modes, because the fast
  path's `conditionMayThrow` had already classified these names correctly — it
  uses `Object.hasOwn` — and handed the policy to the interpreter, which is where
  the truthy answer came from.

  The write-path validator refuses these names, so only a row that reached
  storage another way — a seed, a migration, a direct write — could carry one.
  That is the same gap `preload({ validator: true })` exists to close.

  Dispatch is now own-property only in `evalCondition`, in the interpreter's
  combining-algorithm lookup, and in the public `iamEvaluateOperator`, which
  previously let a policy linter report such a condition as satisfied.

  ### A mistyped `deny` was outvoted by its own policy's allow

  `IRule.effect` is typed `'allow' | 'deny'`, and every branch that reads it tests
  both names positively. An earlier fix made an unrecognised effect vote for
  neither side, which is fail-closed for a policy whose _only_ rule carries it —
  nothing matches, so `defaultEffect` answers — and that is the shape that was
  tested.

  Give that deny a sibling allow in the same policy and it inverts. Measured, one
  `deny-overrides` policy with an unconditional allow and a second rule spelled
  `'DENY'`: `can()` answered **true**, against `false` for `'deny'`. The compiled
  table agreed, by a different route: its flat model reads a non-allow effect as a
  deny, so the cell became DYNAMIC, and the DYNAMIC cell asks the combiners, which
  read it as neither.

  An unrecognised effect is now Indeterminate rather than an abstention, which is
  the same rule already applied to an unanswerable condition and an unknown
  combining algorithm. `policyHasDenyRule` counts anything that is not `'allow'`,
  so the Indeterminate denies instead of casting `defaultEffect`, and the policy
  is reported through `onPolicyError` naming the offending rule.

  The write path refuses these rows, so only a seed, a migration or a direct write
  can carry one.

  ### A deny with a broken priority was outranked by every allow

  `first-match` and `highest-priority` rank matched rules by `rule.priority`.
  `rulePriority` read a priority that was not a finite number — `NaN`, `null`,
  `'urgent'`, or absent — as `0`. That is a real rank, the lowest meaningful one,
  so the rule stayed in the ranking and lost to any allow above it.

  Measured, a `highest-priority` policy holding an unconditional allow at priority
  5 and a deny carrying `'urgent'`, `-Infinity` or no priority at all: `can()`
  answered **true** in both evaluators, against `false` for the same deny at
  priority 9. Reading it as `-Infinity` loses the same way.

  A priority the engine cannot rank is now Indeterminate, matching the rule
  already applied to an unanswerable condition, an unknown combining algorithm and
  an unrecognised effect. Both evaluators refuse it at policy level, after the
  NotApplicable tests they already share, so they refuse exactly the same
  requests; the compiled table's flat model never reads `priority`, so such a
  policy is forced out of it. `deny-overrides` and `allow-overrides` do not rank,
  and are unaffected.

  The write path refuses these rows, so only a seed, a migration or a direct write
  can carry one.

  ### Production allowed what development denied for a rule with no conditions object

  `IRule.conditions` is required, and `evalConditionGroup` refuses anything that
  is not a condition group. The fast path's `conditionMayThrow` classifier
  disagreed: it read a node that is not an object — `undefined`, `null`, a string,
  a number — as a leaf that cannot throw. So `idx.mayThrow` stayed false, the fast
  path scanned the policy itself instead of handing it to the interpreter, and
  `allow-overrides` returned on its first unconditional allow without ever
  reaching the broken rule.

  Measured, an `allow-overrides` policy with an unconditional allow and a deny
  whose `conditions` was absent, `null` or a string, made residual by a `*`
  resource: `can()` answered **false** in development and **true** in production.
  The same shape nested one level down (`{ all: [null] }`) behaved the same way.

  A non-object node is now a throw site at every depth, so the fast path delegates
  and both modes refuse identically.

  `evalConditionGroup` also reports it properly. `'all' in group` raises a bare
  `TypeError` on a non-object, which is Indeterminate to a caller but arrives
  without a duck-iam message — and it fired before the branch written to describe
  a non-object could run, so that branch was unreachable. The non-object test now
  runs first and throws `IamConditionGroupError('unknown-keys')` naming what it
  saw.

  The write path refuses these rows, so only a seed, a migration or a direct write
  can carry one.

  ### `explain()` disagreed with the decision it was explaining

  `explain()` reaches its verdict through its own combiner switch and its own
  target matching, which makes it a third evaluator — and nothing compared it to
  a verdict. Adding that comparison to the 6000-catalog differential found five
  disagreements.

  Reported **allow** where `can()` denied: an unrecognised `rule.effect` (the
  combiner matches `'deny'` and `'allow'` positively, so a mistyped one voted for
  neither) and a non-finite `rule.priority` (never checked at all). An unknown
  combining algorithm fell off the end of the switch and raised
  `Cannot destructure property 'effect'` out of `explain()` itself, so the
  diagnostic crashed on exactly the input it exists to explain.

  Reported **deny** where `can()` allowed: a throwing condition on a rule that
  does not target the request poisoned the whole policy, though `ruleApplies`
  never evaluates such a rule's conditions; and a throwing permission inside the
  allow-only RBAC union was not allowed to abstain, though the decision path lets
  it.

  The policy-level refusals now come from one place and run behind the same
  rule-target test the two evaluators share. `explain()` answers `defaultEffect`
  directly when no rule matched, so the combining algorithm is never consulted
  where it has no arm, and the hand-copied policy target matcher is gone in
  favour of `policyApplies`. A non-object condition group is reported by name in
  the trace rather than as a bare `TypeError`.

  ### A role grant retired an explicit deny under `first-applicable`

  `policyCombine: 'first-applicable'` stops at the first policy that is not
  NotApplicable, so whichever policy comes first is the decision. `loadAllPolicies`
  handed over the synthetic `__rbac__` policy first — a policy the operator never
  wrote, generated from the role definitions.

  It is applicable to any action/resource pair _any_ role grants, so it decided
  both ways it should not have. A subject holding a role that grants
  `delete` on `post` got that allow and never reached the ABAC policy denying a
  locked post: granting a role widened access past an explicit deny. A subject
  holding no such role got the RBAC policy's `defaultEffect` deny and never
  reached an ABAC policy that would have allowed.

  The generated policy now goes last, in `evaluate` and in `explain`'s
  `decideFinal` through one shared helper, so the trace and the decision cannot
  name different policies. `'and'` and `'allow-overrides'` fold every applicable
  vote and are unchanged. The order of the stored policies themselves is still the
  adapter's row order, as it is for rule order, and no adapter orders
  `listPolicies`.

  ### A mistyped action in a policy rule was reported for roles and not for policies

  `createIam` constrains `engine.check` to the declared action and resource
  unions, so anything a rule names outside them can never be requested.
  `createIam(...).validateRoles` has always reported that for a grant —
  `UNREACHABLE_TARGET`, an error. `createIam(...).validatePolicy` did not pass the
  vocabulary through at all, so the same typo in a policy rule returned
  `valid: true`.

  The direction that matters is the deny. A policy that allows `'*'` on `post`
  and means to deny `delete`, written `actions: ['delet']`, answers `can('delete',
'post')` with `true`; spelled correctly it answers `false`. Nothing reported it.

  `validatePolicy` now takes the same optional declared surface and checks
  `rule.actions`, `rule.resources`, `targets.actions`, `targets.resources` and
  `targets.roles`. Patterns are cleared through the engine's own `matchesAction`
  and `matchesResource`, so a prefix is accepted on exactly the values it would
  match at runtime and the action axis's lack of a dot form is honoured. The bare
  `validatePolicy` export is unchanged, as the bare `validateRoles` is.

  ### A role grant the engine honours was reported as unreachable

  The vocabulary pass `createIam(...).validateRoles` runs matched a grant against
  the declared list with `includes`, so only a literal or `'*'` could clear it.
  `validateRoles` takes the **unconstrained** `IRole` on purpose — it exists for
  rows read from a store, a config file or an admin form — and the engine honours
  a prefix pattern in a role permission: `{ action: 'post:*', resource: 'org.*' }`
  grants `post:create` on `org.team` and nothing else.

  That grant came back `valid: false` with two `UNREACHABLE_TARGET` errors, which
  `PolicyBuilder`-style callers and admin UIs read as a refusal. Each axis is now
  cleared by the matcher the engine actually uses — `matchesAction`,
  `matchesResource`, `matchesScope` — so `'post:*'` and `'org.*'` pass, while
  `'admin.*'` on the action axis is still reported (there is no dot form there)
  and `'org-1.*'` as a scope is still reported (scopes match exactly).

  ### A non-string entry in `policy.targets` retired the policy, or the whole engine

  `validatePolicy` type-checked every entry of `rule.actions` and `rule.resources`
  — string, no control characters — and checked `targets.actions`,
  `targets.resources` and `targets.roles` only for `Array.isArray`. Not one entry
  inside them was looked at, and the vocabulary pass skipped a list that was not
  already all strings, so a malformed target was the one corner nothing read.

  Both outcomes are reachable from a policy the validator called `valid: true`:

  - **A target the roles axis cannot match retires the policy's denies.**
    `targets.roles` is compared with `includes`, so a number — or a role id
    carrying a stray control character — matches no subject. The policy becomes
    NotApplicable for everyone and the deny inside it never runs. Measured with a
    policy that allows `'*'` and denies a locked resource: with
    `targets: { roles: ['editor'] }` the locked request answers `false`; with
    `roles: [42]` it answers `true`.
  - **A target on the action or resource axis takes the process down.**
    `matchesAction` calls `.endsWith` on the pattern, so a number throws while the
    compiled table is being built. The engine fails closed and warns, but every
    request in that process is denied until the row is removed.

  Entries are now checked the way rule entries always were, per axis and per
  index, so the write path refuses the row: `savePolicy` reports
  `targets.roles[0] must be a string`. Rows already in a store are not
  re-validated, so the runtime behaviour above is pinned by tests rather than
  changed.

  ### The published policy schema refused four shapes the validator accepted

  `POLICY_JSON_SCHEMA` is published so operators can gate policies in an admin UI
  or in CI, and its contract is one-directional: anything it rejects,
  `validatePolicy` rejects too, so a policy the runtime accepts always validates
  there. Four shapes broke that, all of them fields `IPolicy` and `IRule` already
  type:

  | Shape                                   | `validatePolicy` | schema   |
  | --------------------------------------- | ---------------- | -------- |
  | `description` on a policy, not a string | accepted         | rejected |
  | `description` on a rule, not a string   | accepted         | rejected |
  | `metadata` on a rule, not an object     | accepted         | rejected |
  | `targets: null`                         | accepted         | rejected |

  `description` and `metadata` were listed in the known-key sets and type-checked
  nowhere; `targets: null` was explicitly skipped. The validator now checks all
  four, which is the side that was wrong — no adapter produces any of them (both
  drizzle and prisma drop a null column rather than passing it on), and `explain()`
  renders a rule `description` into the trace it hands an operator.

  **Behaviour change:** `savePolicy`, `admin.import()` and `PolicyBuilder.build()`
  now refuse a policy carrying `targets: null` or a non-string `description`.
  TypeScript callers cannot write any of these shapes; plain-JS and JSON callers
  that did were writing a policy the published schema already rejected.

  ### The fuzzer pinning that contract tested it on 147 policies out of 4000

  The randomised half of `schema-validator-agreement.test.ts` generated each slot
  independently from its own pool, so almost every policy was invalid for some
  unrelated reason and never reached the implication under test — `validatePolicy`
  accepted 147 of 4000. `targets` was not in the generator at all (one constant,
  `{ actions: ['read'] }`), and `description`, `metadata` and `priority` were
  constants too, which is why the four shapes above survived 4000 passes a round.

  Its non-vacuity guard asked a _different_, simpler generator whether it produced
  accepted policies, so the number it reported said nothing about the generator
  being pinned.

  The generator now builds a valid policy and perturbs one slot (sometimes two)
  from a pool covering every optional field, and the guard runs on that same
  generator: 1417 of 4000 accepted, against a floor of 1000. Reverting any of the
  four fixes above now fails it; before the rewrite, reverting the `rule.metadata`
  fix did not.

  ### Vue's access state shared the permission map the caller still held

  `createAccessState(map)` put the caller's object straight into its `ref`, and
  `update(next)` assigned `next` itself. React's `AccessProvider` and the vanilla
  `IamAccessClient` both copy the map in and both say why in a comment;
  `createIamPermissionChecker` shares it deliberately and documents that. Vue was
  the one surface that shared it silently — and it shared in both directions,
  since the `Ref` also hands the stored object back through `permissions.value`.

  So on Vue, and only on Vue, `map['delete:post'] = true` after construction made
  `can('delete', 'post')` start answering `true`, with no reactivity triggered:
  `ref()` sees an assignment to `.value`, not an edit inside the object it holds.
  The same write through `state.permissions.value` did the same thing. The map is
  client-side and the server re-checks, so this is a UI-correctness and
  cross-binding-consistency bug rather than a bypass — a gate rendered from a map
  somebody else could edit.

  `createAccessState` now stores `Object.freeze({ ...map })`, in the constructor
  and in `update`, which closes both directions: the copy defends the map you
  handed in, the freeze defends the one you read back.

  The reference doc's ownership matrix was wrong in two more cells while it was
  there: it said a write into the map React's `AccessProvider` hands back changes
  `can()`, but that snapshot has been frozen all along. All four surfaces are now
  pinned by one table-shaped test rather than by prose.

  ### A Next route handler's own error was reported as an authorization failure

  `withIamAccess` wrapped the route handler in the same `try` as the permission
  check, so anything the route threw came back through the adapter's `onError` —
  documented as _"handles thrown errors during evaluation"_ — and the client got
  the IAM layer's 500 `{error:'Internal server error'}` instead of whatever the
  route meant to answer. Next's own error handling never saw it.

  Only half the time, which is the part worth knowing. The call was spelled
  `return handler(req, ctx)`, with no `await`, and an unawaited `return` inside a
  `try` still routes a _synchronous_ throw to the `catch` while letting a
  rejection past. So the same route error behaved differently depending on
  whether the route was declared `async`.

  Hono had this fixed a round earlier, and it was written up then as hono being
  "the only one of the five". That was wrong: the check behind it looked for an
  _awaited_ downstream call inside the try, and `withIamAccess` was not awaiting.

  `handler(req, ctx)` now sits outside the try, as `await next()` does in hono.
  `cross-adapter.test.ts` runs the assertion against both spellings, and a new
  express control in the HTTP e2e boots a real express app to show why the one
  adapter still calling its downstream inside the try is unaffected: express
  dispatches each layer inside a try of its own and turns the throw into
  `next(err)` before it could unwind.

  ### A malformed role grant in the file store turned a deny into an allow

  The file adapter's assignment parser dropped a malformed `{role, scope?}`
  entry, reported it through `onPolicyError`, and answered the read with the
  grants that did parse. Losing a grant reads like _less_ authority, so this
  looked safe. It is not: a policy's `targets.roles` names the subject's
  **grants**, and `policyApplies` drops a policy whose targets no longer
  intersect the subject's roles. A deny policy targeting `banned` stops applying
  the moment the `banned` grant cannot be read, and the allow that the same file
  grants through another role carries the decision.

  Measured through the engine, with an `allow-all-read` policy and a
  `deny-banned` policy targeting `targets.roles: ['banned']`: a subject holding
  `reader` + `banned` is denied; the same subject whose `banned` entry is
  `{role: 'banned', scope: 5}` — a number where a string belongs — is **allowed**.
  Same for `{role: 42}`, for a bare string entry, and for a row that is not an
  array at all.

  The same file already fails closed for a corrupt _attributes_ row, for the same
  stated reason, so the fix is that design applied to assignments: the row moves
  into `corruptAssignments`, `getSubjectRoles` and `getSubjectScopedRoles` throw,
  and `assignRole` / `revokeRole` / `updateAssignmentScope` refuse — an
  incremental edit would write back a row with the unreadable entry silently
  gone.

  The second half was worse than the read. `_serializableState` wrote the
  _parsed_ assignments back, so the next flush of any kind — an unrelated grant
  for another subject — erased the malformed entry from disk permanently, and the
  store then looked clean. The raw row is now written back verbatim, as the
  corrupt attributes row already was, so the file still holds what an operator
  has to repair. `deleteRole` cannot sweep a row it refuses to read, and now
  reports each one it skipped rather than implying the role is gone.

  ### The HTTP adapter answered a subject read with the half of the list that parsed

  The same defect as the file store above, at the adapter where the payload is
  remote and least trusted. `parseHttpSubjectRoles` skipped any element that was
  not a non-empty string and `parseHttpSubjectScopedRoles` skipped any element
  whose `role` or `scope` was not one, both silently, and both returned the rest.
  A test pinned that as correct on the premise that "roles are allow-only" — the
  premise the file-store finding had already disproved.

  Measured through the engine over a fake server, with a `deny delete:post`
  policy at `targets.roles: ['contractor']` and a subject holding `editor` +
  `contractor`: the well-formed list denies, and the same list with the
  `contractor` entry arriving as `{role: 'contractor', scope: 'org-1'}` — the one
  server mistake the endpoint contract explicitly warns about — **allows**, with
  nothing reported. Same for `null`, `42` and `''` in that position. A payload
  where _every_ element is malformed already failed closed, because a subject with
  no roles has no allow either; only the partial list flipped the verdict, which
  is why it survived.

  `adapters-runtime.md` had documented the throwing behaviour as the contract for
  both methods for as long as the drop existed. The parsers now match it: the
  element that will not parse fails the read, naming its index and its type but
  never its value. A row carrying no `scope` on `/scoped-roles` throws too — the
  two endpoints are disjoint by contract, so that row is the server mixing them
  up rather than a global grant. A malformed _catalog_ row from `GET /roles` is
  still dropped and reported, because a policy left targeting it is now reported
  in its own right; a dropped grant has no such witness.

  ### A subject's grant of a role nothing defines lost every role it inherited

  The grant-side half of the target check above, and the case that one could not
  see. `resolveEffectiveRoles` deliberately keeps a directly assigned role id that
  no stored role defines, so the id still matches an ABAC rule naming it and the
  grant looks intact. But there is no row to read `inherits` from, so every role
  that id conferred is silently absent — and a deny targeting one of _those_
  retires.

  Measured through the engine with a `deny delete:post` policy at
  `targets.roles: ['contractor']` and a subject holding `staff` + `editor`, where
  `staff inherits contractor`: with the `staff` row present the subject is denied;
  with the `staff` row missing from the catalogue the subject is **allowed**, and
  nothing is reported — the policy's own target, `contractor`, is stored and
  healthy, so the target check stays quiet. A subject holding `contractor`
  directly is still denied, and one holding only `editor` is still allowed, which
  is what makes the middle row a finding rather than an engine that denies.

  Four adapters drop a malformed role row rather than refusing it, on the reasoning
  that role permissions are allow-only and a role nobody can resolve grants
  nothing. The first half is true and the second does not follow: the drop is
  tolerable only because something reports the grants left pointing at nothing.
  Now something does, de-duplicated per role id — the absent definition is what
  needs repairing and every holder shares it. Both grant paths report, global and
  scoped. It changes no verdict.

  The premise had been written into five comments and a test-file header across
  the adapters; those now say what is actually true.

  ### A misspelled action or resource target retired a policy in silence

  The third carrier of the same defect. `targets.actions` and `targets.resources`
  are matched against the request, so an entry naming an operation the policy's
  own rules never mention admits nothing and the policy is skipped for every
  request — the same retired deny as a `targets.roles` entry naming no stored
  role, which is already reported.

  Measured with a `deny delete:post` rule: `targets: {actions: ['delte']}` allows,
  `{resources: ['psot']}` allows, and both are silent, while the identical typo in
  `targets.roles` is reported. Spelled correctly, or with no targets at all, the
  deny fires.

  No catalogue is needed to see it. The engine is never handed the declared
  vocabulary — that lives on `createIam` and reaches only its `validatePolicy`,
  which callers invoke or do not — but a policy's own rules are the vocabulary
  that matters: if no pattern in any rule could match a request the targets admit,
  the policy cannot fire whatever the catalogue says. Pattern intersection follows
  the matchers, so `*` intersects anything and a prefix form keeps its separator,
  leaving `post:*` and `post.*` disjoint exactly as `matchesResource` treats them.
  One live rule among dead ones keeps the policy reachable and quiet.

  ### A condition reading a misspelled path silently stopped its deny from firing

  One level below the targets: a rule's condition `field`. `resolve` answers
  `null` for a path whose root is not `subject`, `resource` or `environment`, and
  for one carrying a prototype key at any segment — on every request, for every
  input. The rule then never matches, and the deny never fires.

  Measured with a deny given a companion allow in the same policy, so the verdict
  distinguishes a deny that fired from one that did not:
  `subject.attributes.banned` denies, `resource.attributes.sensitive` denies, the
  same subject unbanned is allowed — and `user.banned`,
  `Subject.attributes.banned`, `subject.__proto__.banned` are all **allowed**,
  with nothing reported.

  The oracle already existed. `isResolvablePath` is exported for the validator and
  kept in parity with `resolve` by its own test; it had no caller on the load
  path, because `validatePolicy` is something users invoke and the engine does
  not. The engine now runs it over every rule's conditions when policies load,
  reporting once per policy, rule and path.

  Deliberately not reported: a path that is merely _absent_, such as
  `subject.attributes.bannd`. Its root is legal and its shape resolvable — whether
  the key exists is a fact about the request, and attributes are open-ended. Also
  not reported: a `$`-prefixed value operand, which `evalCondition` already
  reports and answers Indeterminate rather than false.

  ### A rule its own policy's targets excluded could never fire, and the policy looked fine

  The mirror of the dead-target check above. Reporting only when _no_ rule matches
  the targets left the harder case: the policy is reachable, one rule inside it is
  not. The policy fires, so nothing looks wrong — and the deny in the excluded
  rule is gone, better hidden than one in a policy that never applies.

  Measured with an allow and a deny in the same policy under
  `targets: {actions: ['delete']}`: the deny spelled `delete` denies, the deny
  spelled `delte` **allows**, and nothing was reported either way, because the
  allow rule kept the policy reachable. Same by resource.

  Each excluded rule is now reported on its own, once per policy, rule and
  dimension. A policy whose rules are all excluded is still reported once at the
  policy level rather than once per rule. A wildcard target admits everything, and
  a policy with no targets has nothing to judge its rules against, so both stay
  quiet.

  **The test that had to change.** The dead-target work had pinned "one live rule
  among dead ones keeps the policy reachable" with `reported: []`. That was the
  conservative choice at the time and this round measured it wrong: the policy is
  reachable, and the dead rule still needs naming. It now asserts the policy-level
  silence _and_ the new per-rule report.

  ### A `0` that switches off a timeout or a cap now says so

  `adapterTimeoutMs`, `hookTimeoutMs` and `maxConcurrentSubjectLoads` all read `0`
  as "off", and each one turned off is a fail-closed mechanism. With a timeout, an
  adapter that stops answering makes `can()` deny; with `0` the check hangs
  instead, and never returns. A hook whose promise never settles does the same to
  the evaluation. An unbounded subject loader never sheds a cache-miss burst.

  The non-finite guard beside them cannot catch this - `0` is legal and
  documented. What makes it worth reporting is that `Number('')` is `0`, so an
  environment variable that is set but empty lands on the off switch, while an
  unset one gives `NaN` and is refused outright.

  Each now warns once per process at construction, naming what stops happening.
  Nothing changes for the defaults or for any real value.

  ### The Express middleware no longer answers for errors that are not its own

  Hono and Next both call the downstream handler outside their `try`, each with a
  comment saying why: a route's own error belongs to the framework, not to the
  authorization guard. Express called `next()` inside it.

  Express 4 invokes the next middleware synchronously, so a route that threw
  synchronously came back out of `next()`, was caught by the authorization
  middleware and was answered by its `onError` - a fixed 500 that pre-empts the
  app's own error-handling middleware and reports a route failure as an
  authorization failure. Both `iamAccessMiddleware` and `iamGuard` were affected.

  Both now let a route error past. Evaluation errors, a throwing `getUserId` and
  every other failure the guard is responsible for still reach `onError`
  unchanged, and a denial still answers 403 without calling `next()`.

  ### `mode: 'development'` now announces itself, like the other fail-open setting

  `defaultEffect: 'allow'` has always warned unconditionally at construction, so
  that a log search for fail-open configurations finds it. Development mode is the
  other one, and the sharper of the two: under fail-open a deny still answers
  `false`, but in development `check()` and `authorize()` answer an `IDecision`,
  and an object is truthy even when `allowed` is `false`. `if (await
engine.check(...))` therefore allows every request, denies included. It warned
  nothing.

  The constructor now warns once per process, naming that consequence rather than
  just the mode, and pointing at `.allowed` and at `can()`, which stays a boolean
  in both modes. Worth knowing because `policyCombine: 'first-applicable'` is
  refused in production, so choosing that combine chooses this mode with it.

  ### `setInvalidator` no longer leaves an engine attached in one direction only

  The invalidator was stored before `subscribe` returned, so a `subscribe` that
  threw left an engine that publishes its own revocations and applies nobody
  else's: stale for the life of the process, fleet-wide, with `healthCheck()`
  reporting nothing about it. It is now stored only after `subscribe` returns, the
  engine is left fully detached, and the error reaches the caller.

  `dispose()` detaches the invalidator as well as releasing the subscription, for
  the same reason - an engine that has stopped receiving but still broadcasts is
  the worse half of the pair to keep.

  Two things `subscribe` can hand back are now reported instead of absorbed. A
  return value that is not a function means the subscription can never be
  released, so nothing callable is stored and a warning says so. A teardown that
  throws is still caught - it must not mask the reason for shutting down - but is
  warned about, because the subscription may still be delivering into an engine
  that was already released.

  ### An invalidation the engine cannot apply now drops the caches instead of being ignored

  Events arrive from a transport the operator writes, so the engine now
  shape-checks what it receives rather than trusting the handler parameter's type:
  `kind` must be one of the four, a `subject` event must carry a non-empty string
  `subjectId`, and a `roles` event may carry a non-empty string `roleId` or none.

  Anything that fails that check is applied as `{kind:'all'}` - every local cache
  and the compiled table dropped - and warned about once per distinct reason.
  Before, an unrecognised `kind` was silently ignored, so a newer peer's event
  during a rolling deploy left older instances serving the answer that peer had
  just said was stale; and an event that was not an object threw out of the
  handler, which on an EventEmitter transport is an uncaught exception. A value
  that cannot even be inspected, such as a throwing getter or a revoked proxy, is
  now a reason rather than a throw.

  Note the trade: a transport that delivers malformed messages repeatedly will now
  drop the caches repeatedly where before it did nothing. The warning names the
  reason. There is no fleet amplification - every applied branch is local only.

  The shipped redis invalidator already validated each decoded event and never
  reached this path.

  ### An invalidator whose `publish` fails can no longer take the process down

  `IInvalidator.publish` is operator-supplied code, is allowed to return a
  promise, and runs on the revocation path. The engine called it as a bare
  `void publish(...)`, so a rejection was unhandled - fatal under Node's default
  `--unhandled-rejections=throw` - and a synchronous throw came back out of
  `admin.revokeRole` as a failure, for a revoke that had already landed and
  already cleared the local caches.

  Both are now caught, as every other advisory callback in the engine already was,
  and reported as one `console.warn` naming the event kind and stating that this
  instance is up to date while other instances keep their caches until their own
  TTL expires. No verdict changes, and the local caches are cleared before the
  publish either way, so a transport failure degrades to per-instance TTL
  staleness rather than to a local one.

  The shipped redis invalidator already absorbed and reported its own publish
  failures, so it never reached this path.

  ### A write that timed out no longer leaves the old answer cached

  `adapterTimeoutMs` bounds how long the caller waits, not how long the store
  takes, and an admin write takes `IActorOptions`, which carries no abort signal.
  So a write that times out may well land a moment later. Until now the
  invalidation that follows the write was skipped in that case, and the engine
  kept serving the old answer for a full cache TTL: `revokeRole` could time out,
  the row could be deleted in the store, and `can()` would still return `true`.

  Every single-row admin write — `savePolicy`, `deletePolicy`, `saveRole`,
  `deleteRole`, `assignRole`, `revokeRole` and both paths of
  `updateAssignmentScope` — now invalidates whether the call resolves or throws.
  Dropping a cache entry for a write that did not land costs one re-read; keeping
  one for a write that did land is a revocation that never took effect. The batch
  methods already worked this way.

  `hooks.onMutation` is deliberately unchanged: it still fires only after a write
  resolves, because an audit seam that records writes which may not have happened
  is worse than one that misses a write whose outcome was never learned.

  ### A rule that no request can reach is now reported

  A rule can be unreachable for reasons wholly inside itself, and until now
  nothing said so. An empty `actions` or `resources` list matches nothing. An
  empty `any` group is false for every request - while an empty `all`, an empty
  `none` and `{}` are all true, so the one spelling that reads like "no
  conditions" is the one that retires the rule. `in` against an empty list can
  hold for no value. And a `none` group holding an item true for every request is
  false for every request.

  In each case a deny written that way never fires and the policy around it looks
  healthy. The engine now reports each unreachable rule once through
  `hooks.onPolicyError`, or one `console.warn` when no hook is installed. No
  verdict changes.

  Only falsity that reaches the rule is reported: the walk descends `all` chains
  and stops under `any`, where a false item is a dead disjunct, and under `none`,
  where a false item helps the rule apply. `subset_of` and `superset_of` against
  an empty list are left alone because an empty array field satisfies them - a
  fact about the request, not the policy.

  `validatePolicy` already rejected the empty lists, but nothing on the load path
  calls it, so a seeded row or a migration carried them straight past; the two
  condition shapes were unguarded even at write time. Relatedly, a rule with an
  empty list inside a policy that has `targets` was previously reported as one
  the policy's targets exclude. That was a misdiagnosis - the rule is dead
  whatever the targets say - and it now reports the rule's own list instead.

  ### A deny written against `scope` does not follow the hierarchy its grant does

  Reported and documented, not changed — the behaviour is each operator doing
  exactly what it says.

  In `'hierarchical'` mode a grant at `org-1` reaches `org-1.team-a`, because
  `rolesToPolicy` emits `any: [eq 'org-1', starts_with 'org-1.']` for it. A rule
  an operator writes gets no such help: `scope` is an ordinary field and there is
  no `scope_under` operator, so each obvious spelling of "this scope and below" is
  wrong in a different direction, and two fail _open_.

  Measured with an allow and a deny in one policy, subject granted at `org-1`:
  `eq 'org-1'` denies the parent and **allows** `org-1.team-a`; `starts_with
'org-1.'` denies the child and **allows** the parent itself; bare `starts_with
'org-1'` denies both but also reaches `org-10`, a different organisation. Only
  the two-arm form is right, and it is the one the package already generates
  internally.

  `core-rbac.md` now states this where the generated condition is shown, with the
  table of all four spellings, and `scope-deny-follows-no-hierarchy.test.ts` pins
  them in both modes so it cannot drift. Whether to add a `scope_under` operator
  is a public-surface decision and is on the open-findings ledger.

  ### A recreated role id handed its permissions to everyone who inherited the old one

  `deleteRole` removes the role and, on every adapter, the grants that named it —
  with the reason written into the compliance suite: _"an orphan grant would be
  held again if a role were recreated under the same id."_ An `inherits` edge is
  the other place a role id is written down, and nothing swept it. `iam_roles`
  stores `inherits` as a JSON array, so the SQL foreign key that cascades the
  grants cannot reach it either.

  Measured on the memory and file stores: `u1` holds `reader` and `staff`, and
  `staff` has `inherits: ['ghost']` where `ghost` grants `write:post`.
  `deleteRole('ghost')` correctly takes the write away, but `staff.inherits` still
  reads `['ghost']`. An operator then recreates `ghost` for something unrelated,
  granting `delete:post` — and `u1` can delete, a permission nobody granted them.
  `resolveEffectiveRoles` walks the surviving edge into the new role.

  The interim protection was `resolveEffectiveRoles` dropping an inherited id no
  role defines, which stops the _phantom-allow_ half. It reads in one direction
  only: a role id in `subject.roles` is also a selector — `policy.targets.roles`
  matches it — so cutting the id retires the deny that was targeting it. Measured
  on the same store: a subject reaching `banned` through `staff inherits banned`
  is denied while `banned` is defined and **allowed** once its row is not. Both
  directions escalate, so the state must not arise in the first place.

  `deleteRole` now strips the edges as well as the grants, on all six adapters
  (the HTTP adapter's reference server included), and the compliance suite pins
  both the edge sweep and the end-to-end escalation, so a new adapter cannot miss
  it.

  ### The one write path the scope guard did not cover

  `iamAssertAssignableScope` is the adapter-boundary guard that refuses two scope
  values: `''`, because the redis adapter spells "no scope" as `''` and would
  store it as a global grant, and `'*'` on a grant, because a scoped assignment is
  matched _literally_ — a `'*'` row answers only a request whose own scope is the
  string `"*"`.

  `assignRole` and `revokeRole` called it. So did drizzle's `assignRoleMany` and
  `revokeRoleMany`. `updateAssignmentScope` — the third method that takes a scope
  to write, and the only one that takes two — called it on neither end, on all
  four adapters that implement it. Its own doc comment listed the two methods it
  covered, which is why it read as complete.

  Measured on memory, file, prisma and drizzle:
  `updateAssignmentScope('u1', 'editor', 'org-1', '')` and the same with `'*'`
  both returned `true` and left the subject holding `editor` under a scope no
  request can name. The operator is told the grant moved; it is dead.

  Both ends are now guarded — the `from` as a lookup, so a legacy `'*'` row can
  still be moved off, the `to` as a grant — and two compliance clauses hold every
  adapter to it.

  ### The subject entry outlived the role snapshot it was resolved against

  `IamLRUCache.set` takes a `notAfter` so a derived entry expires with its input,
  and three call sites use it: the RBAC policy expires with the role snapshot, the
  merged policies with the older of their two inputs, and the compiled table
  stamps itself with the read time of its oldest input rather than `Date.now()`.

  The subject entry is the fourth derived value and was not capped that way. It
  holds `resolveEffectiveRoles(assigned, snapshot)` and, for scoped grants, roles
  resolved through `inherits` against the same snapshot, so both halves are only
  as fresh as the role graph they were resolved against. The one cap it did take,
  the optional `getSubjectGrantBoundary`, describes the subject's _assignment_
  rows and says nothing about the role graph.

  Because each subject is written at its own moment, one resolved late in the
  snapshot's life bought a full fresh TTL past it. Measured at the default
  `cacheTTL: 60`, with the `staff -> admin` inherits edge removed at the store by
  another writer: a subject resolved at t=50s still held `delete:post` at t=61s,
  after the engine had re-read the role graph without that edge and was already
  answering deny for every subject resolved since; it converged only at t=110s.
  The exposure is up to one whole `cacheTTL` beyond the point the engine itself
  knows the role changed, and it needs no adapter feature to reach - any engine
  whose roles are written by something other than its own `admin` facet is in it.

  The entry is now capped at `min(grantBoundary, roleCache.expiresAt('all'))`,
  which costs nothing when the snapshot is fresh because the two are then the same
  instant.

  ### A policy targeting a role nothing defines was skipped in silence

  `policyApplies` matches `targets.roles` by equality against the request's
  effective roles and against nothing else; there is no catalogue lookup. An entry
  naming a role no stored row defines therefore matches no subject, and the whole
  policy is skipped on every request. A typo is enough.

  For a deny policy that is a deny that never fires, which is the one outcome this
  engine otherwise refuses to be quiet about - a policy that cannot be read throws
  rather than being dropped, a condition that cannot be answered is Indeterminate
  rather than `false`, a policy that throws still votes deny. Measured with every
  diagnostic hook attached: a `deny delete:post` policy targeted at `contarctor`
  instead of `contractor` let the subject delete, in both modes, with
  `onPolicyError` and `onError` silent.

  The second way in is `deleteRole`. It sweeps the grants and the `inherits` edges
  that named the role, but it cannot sweep this carrier, and the asymmetry is not
  an oversight: `targets.roles: []` means _unconstrained_, so stripping the last
  entry would widen the policy from one role to every subject rather than narrow
  it to none. There is nothing safe to rewrite and nothing to decide at evaluation
  time, since the state is indistinguishable from a policy written before its
  role.

  So the engine reports it instead: one `onPolicyError` per `(policyId, roleId)`
  for the engine's lifetime, or one `console.warn` when no hook is installed. Both
  evaluator paths carry the check - the compiled-table build and the interpreter's
  `loadAllPolicies` - because either can be the only one that runs, and the
  de-duplication is what keeps development mode, where both run, from reporting
  twice. It costs no extra adapter read and changes no verdict.

## 5.9.0

### Minor Changes

- 8a2f514: Close three fail-open gaps and finish the invalidator log redaction.

  **`RuleBuilder.build()` refuses a builder that was never configured.** The
  defaults are the broadest possible grant — `allow` on `['*'] x ['*']` with
  `{all:[]}` conditions, which evaluates true — so `.rule('x', (r) => { ...forgot... })`
  silently pushed an unconditional allow-everything rule into the policy.
  `PolicyBuilder.rule()` had claimed for some time that `build()` already refused
  this; it did not. The validator does detect the shape (`BROAD_ALLOW`) but emits
  it as `type:'warning'`, and `build()` keeps only `type:'error'`, so the verdict
  was computed and discarded with no console output and no return channel.

  The refusal is deliberately narrower than promoting `BROAD_ALLOW` to an error:
  it targets _silence_, not breadth. A deliberate broad grant still builds — say
  `.allow()` — and `validatePolicy` still accepts stored policies carrying one, so
  existing policy data is unaffected. `desc()`, `priority()` and `meta()` annotate
  a rule rather than shaping it and do not count as configuring it; `forScope('*')`
  does count, because it is an explicit statement about scope even though it
  narrows nothing.

  **BREAKING:** `defineRule(id).build()` and `new RuleBuilder(id).build()` now
  throw unless at least one of `allow`, `deny`, `on`, `of`, `forScope`, `when` or
  `whenAny` was called.

  **The `allowFailOpen` gate now covers every public evaluator entry point.**
  `evaluate.public.ts` gated `iamEvaluate` / `iamEvaluateFast` and asserted its
  wrappers were "the only route to the evaluator from outside the package". They
  were not: the barrel re-exported the raw single-policy `evaluatePolicy` /
  `evaluatePolicyFast` straight from `./evaluate`, and both reached the package
  root, so `iamEvaluatePolicy(policy, req, 'allow')` answered `allowed: true` with
  no opt-in and no warning. All four are now gated and pinned together by one test,
  because a half-gated boundary is what made the original claim false.

  **BREAKING:** `iamEvaluatePolicy` / `iamEvaluatePolicyFast` throw on
  `defaultEffect: 'allow'` unless the new trailing `allowFailOpen` argument is
  `true`, matching `iamEvaluate` and `IamEngine`.

  **`explain()` and `can()` agree on condition groups again.** `evalConditionGroup`
  distinguishes `{}` ("no conditions", unconditionally true) from a group carrying
  unrecognised keys (false, so a typo cannot turn a conditional allow into an
  unconditional one). `traceGroup`'s fallback collapsed both to `false`, so
  `explain()` reported a denial for a rule `can()` allowed. The fallback now
  delegates to `evalConditionGroup` rather than reimplementing it — this is the
  third time a hand-copy of the decision logic has drifted from it.

  **The Redis invalidator no longer logs raw tenant-bearing channels.** The earlier
  redaction covered the two drop-warning sites only; `reportSubscribeFailure` and
  the unsubscribe rejection handler still logged `JSON.stringify(channel)`, so a
  NOAUTH, a wrong ACL or a reconnect window wrote the tenant id to stderr. Reaching
  it needs no PUBLISH rights at all — a broker hiccup is enough.

  **The untouched-builder refusal now gates on what the rule became, not on which
  methods were called.** Three shapes still built the exact allow-everything rule
  it was added to refuse. The one that matters is `.forScope(...tenantIds)` with a
  runtime-empty array: `forScope` set the flag before discovering it had no scope
  to apply, so a rule meant to be tenant-restricted built global and passed the
  guard. `forScope` now throws when called with no scopes at all - a restriction
  that names nothing can only be a call-site bug, and `'*'` is how "every scope"
  is said out loud. `.when(w => w)` was the same shape: an empty `all` group is
  `.every` over nothing, which is `true`, so it matches every request; an empty
  callback no longer counts as configuring the grant. `.whenAny(w => w)` is left
  alone deliberately - `.some` over nothing is `false`, so an empty `any` group
  matches nothing and fails closed.

  **BREAKING:** `.forScope()` with no arguments throws.

  **A `$`-sourced `matches` operand is refused at validate time.** `evalCondition`
  returns `false` for one without looking at the request - correctly, since a
  caller-supplied pattern is a ReDoS vector - which makes the condition false for
  every request that will ever arrive. `validate.libs.ts` skipped these with the
  comment "Non-string / $-resolved values are caught elsewhere"; nothing caught
  them. A `deny`-when-`matches` rule written against a request attribute validated
  clean, stored clean, and never fired. New code `ERR_REGEX_USER_SOURCED`, an
  error, matching the two sibling pattern checks beside it. The three literal
  cases (uncompilable, over-long, catastrophic) were already errors and are
  unaffected.

  **`explain()` no longer throws where `can()` denies.** `evaluate` absorbs a rule
  that throws as Indeterminate - the policy votes deny if it carries any deny
  rule, else casts `defaultEffect` - while `explainEvaluation` had no `try` at
  all. On an unknown operator, `conditions: {all: null}` or a non-array group it
  raised out of the caller: a diagnostic failing on precisely the input it exists
  to explain, which is also the shape a hand-edited store row produces. The
  failure is now recorded on the rule trace as `conditionError` and the policy
  casts the same Indeterminate vote, reusing decision's own `policyHasDenyRule`
  rather than reading the rule list a second time. This is the fourth drift
  between these two paths and the third caused by a hand-copy.

  `Explain.IRuleTrace` gains an optional `conditionError`.

  **A dangling inherited role id no longer becomes a phantom role.**
  `resolveEffectiveRoles` added a role id to the effective set _before_ looking it
  up, so an id reached through `inherits` that no role defines landed in
  `subject.roles` carrying no permissions - and a hand-written ABAC rule testing
  `subject.roles contains 'ghost'` fired on it. The route in is ordinary: delete a
  role while another still names it in `inherits`. `deleteRole` cascades the
  _assignments_ on every adapter, so the direct grant goes; the inherited id did
  not. `validateRoles` already calls this state `DANGLING_INHERIT` with
  `type: 'error'`, so dropping it is not a new opinion about the data. Directly
  assigned ids are kept whether or not the catalog defines them - that is a row an
  operator wrote, not one derived from one.

  **BREAKING:** `getEffectiveRoles` and `subject.roles` no longer contain
  inherited role IDs that no stored role defines.

  **Prisma translates `P2003` into the shared unknown-role refusal.** An unknown
  role produced `` Foreign key constraint failed on the field: `roleId`  `` off the
  driver - naming a column of a schema the operator may not have written, in a
  string nothing can branch on - while four adapters raised one shared sentence.
  The driver error is preserved as `cause`. The compliance suite gained the clause
  that would have caught it, plus one requiring the refusal not to echo the
  caller-supplied role id back into an operator log.

  **BREAKING:** `runAdapterCompliance` takes a third `IComplianceOptions`
  parameter. `delegatesRoleExistence: true` waives the _wording_ of the
  unknown-role refusal (not the refusal) for an adapter that delegates role
  existence to a remote server - the HTTP adapter.

  **Nest denies a handler whose `@IamAuthorize` metadata is unreadable.** The
  guard read the metadata and treated anything falsy as "no decorator present",
  so a handler decorated with metadata that did not survive serialisation - or
  that arrived as `null`, `0` or `''` - was allowed through with no authorization
  call at all. Presence and readability are now separate questions: no decorator
  still allows, unreadable metadata routes to `onError` and denies.

  **`iamOptionalStringField` refuses an explicit `null`.** It treated `null` as
  "absent", so `{"scope": null}` on an admin route meant _unscoped_ - a global
  grant - where the caller had written something that reads like "no value". Omit
  the field to mean unset.

  **BREAKING:** an admin request body carrying an explicit `null` for an optional
  string field is now a 400 instead of being silently read as absent.
  `IamValidationError` gained `statusCode = 400`, which is the property Nest's
  base exception filter duck-types.

  **The admin audit trail records a refusal as a refusal.** `iamWithAdminAudit`
  set `success: true` whenever the handler returned normally, and a handler that
  returns a 400/403 response object returns normally - so a rejected mutation was
  written to the audit log as a successful one. `savePolicy` / `saveRole` also
  record the target id now, via the new `iamAuditIdOf`.

  **The Redis invalidator reports dropped inbound messages.** A `secret` present
  on some nodes and not others makes every peer invalidation drop in both
  directions for the whole rollout; caches never converge and the failure is stale
  _allow_. The only report was a `console.warn` coalesced to one line per minute.
  New `onMessageDropped(reason, channel, suppressed)` hook. Separately, the
  coalescing latch was keyed on the channel alone, so attacker-driven inbound
  drops and publish failures shared one 60s budget - one junk message a minute
  suppressed the publish-failure warning for a concurrent broker outage. The two
  kinds now have separate keys.

  **Derived caches inherit their inputs' expiry.** `IamLRUCache` gained
  `expiresAt(key)`, and the RBAC-policy, merged-policy and compiled-table caches
  now cap their own entries at the oldest input's expiry rather than restarting
  the TTL clock. A policy-only invalidation used to re-age the role snapshot,
  which was measured serving a stale allow for 118s under a 60s TTL.

  **`IamSubjectsPanel` carries the devtools guard itself.** `package.json` exports
  every panel individually under `./dt`, and the subjects panel - the only one
  that writes, calling `assignRole` / `revokeRole` / `setAttributes` - had no
  `isDevtoolsAllowed` anywhere in its path when imported directly.

  **The admin read routes run the same authorization phase as the writes.**
  Express, hono and next gated `GET /policies` and `GET /roles` on `authorize`
  alone while nest ran the CSRF check too, so an operator whose `csrfCheck`
  carried any part of an authorization decision had it enforced on reads on one
  of four adapters, undocumented. All four now run `iamRunAdminAuthz`. This is
  not a new refusal for API clients: `iamDefaultCsrfCheck` returns `true` when
  there is no `Sec-Fetch-Site` header at all, which is every non-browser caller.

  **Nest answers a failed admin mutation the way the other three do.** It threw
  the handler's own error untouched, so an internal message reached the client -
  in one of this package's own tests, a fake SQL string naming a password column.
  Express, hono and next all answer a fixed `Internal server error`. Nest now
  throws that, with the original attached as `cause` so a logger loses nothing,
  and `includeErrorMessage` governs the audit string only, as it does elsewhere.
  `IamNest.IAdminOptions` gained `onUnauthorized`, `onForbidden` and `onError`,
  which the other three adapters already had.

  **BREAKING:** a Nest admin handler that throws now surfaces
  `Internal server error` (500) rather than the original error. Read `cause` for
  the original. A validation failure surfaces as 400, as on the other adapters.

  **One malformed admin request now gets one answer on all four adapters.**
  `POST /subjects/:id/roles` with `{"roleId": ""}` was a 400 on hono, which
  hand-rolled its checks inline, and a 500 on express, next and nest, whose shared
  validators threw a bare `Error` that every generic `catch` routes to `onError` -
  paging an operator for a client's typo and telling the client to retry something
  that will never succeed. `{"roleId": "   "}` was a _write_ on all four: the
  checks read `length === 0`, so a blank id became a real grant on a role that
  renders as nothing at all in an admin UI, while `iamIsNameableActor` next to
  them had required `.trim().length > 0` all along. And hono capped ids at 128
  characters where the other three applied no cap and let the engine's 1024
  decide.

  `iamRequireStringField`, `iamOptionalStringField` and `iamRequirePathParam` now
  refuse a blank value and cap at `IAM_MAX_ADMIN_FIELD_LENGTH` (1024, the engine's
  own cap, so the edge refuses exactly what the engine would), and they throw
  `IamValidationError` so all four adapters answer 400 through the branch they
  already had. Hono uses them instead of its inline copy.

  **BREAKING:** `IamValidationError.kind` gained `'request'`, alongside `'policy'`
  and `'role'`. A whitespace-only `roleId`, `scope` or `:id` is now a 400 instead
  of a grant, and a bad admin field is a 400 instead of a 500 on express, next and
  nest.

  **A body that is not JSON is a 400 on hono and next.** Both call `req.json()`
  inside the audited handler, so a truncated upload - or a form post carrying a
  JSON content-type - raised a `SyntaxError` out of the handler into the generic
  `catch`, which answered 500 and handed the parse error to `onError` as though
  the package had broken. Express and nest never saw it, because their hosts parse
  the body first. New `iamReadJsonBody` wraps the framework's own parser; the
  refusal deliberately does not repeat the parser's message, which quotes the
  offending bytes into an operator's log.

  **Test-suite gaps closed alongside the fixes above** (no runtime behaviour
  change): the e2e tier now runs in CI - nineteen files and roughly seven hundred
  tests previously executed in no workflow at all, because `bun run test` excludes
  `**/*.e2e.test.ts` and nothing invoked `test:e2e`. The HTTP e2e sweep gained a
  sixth listener that opts into proxy trust, because every `environment.ip`
  assertion in that file compared five integrations that all report `undefined`,
  and deleting the IP derivation outright left the section green. The two verdict
  suites now name the verdict they expect rather than only requiring the two
  engines to match. And the fast/slow evaluator delegation for throwable policies
  is pinned directly: deleting it leaves the 6000-iteration property oracle green,
  because on any iteration with a throwable policy the "fast path" _is_ the
  interpreter.

  **And the tier that CI now runs was quietly smaller than it looked.** Five e2e
  files decided whether to run by shelling out to `docker info` with a
  five-second budget of their own, rather than using the shared thirty-second
  probe. On a machine already running the e2e stack the daemon takes longer than
  that, so the copies answered "docker is down": the redis adapter suite dropped
  twenty-four cases and the invalidation failure-modes suite dropped ten, in a
  run that reported `609 passed | 26 skipped` and exit 0. Their own reachability
  guards read the same wrong answer and agreed the skip was expected. All five
  now call the shared probe, which is memoised so the gate and the guard cannot
  reach different verdicts - and the guards no longer consult it at all under
  `CI`, where the workflow provisions the backends before vitest starts and
  "absent" is a broken runner rather than a reason to be quiet. The two
  invalidation suites had no guard at all; the comment above one of them said
  "fail loudly, not silently" next to a gate that could only do the opposite.
  With the probe fixed the same command collects **706** tests and skips none.

  Three harness bugs surfaced by that: `assertE2eReachable` awaited a
  thirty-second probe inside a case with vitest's five-second default, so it
  failed as a timeout on exactly the busy daemon it was written for
  (`scope-prod-parity` red on that line with its eleven cases passing beside it);
  `whilePaused` returned as soon as `docker unpause` did, without waiting for
  Postgres to serve again the way `whileStopped` already did, so the recovery
  case read a fail-closed deny as a failure to recover; and the shared compliance
  matrix registers ~100 cases with no explicit timeout, which is right against
  the in-memory fake and wrong against a container sharing the machine with every
  other suite - one round trip took 5.88s and was reported as a failure.

  **A denylist with an operand typo admitted everyone, and validation was not in
  front of it.** `nin` returns `true` when its operand is not an array, so
  `allow if tier nin 'banned'` - the author meant `['banned']` - satisfies the
  guard for every subject it was written to exclude. The operand-type matrix in
  the validator refuses that, and the package's own test said the verdict was
  "unreachable only because the validator refuses the operand first". It is not:
  `validatePolicy` runs on `admin.savePolicy` and `admin.import`, while
  `loadPolicies` does not validate at all. Measured end to end, with no database
  and nothing hand-edited - a policy seeded through the documented
  `IamMemoryAdapter` constructor let a banned subject through `engine.can`. The
  same door is an operator's `INSERT`, a seed script, a migration, or a row
  written by a version that predates the rule.

  The evaluator now applies the matrix itself and throws `IamOperandTypeError`
  rather than answering, which `evaluate` absorbs the way it already absorbs an
  unknown operator - Indeterminate, reported through `onPolicyError`, never
  `false`, because answering `false` retires a deny rule just as quietly. The
  table moved to `conditions/conditions.libs` beside the operators it describes
  and the validator imports it, so the write-time check and the read-time check
  cannot drift. Because `condVal` is the _resolved_ operand, this also covers
  what the validator cannot see: a `$`-prefixed reference is skipped there, since
  its type is unknowable at authoring time, and lands here as whatever the
  request actually carried. **BREAKING** for anyone whose store holds a policy
  the validator would have refused: that policy now denies, loudly, instead of
  granting.

  **The devtools production guard stood in front of one panel out of five.**
  `isDevtoolsAllowed` is default-block and well argued - it blocks unless both
  `NODE_ENV` and the engine's own mode give a positive development signal - and
  its docblock says it exists so "the policy/role/subject **readers** cannot leak
  into raw-browser bundles (CWE-200 / CWE-489)". Two of those three readers never
  called it. `package.json` publishes `./dt` and `src/dt/index.ts` exports every
  panel individually, so importing one directly is a supported thing to
  do, and through that route `IamPoliciesPanel` renders the entire policy corpus
  from `engine.admin.listPolicies()`, `IamRolesPanel` the whole role catalog, and
  `IamDecisionInspector` answers `engine.explain()` for any subject, action and
  resource typed into it - each blocked through `IamDevtools` and wide open
  through its own export. `IamSubjectsPanel` had already been given the guard for
  exactly this reason; the reasoning was never carried to its siblings.

  All four panels that are handed an engine now call the guard themselves, as
  `IamSubjectsPanel` does. `IamFlowPanel` and `IamTraceTree` are untouched: they
  take a recorder and a result and never reach an engine. The "only panel that
  writes" framing is also retired - `IamMetricsPanel`'s Reset button calls
  `engine.stats.reset()`. Guarding is now enforced by a source sweep as well as
  by render tests, so a panel added later that reaches for the engine fails until
  it carries the guard.

  **The devtools could not render outside this monorepo at all.** `./dt` is a
  published export, and `@gentleduck/registry-ui` and `@gentleduck/libs` were
  _optional_ peer dependencies - but six devtools modules imported them
  unconditionally, so `import '@gentleduck/iam/dt'` threw `ERR_MODULE_NOT_FOUND`
  for any consumer who had installed the package and not those two. The modules
  that did resolve still rendered wrong: their Tailwind utility classes only name
  real CSS if the consumer's Tailwind is configured to scan this package's
  `dist`, and the `iam-dt-*` rules read `var(--card)`, `var(--border)` and
  `var(--foreground)` out of the host theme with no fallback. None of this is
  visible from inside the monorepo, where both peers are installed and Tailwind
  does scan the source, which is why it survived.

  The devtools now own their appearance outright. `lib/styles.ts` carries the
  whole visual layer - every colour an `--iam-dt-*` token it defines itself,
  every component a class it ships - injected as a single `<style>` tag, with a
  scoped reset so a host's `button {}` cannot reach inside. There are two
  themes: `data-iam-dt-theme` pins one and the new `theme` prop sets it,
  defaulting to `'auto'`, which follows `prefers-color-scheme`. Tokens are
  declared only on the outermost `.iam-dt`, because each panel carries the class
  (each is exported individually and may be its own root) and a nested block
  would re-derive the theme and overrule an explicit one. The action, resource,
  allow and deny colours were hardcoded hex tuned against a dark ground and sat
  at roughly 2:1 on a white one; both palettes now come from a set with worked-out
  contrast in each direction. `@gentleduck/registry-ui` and `@gentleduck/libs`
  are gone from `peerDependencies`, `peerDependenciesMeta` and `devDependencies`,
  along with a `@gentleduck/variants` entry that was listed as an optional peer
  without ever being declared or imported.

  Two things that were broken rather than merely coupled: a panel imported
  directly injected no stylesheet at all, since only the two shells called
  `ensureStylesInjected` - every panel now does, through `useIamDevtoolsStyles`.
  And the accessibility of the overlay: the tab strip is a real `tablist` with
  arrow-key navigation (previously six buttons, five of them unreachable from the
  keyboard once the strip claimed the role), Escape closes the panel and returns
  focus to the launcher, opening moves focus into it, the resize edge is a
  focusable `separator` that responds to arrow keys, Home and End, `Section` and
  the JSON tree report `aria-expanded`/`aria-controls`, `Field` associates its
  label with its control, filter pills report `aria-pressed`, alerts announce,
  icons are hidden from assistive technology, and every animation stops under
  `prefers-reduced-motion`.

  Regression tests in `dt/__tests__/dt-selfcontained.test.tsx`: a source sweep
  that fails on any import of the two optional peers, a sweep of the stylesheet
  for any `var()` it does not define itself, a check that the token blocks stay
  root-scoped, a cross-check that every `iam-dt-*` class the components emit has
  a rule in the sheet that ships with them, and a render of each panel on its own
  asserting it is its own themed root. Each has a positive control, because an
  empty sweep satisfies every one of them.

- 5f38486: Add a second devtools build, `@gentleduck/iam/dt/v2`, written on duck-ui.

  `./dt` and `./dt/v2` are two implementations of the same six panels with
  deliberately opposite dependency contracts, published side by side so a
  consumer picks the trade rather than inheriting it:

  |            | `./dt`                                                  | `./dt/v2`                                                                    |
  | ---------- | ------------------------------------------------------- | ---------------------------------------------------------------------------- |
  | Styling    | own stylesheet, `iam-dt-*` classes, `--iam-dt-*` tokens | duck-ui components on the host's Tailwind theme                              |
  | Peers      | none                                                    | `@gentleduck/registry-ui`, `@gentleduck/libs`, `lucide-react` (all optional) |
  | Looks like | itself, everywhere                                      | whatever the host app looks like                                             |

  `./dt` is unchanged and stays self-contained — that is the point of keeping it.
  Reach for `./dt/v2` when the host already runs duck-ui and Tailwind v4 and you
  want the devtool to inherit its theme; it needs one line in the host stylesheet
  so Tailwind scans the shipped panels:

  ```css
  @source "../node_modules/@gentleduck/iam/dist/dt/v2";
  ```

  v2 is a rebuild, not a re-skin. It is assembled from duck-ui's own components
  rather than lookalikes — `Alert`, `Avatar`, `Badge`, `Button`, `ButtonGroup`,
  `Card`, `Empty`, `Field`, `Input`, `InputGroup`, `Item`, `Kbd`, `Label`,
  `Progress`, `ScrollArea`, `Separator`, `Skeleton`, `Switch`, `Table`, `Tabs`,
  `Textarea` and `Tooltip` — because a `div` with a border is a card only the
  devtool knows about, while a `Card` is one the host's theme can reach. The Flow
  log is a real data table, cache and allow rates are real `Progress` bars, the
  verdict filters are real `Switch`es, and every toolbar button carries a
  `Tooltip`. A contract test names that component set and fails if v2 stops using
  one of them or hand-rolls a `<table>` or progress bar instead.

  What is deliberately not duck-ui: a new tone system (`lib/tone.ts`) keeps the
  five decision colours on a fixed palette while the chrome floats with the host;
  tabs get arrow-key roving focus, because `TabsTrigger` does roving `tabIndex`
  and no key handling; sections are hand-rolled disclosures inside a `Card`,
  because `Collapsible` drives its open state through a DOM attribute and renders
  closed on the server; and the dockable shell's resize edge is a real
  window-splitter separator — pointer drag plus arrow/Home/End,
  `aria-valuemin`/`max`/`now`, Escape to close and focus returned to the
  launcher — which `Separator` (an `<hr>`) cannot be.

  Every v2 panel calls `isDevtoolsAllowed(engine)` itself, because each is
  exported individually; a source sweep in the v2 tests fails any future panel
  that reads `engine.` without the guard. A contract test asserts the split from
  both sides: v2 really imports duck-ui, is really outside `./dt`'s
  self-containment sweep, and carries none of v1's styling layer.

- 555fa09: Refuse `'*'` as the scope of a role _assignment_.

  `'*'` is this package's spelling of "every scope" on the scope a role or a
  permission **declares** — `IPermission.scope` is typed `TScope | '*'`, and
  `matchesScope`, `scopeCovers` and `effectiveScopeOf` all read it as global. It
  means nothing of the kind on a scoped **assignment**: `enrichSubjectWithScopedRoles`
  compares the stored scope literally, so `assignRole(u, r, '*')` stored a row that
  matched no request, while the write resolved and `admin.assignRoles` reported
  `applied: 1`. `getEffectiveRoles` returned `[]`.

  That is the same silent success `iamAssertNoAssignOptions` refuses for a dropped
  `expiresAt` and `iamAssertRoleExists` refuses for an unknown role id, and
  `assignRole`'s own contract already says a grant `resolveSubject` will drop must
  throw rather than read back as success. `undefined` is how a global assignment is
  spelled.

  Lookups stay open: `revokeRole`, `revokeRoles`, the `fromScope` end of
  `updateAssignmentScope` and redis's member encoder all accept `'*'`, so rows
  written before this change can still be revoked or moved off. They were dead
  before it and are dead after it; nothing that worked stops working.

  The check also runs in `admin`'s pre-pass, not only in the adapters. The adapter
  guard fires inside `assignRoles`' write loop, which would leave the batch
  half-applied — the failure the pre-pass is documented to prevent.

- 70a90b4: Make `IamMemoryAdapter`'s constructor agree with its own write methods.

  A seeded assignment naming a role the init does not declare is now refused, with
  the same message `assignRole` throws. It was accepted, `getSubjectRoles`
  returned the id, and a hand-written ABAC rule keyed on `subject.roles` fired on
  it — an allow from a role that does not exist. `resolveEffectiveRoles` drops a
  dangling `inherits` id, but a directly assigned role is not that case.

  `getSubjectAttributes` returns a copy rather than the live internal bag, and the
  attributes seed copies in. Editing what a read handed back used to rewrite the
  store, with no validation and nothing to invalidate a cache from. The other five
  adapters already rebuild the bag through `iamNarrowAttributes`.

  This adapter is documented "tests + prototypes only", so neither is a production
  grant path. Seeds that declare the roles they assign are unaffected.

  Report the adapter-compliance suite's optional-method skips honestly. Nineteen
  tests in `runAdapterCompliance` bowed out with a bare `return` when the adapter
  under test does not implement an optional method, reporting as passed; across
  the tier that was 59 green ticks asserting nothing. They now report as skipped,
  and a new support matrix asserts which adapters implement which optional
  methods, so dropping one turns a test red instead of turning five silent.

- ebc38e8: Close the two process-global latches, and give React's `usePermissions` the
  `refetch` Vue's has always had.

  **React's `usePermissions` could not reach its own stale-map reset.** The effect
  deliberately empties `permissions` and clears `error` before each load, for the
  sign-out and account-switch cases where the previous subject's grants must not
  stay on screen. The only trigger was a change to `deps` — which defaults to `[]`
  and was undocumented — so `usePermissions(() => fetchFor(user.id))`, the obvious
  call, loaded once and then answered `can()` from the first subject's map
  indefinitely. Vue's docblock claimed the two hooks were "the same shape"; they
  were not. React's now returns `refetch`, and carries the monotonic run id Vue
  uses, which is required once `refetch` exists: two loads can be in flight with no
  deps change and therefore no effect teardown between them, and a slow earlier one
  would otherwise land on top of a fast later one. A rejection is normalised to an
  `Error` rather than declared to be one.

  **`IamAccessClient` guarded its map on the way out and not on the way in.** The
  `permissions` getter has always returned a copy, because `Readonly<…>` erases at
  runtime and an in-place edit would otherwise grant a permission without going
  through `update()`/`merge()` — and so without notifying a subscriber. The
  constructor and `update()` stored the caller's reference, which is the identical
  hazard unguarded. Both copy now; listeners still receive the caller's own object.

  **The unsigned-invalidator warning is latched per channel, not per process.**
  `tenantId` exists so one process builds one invalidator per tenant, and a single
  process-wide boolean meant the second and every later unsigned invalidator
  constructed in silence — while the one warning that did fire named no channel, so
  an operator who fixed "the" unsigned invalidator had no way to learn the other
  forty were still unsigned. The channel is now named in the message, with its
  tenant segment redacted the way every other line on that path is.

  **The broken-error-hook report is latched per hook, not per process.** One
  engine's transiently broken `onPolicyError` permanently silenced a different
  engine's — a different tenant's — hook failure for the life of the process, and a
  hook failure is how an operator learns that policy evaluation is throwing at all.
  `safeErrorReport` now takes the hook and its arguments instead of a
  `() => hook?.(…)` thunk, which gives the latch something stable to key on, keeps
  the `Error` normalisation in one place instead of six, and stops allocating an
  `Error` per throwing policy per request when no hook is wired at all.

- e15213c: Bind the `matches` operator to the operand-type guard it was exempt from.

  `evalCondition` throws `IamOperandTypeError` for an operand whose type the
  operator cannot compare against, so the condition reads as Indeterminate rather
  than as "not met" — `false` is the permissive answer for a deny rule, and
  `loadPolicies` does not validate, so a seeded or migrated row reaches the
  evaluator exactly as authored. `OPERAND_TYPES` is shared with `validate.libs`
  precisely so write-time and read-time cannot drift.

  For `matches` they had. The operator was dispatched before the guard ran, so a
  non-string or absent `value` fell into `evalMatchesOp`, failed that function's
  own `typeof v !== 'string'` test, and answered `false`. A seeded
  `deny`-when-`matches` rule therefore never denied, and under
  `defaultEffect: 'allow'` the request was allowed outright. The dispatch now sits
  below the guard. The refusals `matches` already had — a `$`-sourced pattern, an
  uncompilable one — are unchanged.

  Also: `IamLRUCache.entries()` used `>` where `get()` uses `>=`, so at an entry's
  own expiry millisecond the iterator yielded a value `get()` refuses. The one
  caller evicts rather than serves, so nothing was wrong yet; the signature
  promises non-expired entries and now keeps that promise.

  And `explain()` reported ALLOW on a request naming the reserved refusal token.
  `authorize()` and `permissions()` each refuse that token before consulting any
  policy - a `'*'` rule matches a sentinel string, so without the refusal the
  ordinary wildcard admin grant allows exactly the requests the adapters mint the
  token for. `explain()` ran the combine instead and reported what the policies
  said, telling an operator investigating a refusal that it was allowed.
  `explainEvaluation` now applies the same predicate, keeps the policy traces, and
  carries the same `failure: 'input'` tag.

## 5.8.1

### Minor Changes

- ff6f112: Close five ways the policy builder could emit something other than what the author wrote.

  **A condition callback that returns a group is no longer discarded.**
  `RuleBuilder.when()`, `RuleBuilder.whenAny()`, `RoleBuilder.grantWhen()` and
  `PolicyBuilder.rule()` used the builder they passed in and ignored the callback's
  return value. The reusable-group idiom returns one, so
  `.when(() => sharedOwnerOrAdmin())` authored to `{ all: [] }` - and `all` of
  nothing is true, making the rule fire unconditionally: an allow rule granted to
  everybody, a deny rule denied everybody. The returned builder is now honoured. A
  callback that both chains onto its argument _and_ returns a different builder
  throws, because there is no answer to which group was meant.

  **Built condition groups no longer alias the builder's array.** `buildAll()`,
  `buildAny()` and `buildNone()` snapshot. Reusing a `When` after building used to
  reach back into rules that were already finished.

  **`When.roles()`, `When.scopes()` and `When.resourceType()` refuse zero
  arguments.** They emitted a membership test against an empty list, which can
  never match - on a deny rule that removes the guard. Pass at least one value, or
  `.in(field, list)` when the list is computed and may legitimately be empty.

  **The builders emit absent optional keys, not keys holding `undefined`.**
  `description`, `targets` and `version` on policies, `description`/`metadata` on
  rules, `description`/`inherits`/`scope`/`metadata` on roles. A key holding
  `undefined` survived in the memory, file and http stores and disappeared through
  every JSON- or `jsonb`-backed one, so the same authored policy read back unequal
  depending on where it had been. `version` in particular is now left out when
  unset: the `version: 1` default belongs to the store, and a builder that
  pre-empted it made "never set" indistinguishable from "set to 1".

  **Breaking:** `when()`'s type parameters were reordered to
  `when<TAction, TResource, TRole, TScope, TContext, TActiveResource>` so they name
  the slots they fill. They previously ran `TAction, TResource, TScope, TRole`,
  which let a scope be passed to `.role()` and a role to `.scope()`. Only callers
  who pass all four explicitly are affected; inference is unchanged.

- 3de4298: Make the HTTP boundary's refusals actually refuse.

  **A wildcard rule turned every unmappable request back into an allow.** The
  framework adapters map an HTTP request to an `(action, resource)` pair, and some
  requests cannot be mapped: an unmapped method, or a path this layer and the
  router downstream would read differently. Both were expressed by handing the
  engine a sentinel _string_ - `IAM_UNKNOWN_ACTION`, `IAM_UNKNOWN_RESOURCE` -
  documented as matching no policy and therefore denying. `'*'` matches every
  string, sentinels included, so any deployment with a wildcard rule
  (`.on('*').of('*')`, the ordinary shape of an admin role) allowed them. The
  traversal guard that refuses to resolve `/posts/../admin/secret` handed the
  engine `type: 'unknown'`, an admin was allowed, and express, hono, next and nest
  then routed the raw target elsewhere - authorized as one resource, served as
  another.

  A string cannot carry a denial, so the denial moved into the engine: the token
  is reserved, and both `authorize()` and `permissions()` refuse it before
  consulting any policy. `permissions()` needed it separately because it does not
  route through `authorize()`. The refusal reports `failure: 'input'` and fires
  `onDeny` like any other denial. Reserving the token means a resource type or
  action genuinely named `'unknown'` can no longer be granted; both constants have
  always been documented as sentinels that deny.

  **A literal backslash was not treated as ambiguous, though `%5C` was.** The
  WHATWG URL parser rewrites `\` to `/` in a special-scheme URL before resolving
  dot segments, so `new URL('http://x/posts\..\admin').pathname` is `/admin`:
  `iamPathIsAmbiguous` read the type as `posts\..\admin` while anything parsing
  the target through `URL` read `/admin`. The encoded form was already refused;
  the plain character - the easier one to send - was not.

  **The default CSRF check allowed cross-site requests on a capital letter.**
  `iamDefaultCsrfCheck` read exactly one spelling of `Sec-Fetch-Site` out of a
  header Record. Node lowercases what it parses, but the predicate is exported and
  documented as taking any request-like object, and not finding the header is
  indistinguishable from "no header was sent" - which it treats as a non-browser
  caller and allows. The lookup is now case-insensitive across all three supported
  header shapes, and reads own properties only.

  **A throwing `csrfCheck` escaped the admin gate.** `iamRunAdminAuthz` caught a
  throwing `authorize` and reported `phase: 'error'`, but let a throwing
  `csrfCheck` propagate, so whether the request was refused depended on the
  framework adapter's outer catch. A predicate that cannot answer has not said
  yes: it is now `phase: 'forbidden'`, and `authorize` is not called.

  **The admin audit could not name who made a mutation.** The gate passed any
  truthy `actor` straight into the audit event, and the documented shape -
  `authorize: (req) => req.user?.role === 'admin'` - returns a boolean. So the
  mutation was authorized and the audit trail recorded `true` as the person who
  made it, which attributes it to nobody. A truthy answer still authorizes, as it
  always did; a value that names no one is now recorded as no one (`actor:
undefined`), with a one-time notice explaining how to make mutations
  attributable. New `iamIsNameableActor` export.

  `iamDefaultCsrfCheck`'s five `as` casts were replaced with runtime type
  predicates while fixing it.

- 8c131a4: Grant writes now record who made them, `engine.admin` emits a typed mutation event for every write, and `mode` defaults to `'production'`.

  **Actor provenance.** `IAssignOptions` gains `actor?: string`, and `revokeRole` / `revokeRoles` gain a matching `IRevokeOptions`. `savePolicy`, `saveRole` and `setSubjectAttributes` take a new `IActorOptions`. Every table in the drizzle and Prisma schemas has declared `created_by` / `updated_by` for as long as it has existed and nothing ever filled them - eight columns per dialect promising a provenance the API could not produce. They are written now: `created_by` on the row a call inserts, `updated_by` on the row it overwrites, so an edit records its editor without rewriting the original author. Both are written by spread rather than as an explicit null, so a table that predates the columns is untouched unless the caller names an actor.

  `actor` is deliberately outside the `ASSIGN_OPTION_FIELDS` allow-list that `iamAssertNoAssignOptions` guards. Dropping `expiresAt` changes what the store answers; dropping `actor` does not, because the event carries it regardless.

  **Mutation events.** Wire `hooks.onMutation` to receive a closed discriminated union - `role.assigned`, `role.revoked`, `role.scope-changed`, `role.saved`, `role.deleted`, `policy.saved`, `policy.deleted`, `attributes.set` - each carrying `at`, the optional `actor`, and the subject/role/scope the write touched.

  The library owns the event and the actor and ships no history table: retention, redaction and GDPR erasure are compliance decisions the consuming application must own. There is no way to register your own events on this bus; the union stays closed so a `switch` on `type` stays exhaustive across versions.

  Two details worth knowing: `attributes.set` carries key names and never values, because attribute bags routinely hold personal data and the event is likely headed for a durable log. And under `withTransaction`, events buffer alongside invalidations and are emitted only on `flush()` - a rolled-back grant leaves no history.

  **Breaking:**

  - **`mode` now defaults to `'production'`.** A consumer who never set it was running a production authorization engine that allocated a rich `Decision` on every call. Three consequences: `can()` / `check()` return `boolean` rather than `IDecision` unless you opt in; `policyCombine: 'first-applicable'` now throws at construction, since the production fast path cannot represent it; and devtools, which refuses a production engine, is now off unless you set `mode: 'development'`.
  - **Explicit type arguments need a fifth.** TypeScript uses a type parameter's default rather than inferring it when the argument list is partial, so `new IamEngine<Action, Resource, Role, Scope>({ ..., mode: 'development' })` no longer typechecks. Write `new IamEngine<Action, Resource, Role, Scope, 'development'>(...)`, or drop the explicit arguments and let all five infer.
  - **`afterEvaluate` and `onDeny` now fire in production too.** They were documented and implemented as development-only, which put the audit and alerting hooks in the mode nobody runs in production. The production decision is verdict-only - `allowed`, `effect`, `duration`, `timestamp`, and a `reason` that says so - because the compiled table erases policy identity at compile time and that erasure is the optimisation. `policy` and `rule` are absent rather than fabricated. Nothing is allocated unless one of the two hooks is wired.
  - **`maxConcurrentSubjectLoads` defaults to `512`** instead of `0` (unbounded). Only distinct, never-before-cached subjects count toward it, so reaching 512 means a cold-start herd rather than normal traffic. Shedding denies legitimate requests, so the bound is deliberately generous; set `0` to restore unbounded explicitly.

  **Also:**

  - `IamEngine.setInvalidator(invalidator | null)` attaches, replaces or detaches an invalidator after construction, for callers whose Redis client is built after their engine. It unsubscribes the previous one first and validates the shape, so a malformed object fails loudly instead of surfacing later as invalidations that never arrive. `IConfig.invalidator` still works and now routes through it.
  - `iamScopeAncestors` and `iamScopeCovers` are exported. Callers doing scope-aware rank or reach calculations had to reimplement the walk, and any reimplementation drifts from the relation the engine matches with.
  - The drizzle adapter warns once per process, at construction, when `ops.isNull` or `ops.or` is missing. Both omissions are correct but silently slow - without `or`, `revokeRoleMany` degrades to one `DELETE` per row; without `isNull`, `updateAssignmentScope` falls back to revoke + assign, two writes with a window where the grant does not exist. Neither can be derived: `eq(col, null)` is not `IS NULL`, and there is no way to synthesise an `OR` builder from `eq` and `and`.

  **Production and development now agree on two cases where they did not.** Both were found by running the same catalog through a production engine and a development engine and comparing verdicts; both had production granting access development refused, on identical data, with no malformed catalog anywhere.

  - **A throwing role permission no longer voids unrelated grants.** `rolesToPolicy` folds every role permission into one generated `__rbac__` policy, and the interpreter caught a throwing condition at whole-policy scope - so one rotten permission denied a subject an unconditional grant held through a different role, while the compiled table answered allow from the grant mask before it ever reached the bad condition. A rule that throws inside that generated union now abstains and is reported through `onPolicyError`, matching the table. This is safe only there: `rolesToPolicy` emits `effect: 'allow'` and nothing else, so a skipped rule in an allow-only union can cost a subject a grant but can never suppress a denial. An authored policy still fails closed at whole-policy scope, because its vote may have been a deny.
  - **Role permission conditions get the same nesting budget in both modes.** `rolesToPolicy` nests a permission's condition group one level inside the generated rule, so the interpreter reached it at depth 1 while the compiled table, which stores the group raw, started it at 0. Authors got ten usable levels in production and nine in development: at exactly `MAX_CONDITION_DEPTH` the table allowed and the interpreter denied, while depths on either side agreed. `validateRole` already validated at depth 1, so the table was the outlier; it now starts there too, via the new exported `IAM_RBAC_CONDITION_DEPTH`.

  **Schema fixes.** The three drizzle schemas are three hand-written files describing one logical schema and nothing compared them, so they had drifted:

  - MySQL's `iam_roles.inherits` was `NOT NULL` with no default, while Postgres and SQLite default it to `[]`. The same insert succeeded on two dialects and failed on the third.
  - `ch_iam_roles_scope_not_blank` and `ch_iam_assignments_scope_not_blank` existed only on Postgres, so a whitespace-only scope was storable on MySQL and SQLite and rejected on Postgres.
  - MySQL lacked `idx_iam_assignments_subject_scope`, leaving the scoped-subject lookup - the hot read - to a subject scan plus a filter. It is added unfiltered there, MySQL having no partial indexes.

  A new `schema-parity.test.ts` compares columns, insert-required columns, indexes, CHECKs and foreign keys across all three dialects, with an explicit allow-list for the handful of entries a dialect genuinely owns alone (Postgres GIN indexes, SQLite's algorithm CHECK standing in for the others' enum type). It also pins `src/test/pg-e2e-schema.sql` - self-described as a hand-kept mirror, with nothing keeping it honest - against the Postgres schema module.

  The Prisma reference schema gains the provenance columns, `updated_at` on assignments, `created_at` on subject attributes, and the `role` / `(subject, scope)` indexes the drizzle schemas already had. Its header now spells out what Prisma cannot express - CHECK constraints, partial indexes - and, importantly, that `@@unique([subjectId, roleId, scope])` does not prevent a duplicate _unscoped_ grant, because SQL unique indexes do not collapse NULLs. The adapter closes that hole with a read-then-write; the comment exists so nobody "simplifies" it back to a bare `create`.

  **Breaking: a role must exist before it can be granted.** `assignRole` (and `assignRoles`) now throws when no role is stored under the given id, on every adapter. This was already true on drizzle and Prisma, whose schemas carry the assignments-to-roles foreign key, and silently accepted on memory, file, redis and HTTP: the row landed, `getSubjectRoles` returned the id, and `resolveSubject` dropped it again because no definition resolves — so a typo'd role id reported success and granted nothing. Provisioning code that assigns before saving the role must now save first. The drizzle adapter also translates the driver's foreign-key error into that same refusal, keeping the original as `cause`; before, an operator saw `Failed query: <sql>` with the constraint reachable only on `.cause`.

  **Breaking: the unique indexes on policy and role `name` are gone.** `uq_iam_policies_name` and `uq_iam_roles_name_scope` existed only on the drizzle Postgres schema. Nothing in this package resolves a policy or role by name — `id` is the key everywhere — so they protected a field no code reads while making a write the adapter contract mandates impossible on Postgres alone. Existing databases keep them until you drop them; nothing in the library depends on either behaviour.

  **Breaking: `iamExtractEnvironment` no longer guesses the client IP.** It reported one from `req.ip`, `x-forwarded-for` or `x-real-ip`, which meant five HTTP integrations gave five different answers for the same request, and — with nothing in front of the app — let a client set `X-Forwarded-For` and satisfy an IP-conditioned policy. `environment.ip` is now `undefined` unless the app opts in: pass `{ trustProxy: true }` as the second argument, or supply the environment yourself through the integration's `getEnvironment`. Hono's `trustCloudflareHeaders` is that opt-in there. The normalisation is unchanged behind the flag.

  **Breaking: deleting a role now revokes the grants that named it.** `deleteRole` is a cascade on every adapter, matching what `fk_iam_assignments_role ON DELETE CASCADE` already did on drizzle and Prisma: the same call left `getSubjectRoles` returning the deleted role on memory, file, redis and HTTP and `[]` on the SQL adapters. The orphan was not inert — `resolveSubject` ignored it, but recreating a role under the reused id handed it back to everyone who once held it, with no operator granting anything, and `assignRole` now refuses to create the very row `deleteRole` was leaving behind. The redis adapter reaches the assignment sets with a `KEYS` sweep on that one admin-rate call; a client that does not expose `keys` gets the role deleted and a report through `onPolicyError` saying the grants were not. An HTTP server is expected to cascade on `DELETE /roles/:id` — see the reference server in `http-compliance.test.ts`.

- 70a9e4d: A malformed admin request body now answers 400 instead of 500.

  `engine.admin.savePolicy` and `saveRole` validate before they write, and signalled
  a rejection with a bare `Error`. Every HTTP integration catches whatever a handler
  throws and routes it to `onError`, which answers 500 — so a body the validator
  refused, which is the client's mistake, was reported as the server's. The write
  was correctly refused either way, so this was never a way past validation; but a
  500 tells a caller to retry a request that can never succeed, and hides a client
  bug behind an apparent outage.

  Rejections are now `IamValidationError`, carrying `kind` (`'policy' | 'role'`),
  the validator's `issues`, and `status: 400`. It extends `Error`, so existing
  `instanceof Error` checks and the exact message text still hold.

  - **express, hono and next** answer `400 { error: 'Invalid policy', issues: [...] }`
    and no longer route the failure through `onError`.
  - **Nest** hands errors to its own exception filter, which only maps
    `HttpException`, and this package does not depend on `@nestjs/common`. Read
    `status` in a filter of your own:

  ```ts
  if (iamIsValidationError(err))
    throw new BadRequestException({
      error: `Invalid ${err.kind}`,
      issues: err.issues,
    });
  ```

  A genuine server fault is still a 500, and the `onAdminMutation` audit event
  still fires with `success: false` either way.

- 3de4298: The Prisma adapter no longer invents keys a stored role does not have.

  `toRole` mapped an absent or null `inherits` column to `inherits: []`, so a role
  read back through Prisma was not the role the other adapters returned for the
  same row — a caller distinguishing "inherits nothing" from "does not declare
  inheritance" saw the two collapse, and only on this adapter. Absent columns now
  produce absent keys, matching the memory, Drizzle and Postgres adapters.

  If you relied on `role.inherits` always being an array, read it as
  `role.inherits ?? []`.

- Both engine modes now evaluate through the compiled table.

  `mode: 'production'` used the compiled table and `mode: 'development'` used the interpreter, so a disagreement between the two was invisible until it reached production - and it reached production as an _allow_ against a development run that denied. That single shape accounted for five separate defects in the round-3 audit.

  The table now produces the verdict in both modes. Development additionally runs the interpreter, because the table cannot explain itself: `CONST_ALLOW`/`CONST_DENY` cells are one `kind` byte and `allow` is a raw bitmask, so policy identity is erased at compile time. The interpreter supplies `reason`/`policy`/`rule`, the table supplies the verdict, and a disagreement is printed and thrown - a development-time failure instead of a production-only allow. `check()` returns the same `IDecision` it always did.

  Development is roughly 2.4x slower than production as a result. That is the trade: the second evaluator is what makes a divergence visible, and it does not run in production.

- More roles than the 32-bit grant mask can address now falls back to the interpreter instead of denying every request.

  `compileTable()` throws past 32 roles because role N and role N+32 would otherwise silently share a mask bit. That throw used to reach `authorize()`'s catch, so the whole deployment answered deny with no message unless an `onError` hook happened to be wired - a total authorization outage caused by a capacity limit of one representation.

  The engine now catches that error specifically, warns once, and runs the interpreter, which has no such limit. `preload()` resolves instead of throwing and `healthCheck()` keeps `ok: true` while reporting `compiledTable: { available: false, reason: 'role-limit-exceeded', roleCount, limit }` - correct answers, no fast path, and an operator who can see which.

  Every other compile failure still throws and still denies; a malformed policy is a bug, and answering it with a slower correct path would hide it.

### Patch Changes

- A policy the compiler cannot lower is now named.

  The compiler walks `policy.rules` and each rule's `actions`/`resources` directly, so a policy missing one of them threw from wherever the walk touched it first - `policy.rules is not iterable`, with no indication which of a tenant's policies was broken. The interpreter had always isolated a rotten policy and reported its id through `onPolicyError`, so moving both modes onto the table would have traded a precise diagnostic for an anonymous one. The shape check now runs before the walk, names the policy and the rule, and is forwarded to `onPolicyError` before the error is rethrown. The deny is unchanged.

- e47efb9: Time-boxed grants stop granting when they expire, not up to a `cacheTTL` later.

  **The subject cache now respects the grant's own window.** `IamLRUCache` gave every entry the engine's full `cacheTTL` (60s by default) with nothing tying it to the bounds the drizzle adapter filters on, so a grant with `expiresAt` kept answering _allow_ for up to a minute after it ended, and a grant with a future `startsAt` kept answering _deny_ for up to a minute after it opened. A 30-second break-glass grant was live for sixty. `IamLRUCache.set` takes an optional `notAfter`, caps the entry at the earlier of the two, stores nothing when the bound has already passed, and expires on `>=` so it agrees with the adapter's exclusive upper bound.

  **New optional adapter method: `getSubjectGrantBoundary(subjectId, opts?)`.** Returns the earliest _future_ `startsAt` or `expiresAt` among the subject's grants, or `null` when none has a bound. The engine asks for it alongside the reads it describes — no extra round trip — and caps the cache entry there. It is implemented by the drizzle adapter, the only one that stores the bounds; the other five omit it and continue to refuse the options outright. Custom adapters need no change, and gain the shortened cache by implementing it. A failure in the method costs caching only: the subject is not cached, the answer still comes from the store, and a warning names the method and subject.

  **`assignRole` refuses a window that can never be active.** `startsAt >= expiresAt` is an empty interval — the grant is stored and never live, while the call resolves and `engine.admin.assignRoles` reports `ok: true, applied: 1`. An `Invalid Date` in either field was passed to the driver rather than refused. Both are now rejected at the adapter boundary, on `assignRole` and on every row of `assignRoleMany`; the error names the fields and never the instants. The shipped pg/mysql/sqlite schemas already carried `ch_iam_assignments_starts_before_expires`, but the adapter can be pointed at a caller's own table, where the code is the only guard.

- Three fixes from the audit re-verification sweep.

  An error-reporting hook that throws no longer unwinds the evaluation it was
  reporting on. `onPolicyError` and `onRuleError` were called raw from inside the
  catch that implements the Indeterminate contract, so a hook whose metrics
  backend was down took the deny vote with it.

  The Redis invalidator's drop warning no longer prints the tenant id. The channel
  carries it, the warning is written on a path any holder of PUBLISH rights can
  drive, and stderr is the stream that gets shipped to shared aggregators; the
  tenant segment is now a stable digest instead.

  `explain()` and `can()` agree at the leaf. The trace evaluated conditions
  through the raw operator table, which skips the refusal of `matches` against a
  `$`-sourced operand, so a trace could report a condition as satisfied that the
  engine had refused - showing an operator the opposite of the decision they were
  debugging. Leaf verdicts now come from the decision path itself.

## 5.8.0

### Minor Changes

- 7202aa1: **Breaking:** scoped permission keys are now prefixed with `@`.

  `iamBuildPermissionKey` previously emitted `scope:action:resource[:resourceId]`, which is ambiguous with the unscoped `action:resource:resourceId` form - a three-segment key could not be parsed back without knowing which shape produced it, so a scope could be read as a resource id and vice versa. Scoped keys now carry an explicit `@` marker:

  - `org-1:manage:billing` becomes `@org-1:manage:billing`
  - `org-1:update:post:post-42` becomes `@org-1:update:post:post-42`

  Unscoped keys are unchanged. A literal leading `@` in a segment is escaped as `\@`, and `iamSplitPermissionKey` understands the escape. The new `iamParsePermissionKey` returns `{ scope, action, resource, resourceId }` or `null`, so consumers no longer have to split keys by hand.

  Anything that hardcodes a scoped key string - client-side permission maps, cached `can()` results keyed by string, fixtures - needs the `@` added.

### Patch Changes

- 2e5f5dc: Fix `resolveSubject` mistagging a role reached through cross-scope inheritance with the source assignment's scope instead of the role's own declared scope. A role assigned at one scope that `.inherits()` a role defined at another scope (e.g. a company-level role inheriting a marketplace-level role) had the inherited role silently invisible at the scope it actually belongs to - `enrichSubjectWithScopedRoles` filtered it out because it carried the wrong scope tag, so a policy check at the inherited-into scope only ever saw whatever lower-privilege role was directly assigned there, if any.

  Each role visited during the inheritance walk is now tagged with its own `IRole.scope`, falling back to the assignment row's scope only when the role declares none of its own - a no-op for roles with no cross-scope inheritance.

- 5c96bd5: Fix two places where a rule that was correct in development silently stopped applying in production.

  **`first-match` / `highest-priority` disagreed between the two evaluation paths on a priority tie.** Both algorithms resolve equal priorities by source order. The interpreter walks `policy.rules` directly and honoured that, but `evaluatePolicyFast` walks the rule index, which buckets literal-resource rules separately from wildcard-resource ones and visits the literal bucket first. A `deny read '*'` declared before an `allow read 'post'` at the same priority therefore denied under `mode: 'development'` and allowed under `mode: 'production'` - the deny disappeared exactly where it mattered most. `Evaluate.IIndexedRule` now carries the rule's index in `policy.rules`, and both tie-break sites in the fast path compare it, so bucket order no longer leaks into the decision. `deny-overrides` and `allow-overrides` were never affected; they are order independent.

  The `evaluate == evaluateFast` property oracle covered this shape in principle but drew priorities from 20 values, making ties too rare to hit it. It now draws from 4, so collisions are the common case.

  **The condition-nesting limit was off by one between the validator and the evaluator.** `evalConditionGroup` refuses a group at `depth >= MAX_CONDITION_DEPTH` and fails closed, while `validateConditionGroup` only errored at `depth > MAX_CONDITION_DEPTH`. A group nested exactly at the boundary therefore validated cleanly and then never matched. On an allow rule that merely failed closed, but a deny rule at that depth passed validation and silently stopped denying. Both comparisons are now `>=`, so anything the evaluator will refuse is reported as `LIMIT_EXCEEDED` up front.

- ec678af: Evaluation errors are now Indeterminate and fail closed instead of being silently skipped.

  A condition that threw - an unknown operator, a malformed `all`/`any`/`none` group, a regex rejected for being unsafe - was caught and treated as "policy does not apply", which quietly retired the deny rule that condition was guarding. An error inside a policy or compiled cell that carries a deny rule now vetoes the request. Allow-only policies and RBAC role permissions still skip, since an error there cannot grant anything.

  Also in this release:

  - `matches` uses a real catastrophic-backtracking detector instead of a naive nested-quantifier regex, and checks the compiled-pattern cache before running it.
  - Unknown condition operators and non-array condition groups throw a prefixed error rather than a raw `TypeError`.
  - HTTP method-to-action and pathname normalisation reject `//admin` and `/%61dmin` style bypasses; unknown methods and unresolvable resources map to explicit `IAM_UNKNOWN_ACTION` / `IAM_UNKNOWN_RESOURCE` instead of a permissive default.
  - User-Agent is capped at 2048 characters before it reaches the environment attributes.
  - The file adapter writes atomically via tmp-file + rename and serialises concurrent flushes; the redis adapter rejects an empty scope; the drizzle adapter rejects non-finite assignment bounds.
  - `preload()` builds the compiled table in production so a compile error surfaces at startup, and `healthCheck()` awaits it.
  - `pathCache` is no longer exported from `src/core/resolve`.

- 7a1ce88: `IamEngine.withTransaction(client)` binds reads and writes to a transaction you own, and `admin` gained batch forms that report per-row outcomes.

  The client is opaque to the library and handed straight back to your adapter. Writes go through `.admin`, the same interface as `engine.admin`, so there is one write surface rather than two. Reads on the bound view run against caches created for that transaction alone: an empty cache always misses through to the transaction-bound adapter, which is what makes a read-after-write inside the transaction correct, and the shared engine keeps answering from its own warm caches, which the transaction never pollutes.

  Cache invalidations - including the `config.invalidator` fleet broadcast - buffer in `pending`, de-duplicated, and fire on `flush()`. A rolled-back grant therefore never evicts another node's cache for a write that did not happen. The bound view drops the invalidator rather than reusing the parent's, so a facade built per transaction cannot leak a subscription; buffered entries broadcast through the parent engine on flush.

  Also in this release:

  - `admin` gained `assignRoles`, `revokeRoles`, `moveRoleScopes` and `invalidateSubjects`. Every row is validated before any is written, so a malformed row aborts the batch instead of half-applying it, and each affected subject is invalidated once however many rows named it.
  - Each outcome carries the `row` it answers rather than an id derived from it. A role assignment is identified by a `(subject, role, scope)` triple of free-form strings, and every encoding of three of those into one key is either ambiguous or unreadable - joining them with a space collided whenever an id contained one, and nothing rejects a space in a subject id. Outcomes stay in input order, so matching by index is exact too.
  - Both role writes are idempotent, so every row is `ok` - granting a role a subject already holds is success, matching the single-row method. Outcomes carry `changed` for the finer answer: `true` when the row accounts for a write the statement made, `false` when it was already in the requested state, and absent where the adapter could not say. It is read off a `RETURNING` clause on the write itself, so it costs no extra round trip; MySQL, which has no `RETURNING`, and adapters that loop the `void`-returning single-row methods leave it off rather than guess.
  - Every write is credited to exactly one row, the first that accounts for it. Listing the same triple twice reports `true` then `false` rather than both rows claiming a write the database made once, and revoking a role unscoped alongside a scoped row it already covers credits the wildcard. Neither batch is rejected.
  - The drizzle adapter collapses the writes into one `INSERT` and one `DELETE`. The `DELETE` needs `or` in the adapter's `ops` and revokes row by row without it.
  - The adapter contract gained an optional `withClient`. An adapter that cannot join a transaction makes `withTransaction` throw rather than silently leaving those writes outside it.

## 5.7.0

### Minor Changes

- 62e3d0b: Add an optional `IConfig.maxConcurrentSubjectLoads` cap (default `0` = unbounded,
  matching `adapterTimeoutMs`'s 0-disables convention) to bound the cold-flat herd.
  The herd is this: `inFlight.subjects` single-flights per subject and clears each
  key on settle, so steady state is bounded by concurrency - but on a cold start
  the peak is `arrival_rate x adapter_latency`, and the engine keeps issuing
  adapter reads as fast as requests arrive, with no load-shed. The cap bounds it.
  `resolveSubject` rejects a _new_ subject load once
  `inFlight.subjects.size` hits the cap, before touching the adapter - fail-closed
  load-shed, not a bounded queue, consistent with the engine's existing fail-closed
  posture. The rejection is a plain `Error` whose message contains `"subject load
shed"`, so it surfaces through `can`/`check`/`authorize`'s existing fail-closed
  `catch -> onError` path with no new wiring.

  A call that hits the subject cache or joins an already-in-flight load for the same
  subject never counts against the cap.

## 5.6.0

### Minor Changes

- `iam_assignments` gains `starts_at`, `expires_at`, and `attributes` columns across
  the pg, mysql, and sqlite drizzle schemas. `getSubjectRoles`/`getSubjectScopedRoles`
  now filter out assignments outside their `[startsAt, expiresAt)` window; a row with
  both NULL behaves exactly as before these columns existed.

  `IScopedRole` gains an optional `attributes` field, populated from the new column so
  a policy condition can read per-grant data (department, region, whatever the caller
  stores) as `subject.scopedRoles[].attributes`, distinct from the subject's own global
  attributes. A corrupted `attributes` value drops just that field and reports through
  `onPolicyError`, it does not fail the whole role.

  `ISubjectStore.assignRole` gains an optional fourth `opts: IamAdapter.IAssignOptions`
  parameter (`startsAt`/`expiresAt`/`attributes`), implemented by the drizzle adapter.
  Purely additive - every other adapter (memory, file, redis, prisma, http) still
  satisfies the interface unchanged.

## 5.5.1

### Patch Changes

- 86b6775: Drop `deletedAt` from `iamPolicies`, `iamRoles`, `iamAssignments`, and
  `iamSubjectAttrs`, added in 5.5.0, along with `IamDrizzleAdapter`'s opt-in
  `deletedAt IS NULL` read filtering. `deletePolicy`/`deleteRole`/`revokeRole` are
  hard-delete by explicit design (a soft-deleted policy/role name couldn't be reused,
  and a revoked assignment has no reason to be retained), and subject attributes have
  no delete operation at all - none of these columns would ever have been set by
  anything in this codebase.

  `ops.isNull` stays on `IamDrizzleAdapter`'s config: `updateAssignmentScope` still
  needs it to match a global (unscoped) assignment correctly, independent of the
  removed soft-delete filtering.

## 5.5.0

### Minor Changes

- 2853214: Add `engine.admin.updateAssignmentScope(subjectId, roleId, fromScope, toScope, actor?)`
  to move a role assignment to a different scope in one write instead of
  revoke + assign.

  `IamAdapter.ISubjectStore` gains an optional `updateAssignmentScope`. When an adapter
  implements it, the engine uses it directly; when it doesn't (or it returns `false`
  because nothing matched `fromScope`), the engine transparently falls back to
  revoke + assign, so the call always succeeds either way.

  Implemented for `memory`, `file`, `prisma`, and `drizzle`. `drizzle` additionally needs
  `ops.isNull` configured (matching `deletedAt` filtering) to match the global/unscoped
  case correctly; without it, `updateAssignmentScope` returns `false` and the engine falls
  back automatically. Not implemented for `redis` (scope is encoded into the Set member
  itself, so there's no cheaper path than remove + add) or `http` (would need a new
  endpoint on the operator's server) - both already work correctly via the fallback.

  `iamAssignments` gains `updatedAt`/`updatedBy` in the drizzle schema (pg/mysql/sqlite)
  to support this - the only table getting them in this release, since it's now the only
  one with a real update path that didn't already have them.

### Patch Changes

- 2853214: Round out audit columns on the drizzle schema (pg/mysql/sqlite): `iamPolicies` and
  `iamRoles` gain `deletedAt`; `iamSubjectAttrs` gains the `createdBy` it was missing
  (it already had `updatedBy`) plus `deletedAt`. `iamAssignments`' own audit columns
  are covered separately, alongside the new `updateAssignmentScope` feature that needs
  them.

  `IamDrizzleAdapter`'s `ops` config gains an optional `isNull` operator. When
  provided, `listPolicies`/`getPolicy`/`listRoles`/`getRole`/`getSubjectRoles`/
  `getSubjectScopedRoles`/`getSubjectAttributes` exclude rows with `deletedAt` set;
  omitted (the default, matching every version before this column existed), reads are
  unchanged. `deletePolicy`/`deleteRole`/`revokeRole` still hard-delete on purpose -
  turning them into soft-deletes would break the unique-name constraint on policies/
  roles (a "deleted" name couldn't be reused) and orphan the FK cascade from
  `iamAssignments`. The column is a hook for something outside the adapter to set
  (an admin tool, a trigger), not something this adapter writes itself.

- 2853214: Fix scoped role assignments not resolving inherited roles. `resolveSubject` closed
  `subject.roles` over `inherits` but passed `subject.scopedRoles` through unresolved,
  so a condition reading `subject.scopedRoles` saw only the directly assigned role and
  not what it inherits, while the exact same role assigned without a scope resolved
  correctly. Scoped roles now go through the same inheritance closure.

  `IamClient` also gains `PartialPermissionMap`, the type `engine.permissions()`
  actually returns (only the checked keys, not every possible combination). The React
  client's `usePermissions`/`createIamPermissionChecker`/`IContextValue.permissions`
  now use it instead of the full `PermissionMap`, matching what callers really have.
  `iamBuildPermissionKey` is also re-exported from the React entry so a consumer
  building a key by hand doesn't need a second import from core.

## 5.4.2

### Patch Changes

- 4d956c8: No functional change. Version bump to resync with the registry after 5.4.1 was
  published without its git history being committed.

## 5.4.1

### Patch Changes

- 959a8a4: Restructure the drizzle adapter's schema exports into per-dialect folders, matching
  `@gentleduck/auth`'s layout.

  `@gentleduck/iam/adapters/drizzle/schema/{pg,mysql,sqlite}` is now
  `@gentleduck/iam/adapters/drizzle/{pg,mysql,sqlite}`. Each folder also exports a
  `{Pg,Mysql,Sqlite}` types namespace (`PolicyRow`, `RoleRow`, `AssignmentRow`, `AttrRow`)
  inferred from that dialect's schema, so a consumer pinned to one dialect no longer needs
  to import the adapter's cross-dialect union types to get a concrete row shape.

  Update imports from `@gentleduck/iam/adapters/drizzle/schema/pg` (etc.) to
  `@gentleduck/iam/adapters/drizzle/pg` (etc.).

## 5.4.0

### Minor Changes

- 39aaa82: Export the factories, and finish the barrels.

  The previous release gave every publicly constructed class a factory function, but
  several were never exported, so `new` remained the only reachable spelling for
  `AnomalyFacet`, `HijackFacet`, `WebhookDeliverer`, `MemoryPasskeyChallengeStore`,
  `AuthMemoryDeviceFingerprintStore`, `DPoPVerifier`, the data-at-rest providers, the
  password hashers, and the api-key / magic-link / passkey / saml / passwords impls.

  The channels barrel exported one type and nothing else, so every channel had to be
  imported by deep path. All six ship from `@gentleduck/auth/channels` now. The anomaly
  barrel likewise omitted both detectors and the fingerprint store, which meant the
  detectors could not be registered without reaching past it.

  On the IAM side, `iamEngine` and `iamLRUCache` are exported alongside their classes.

  BREAKING: three aliases in the `@gentleduck/auth` root now name the factory rather than
  the class, so `new` on them stops compiling.

  - `AuthBackupCodesFacet` is now `backupCodesFacet`; the class is `BackupCodesFacet`.
  - `AuthInMemoryEvents` is now `inMemoryEvents`; the class is `InMemoryEvents`.

  Both classes are exported under their own names, so `new BackupCodesFacet(...)` and
  `new InMemoryEvents()` are the mechanical fix.

- 196f52d: Reject a policy whose target names a pair no allow rule covers, instead of warning.

  `UNREACHABLE_TARGET` was a warning, so `PolicyBuilder.build()` accepted the policy and
  the only symptom was a denial at request time. A denial reads as the permission system
  working, which is why this cost five separate incidents to recognise: widening a target
  is one line and widening the rules is another, nothing couples them, and the drift is
  silent.

  It is now an error, so `build()` throws where the policy is written.

  Two supporting fixes:

  - The check treated a dimension the target omits as a literal `*`, which demanded that
    every rule be a wildcard. A target naming only `impersonate` was reported unreachable
    because its allow rule named `.of('users')`. An omitted dimension is one the target
    does not constrain, so only the dimensions it names are checked.
  - `PolicyBuilder.build()` dropped the validator's message and reported only the code and
    path, so every build failure was cryptic. It now includes the message and the policy id.

  Also re-enables the two drizzle adapter suites, commented out wholesale in f3f57cb8
  "pending rename follow-up" that never landed. `IamDrizzle.IConfig` had gained
  `<TDb, TType>` in that rename and the suites still referenced it bare. 62 tests back,
  and they are not decorative: removing the JSONB shape guard, silencing `onPolicyError`,
  and dropping the WHERE from the single-row lookup are each caught.

  BREAKING: a policy with an unreachable target now throws at build time rather than
  loading with a silent denial.

### Patch Changes

- Make the not-blank check constraints reject whitespace.

  `length(trim(x)) > 0` only strips ordinary spaces, so a name, subject id, scope or
  credential secret consisting of a tab, a newline or a form feed passed the check that
  exists to refuse exactly that. Seven constraints were affected:
  `auth_credentials.secret`, `iam_assignments.subject_id` and `.scope`, `iam_policies.name`,
  `iam_roles.name` and `.scope`, `iam_subject_attrs.subject_id`.

  Each dialect gets the strongest form it has. Postgres and MySQL match a non-whitespace
  character (`~ '[^[:space:]]'` and `REGEXP '[^[:space:]]'`); SQLite has no regexp operator
  built in, so it trims the whitespace set explicitly and compares against the empty string.
  All three were verified against a real server for a tab, a newline, a carriage return, a
  vertical tab, a form feed and a plain space.

  Existing databases need a migration: drop each constraint and add it back in the new form.
  Any row already holding a whitespace-only value has to be repaired first, or the
  `ALTER TABLE` is refused.

- Close scoped role assignments over `inherits`, the way direct assignments already were.

  `resolveSubject` ran `resolveEffectiveRoles` over the roles returned by `getSubjectRoles`
  and passed `getSubjectScopedRoles` through untouched. A deployment that scopes every
  assignment therefore had an empty `subject.roles` and a flat scoped set, so a condition
  reading `subject.roles` saw the assigned role and none of the roles it inherits.

  The effect was silent and direction-dependent: RBAC permission resolution walks `inherits`
  separately, so a superadmin still had every permission its parents grant, while
  `w.role(...)`, `w.roles(...)` and `w.contains('subject.roles', ...)` behaved as if the
  hierarchy did not exist. The same policy then decided differently depending on whether the
  assignment carried a scope, which is not something the API hints at.

  Scoped roles now expand through the same closure, each inherited role keeping the scope of
  the assignment it came from.

## 5.3.0

### Minor Changes

- Warn when a policy target names an action/resource pair no rule can allow.

  `evaluatePolicy` folds `defaultEffect` when a policy's target matches and none of its
  rules do, and that default is `deny`. A target therefore widens what a policy refuses,
  not only what it inspects: adding a resource to `.target({ resources: [...] })` without
  an allow rule covering it denies every caller for that resource, and the refusal
  surfaces far from the policy that caused it.

  `validatePolicy` now emits an `UNREACHABLE_TARGET` warning per uncovered pair. It fires
  only once the policy contains at least one allow rule, so a purely restrictive policy -
  where denying everything the target names is the whole point - is untouched.

  Warning rather than error: the behaviour is correct deny-by-default and existing
  policies that rely on it keep validating.

## 5.2.0

### Minor Changes

- bc8a9ea: Prefix the drizzle tables and constraints with `iam_`, and let the Nest access
  guard contribute resource attributes.

  **Renamed tables and constraints.** The physical tables move from the
  `access_*` prefix to `iam_*` (`access_policies` → `iam_policies`,
  `access_roles` → `iam_roles`), along with every derived `pk_`, `uq_`, `idx_`
  and `ch_` identifier, in the `mysql`, `pg` and `sqlite` schema builders. This
  makes the schema attributable to this package once merged into a host
  application's database.

  Existing databases need a migration renaming those tables and their
  constraints. New installations are unaffected.

  **`getResourceAttributes` on `iamNestAccessGuard`.** An optional hook that
  computes the attributes attached to `resource.attributes` before
  `engine.can()` runs. It receives the resolved `{ action, resource }` alongside
  the request, because the correct attributes are resource-specific: a `users`
  row is its own subject, whereas an `iamAssignments` row carries its subject in
  a column. Passing the resolved pair means callers do not have to re-derive
  which case they are in from the raw request.

  **Known gap:** the drizzle adapter and native-attr-shape test suites (47 cases)
  are temporarily disabled while their mock table references are reworked for the
  rename.

## 5.1.0

### Minor Changes

- Restructure core into `engine/` and `config/` subfolders matching duck-iam patterns. Rename `defineAuth` → `createAuth` as primary entry point. Extract `AuthEngineTypes` and `AuthDefine` into dedicated types files. Add `Auth` prefix to all public classes.

## 5.0.1

### Patch Changes

- fix: strip redundant iam/auth prefixes from public exports

## 5.0.0

### Major Changes

- Prefix all public exports with package namespace (`Auth*`/`Iam*`/`IAM_*`/`AUTH_*`) so the origin is clear at the type level when both packages are imported together. This is a breaking change — all consumers must update import references to the new names.

  **It is not a pure prefix rename.** Most names took the prefix mechanically, but
  a few changed shape or went away, and those are the ones a find-and-replace
  upgrade walks into. Renames:

  | 4.x                      | 5.0.0                       | Subpath                           |
  | ------------------------ | --------------------------- | --------------------------------- |
  | `Engine`                 | `IamEngine`                 | `@gentleduck/iam`                 |
  | `MemoryAdapter`          | `IamMemoryAdapter`          | `/adapters/memory`                |
  | `DrizzleAdapter`         | `IamDrizzleAdapter`         | `/adapters/drizzle`               |
  | `PrismaAdapter`          | `IamPrismaAdapter`          | `/adapters/prisma`                |
  | `HttpAdapter`            | `IamHttpAdapter`            | `/adapters/http`                  |
  | `accessMiddleware`       | `iamAccessMiddleware`       | `/server/express`, `/server/hono` |
  | `guard`                  | `iamGuard`                  | `/server/express`, `/server/hono` |
  | `adminRouter`            | `iamAdminRouter`            | `/server/express`                 |
  | `withAccess`             | `withIamAccess`             | `/server/next`                    |
  | `checkAccess`            | `checkIamAccess`            | `/server/next`                    |
  | `getPermissions`         | `getIamPermissions`         | `/server/next`                    |
  | `createNextMiddleware`   | `createIamNextMiddleware`   | `/server/next`                    |
  | `nestAccessGuard`        | `iamNestAccessGuard`        | `/server/nest`                    |
  | `createEngineProvider`   | `createIamEngineProvider`   | `/server/nest`                    |
  | `generatePermissionMap`  | `generateIamPermissionMap`  | `/server/generic`                 |
  | `createAccessControl`    | `createIamAccessControl`    | `/client/react`                   |
  | `createVueAccess`        | `createIamVueAccess`        | `/client/vue`                     |
  | `createRedisInvalidator` | `createIamRedisInvalidator` | `/invalidators/redis`             |
  | `buildPermissionKey`     | `iamBuildPermissionKey`     | `@gentleduck/iam`                 |
  | `ACCESS_ENGINE_TOKEN`    | `IAM_ACCESS_ENGINE_TOKEN`   | `/server/nest`                    |
  | `ACCESS_INJECTION_KEY`   | `IAM_ACCESS_INJECTION_KEY`  | `/client/vue`                     |

  **Removed, not renamed** — these need a code change, not an import change:

  | 4.x                            | What to do instead                                                                                                                                                                                                     |
  | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
  | `createTypedAuthorize<A, R>()` | Use `IamAuthorize<A, R>(meta)` directly. It **is** the decorator; there is no factory to call first. Keep your call sites by aliasing: `const Authorize = (m: IamNest.IAuthorizeMeta<A, R>) => IamAuthorize<A, R>(m)`. |
  | `PermissionMap` (root)         | `IamClient.PermissionMap` / `IamClient.PartialPermissionMap`.                                                                                                                                                          |
  | `DefaultContext` (root)        | `DotPath.IDefaultContext`.                                                                                                                                                                                             |
  | `validateRoles` (root)         | Import from `@gentleduck/iam/core/validate` — it is deliberately off the root barrel so the 12 KB validator chunk stays lazy.                                                                                          |
  | `createAccessConfig`           | `createIam`.                                                                                                                                                                                                           |

  Scoped permission keys also changed format in this line: `scope:action:resource`
  became `@scope:action:resource`. A 3-part key without the `@` still parses — as
  `action:resource:resourceId` — so a stale key silently becomes a different
  question rather than an error. Regenerate hand-written maps with
  `iamBuildPermissionKey`.

## 4.0.0

### Major Changes

- a5fb285: Rename the policy builder factory to `definePolicy`, matching `defineRule` and
  `defineRole`.

  BREAKING: the `policy()` factory and `access.policy()` method are removed. Use
  `definePolicy()` and `access.definePolicy()` instead - the builder API is
  otherwise unchanged.

## 3.2.0

### Minor Changes

- f77fb5a: Harden and type the Drizzle adapter schemas (pg, mysql, sqlite).

  - Add `json: 'native' | 'string'` adapter option. `'native'` (default) writes plain objects to `jsonb`/`json` columns so payloads stay queryable; `'string'` JSON-stringifies for SQLite/text columns. The read path accepts both, so switching is migration-safe.
  - Type every JSON column with `$type<>()` against the `AccessControl` types; constrain `algorithm` with a Postgres enum, a MySQL enum, and a SQLite CHECK.
  - Add CHECK constraints (non-blank name/subject, `version >= 1`), `created_by` / `updated_by` audit columns, GIN indexes (pg), partial indexes for scoped rows (pg/sqlite), and a `roleId` index.
  - Collapse NULL scopes in unique constraints (`NULLS NOT DISTINCT` on pg, `COALESCE(scope, '')` on mysql/sqlite) so duplicate global rows are rejected.
  - Name every constraint (`pk_`, `fk_`, `uq_`, `idx_`, `ch_`).

  Fixes: pg `inherits` was `text[]` but the shared adapter writes JSON, so it is now `jsonb`; the MySQL timestamp default was a static import-time snapshot and is now per-row `CURRENT_TIMESTAMP(3)`.

  Migration note: regenerate migrations with `drizzle-kit generate`. SQLite users must pass `json: 'string'`.

## 3.1.0

### Minor Changes

- e5fc356: # @gentleduck/iam 3.1

  Engine structure cleanup + adapter validation hardening.

  ## New exports

  - **`parsePolicyRow` / `parseRoleRow`** from `@gentleduck/iam/core/validate`. Helpers for custom-adapter authors: take an `unknown` row, return the typed `AccessControl.IPolicy<...>` / `AccessControl.IRole<...>` when structurally valid, or `null` to drop the row. Replaces the pattern of calling `validatePolicy(row)` then casting `row as IPolicy<...>`.

  ## Internal refactors (no public API change)

  - `engine.ts` split into five single-purpose modules under `core/engine/`:
    - `engine.invalidation.ts` - cross-instance + in-flight cache invalidation
    - `engine.loaders.ts` - cache-fronted loaders with single-flight coalescing + adapter timeout + max-row guards
    - `engine.hooks.ts` - safe hook calls + metrics emission with throw-swallowing
    - `engine.lifecycle.ts` - preload / health-check / dispose
    - `engine.stats.ts` - snapshot / reset / hit-rate aggregation
  - File, Redis, Drizzle, and Prisma adapters now route every row-decode path through `parsePolicyRow` / `parseRoleRow` instead of bare `as` casts. Prisma's `listPolicies` / `getPolicy` / `listRoles` / `getRole` now actually validate before returning - this was a latent gap.
  - `core/explain` is now lazy-loaded by `engine.explain()` via dynamic `import()`. Production-mode bundles drop the explain chunk entirely.

  ## Tests

  - 50 new direct unit tests for the extracted engine helpers (invalidation, hooks, stats, lifecycle, loaders). The class-method shims are proved to delegate to the extracted free functions, not just rename.

  ## Documentation

  - `AUDIT-RESULTS.md` checked in. 0 runtime advisories.
  - The two reported workspace-level vulnerabilities affecting `@gentleduck/iam` are both in `role-acl` (a benchmark competitor in `devDependencies` only); never installed by consumers.

  ## Migration

  None required. All changes are additive or internal.

## 3.0.1

### Patch Changes

- 1f5ac74: **@gentleduck/auth**: end-to-end input + tenant + config-time hardening sweep.

  - Provider entry-point caps + typeof guards (api-key, magic-link, oauth, passkey, password, saml). Magic-link `callbackPath` validated at construction (refuses protocol-relative + CR/LF). OAuth `redirectUri` + endpoint URLs validated. SAML `relayState` + `host` CR/LF guard.
  - Facet input caps (flows, sessions, mfa, apikeys, identities, idempotency). `isProviderIdSafe` guard in `signIn` / `beginProvider`. CAS-claim on recovery + signup. Email canonicalization (`trim().toLowerCase()`) shared between rate-limit + lookup + stored metadata.
  - Transport hardening: 4 KB bearer cap, 8 KB DPoP cap, 16 KB cookie-header cap, cookie name RFC 6265 validation. JWT `signKey.kid` + `signKey.key` validation. `Number.isFinite` on iat / nonce / counter rollback. timingSafeEqual on `ath` + `nonce`.
  - Adapter parity: memory adapter `findByHashedSecret` respects `ctx.tenantId` (was searching globally) + uses `isRevoked` predicate. `upsert` inherits `tenantId` from ctx. Redis adapter caps key length + clamps NaN/huge ttl. SQL adapters parameterize JSONB queries.
  - `AuthRoot.strict`: refuse `http://` baseUrl in production.
  - Webhooks: `redirect: 'error'` SSRF, 1 MiB payload cap, 20-attempt backoff cap, NaN-timestamp rejection.
  - New `@gentleduck/auth/server/{fastify,koa,nestjs,elysia,grpc}` adapters.
  - New providers: SAML 2.0 SP, Microsoft, Discord, LinkedIn, Sign in with Apple, api-key sign-in.
  - New channels: Resend, Twilio, Web Push, AWS SES.
  - DPoP (RFC 9449) + OAuth refresh-reuse detection.
  - READMEs: parallel structure across both packages, local logo + LICENSE for npm rendering.

  **@gentleduck/iam**: defense-in-depth + adapter hardening + vitest compat shim.

  - `engine.libs.assertNonEmptyStringParam`: enforce 1024-char cap. `assertAttributesParam`: 256-key + depth-16 caps. `engine.permissions()`: refuse batches >1024. `engine.can()` / `check()` / `explain()`: subjectId typeof + length-cap; fail-closed in production.
  - File adapter dicts now `Object.create(null)` (prototype-pollution defense). `setSubjectAttributes('__proto__', ...)` no longer pollutes Object.prototype.
  - HTTP adapter: streaming `readBodyCapped` + `readJsonCapped<T>` so multi-GB remote bodies cannot OOM before slice. ID-length caps. Backoff overflow cap. SSRF `redirect: 'error'`.
  - Redis invalidator: pre-auth UTF-8 byte-length cap + depth/key-count cap on parsed envelopes.
  - Hono adapter: body Reflect.get-parsed with typeof + length guards.
  - Vitest compat shim for bun runtime (`stubGlobal` / `unstubAllGlobals` / `describe.runIf`); 8 previously-failing devtools tests now pass.

  **Tests**: +42 across both packages, all green. No functional behavior changes beyond defensive guards on hostile input.

## 3.0.0

### Breaking - Engine facet split

The flat cache + stats methods on `Engine` move onto two facets. The
evaluation surface (`authorize`, `can`, `check`, `explain`, `permissions`)
and lifecycle (`constructor`, `dispose`, `preload`, `healthCheck`) stay
flat - they are the hot path and benefit from a single noun.

#### Migration

| Before (<= 2.x)                        | After (3.0)                                |
| -------------------------------------- | ------------------------------------------ |
| `engine.invalidate(opts)`              | `engine.cache.invalidate(opts)`            |
| `engine.invalidateSubject(id, opts)`   | `engine.cache.invalidateSubject(id, opts)` |
| `engine.invalidatePolicies(opts)`      | `engine.cache.invalidatePolicies(opts)`    |
| `engine.invalidateRoles(id?, opts)`    | `engine.cache.invalidateRoles(id?, opts)`  |
| `engine.stats()`                       | `engine.stats.get()`                       |
| `engine.resetStats()`                  | `engine.stats.reset()`                     |
| `engine.flushSharedCaches()` (removed) | `import { flushSharedCaches } from ...`    |

Codemod is a five-line `sed`; no behavior change. Reason for cutting now
instead of waiting: bundling the deprecation with `flushSharedCaches`'s
already-scheduled 3.0 removal means one major version, one migration
window.

#### Why

`Engine` had 16 public methods on one class. Four cluster cleanly:
evaluation, cache invalidation, lifecycle, observability. Folding the
last two clusters into facets drops the flat surface to 9 methods + 2
facet handles, which reads cleaner and gives room for future facet
growth (e.g. `engine.cache.prewarm()`, `engine.stats.subscribe()`)
without polluting the root.

The `flushSharedCaches` instance method was misleading - it wiped
process-globals, so calling it on one engine affected every other engine
in the process. Removed; module-level export is the honest surface and
has been the documented one since 2.1.

## 2.2.0

### Architecture debt cleanup + bundle slim

Follow-up to the 2.1.0 security audit. Closes maintenance gaps the cycle
surfaced and trims the bundle so the "import everything" headline is no
longer the only number.

#### Architecture

- **`runSingleFlight` + `runSingleFlightKeyed`**: 5 copies of the sentinel-
  compare in-flight pattern in `engine.ts` (`_loadPolicies`, `_loadRoles`,
  `_loadRbacPolicy`, `_loadAllPolicies`, `_resolveSubject`) collapsed to one
  helper. Same-class bugs (a missed sentinel in the merger) are now
  structurally impossible.
- **`runAdminAuthz` + `withAdminAudit`**: extracted from the 4 server
  adapters (express / hono / nest / next). The csrf + authorize + try +
  audit shape lives in one place. Future changes land in one file instead
  of four.
- **Per-Engine evaluation caches**: `regex` and `path` caches threaded
  end-to-end through `evaluate / evaluateFast / evaluatePolicy /
evaluatePolicyFast / matchCandidate / ruleApplies / evalConditionGroup /
evalCondition / resolve`. Multi-tenant deployments instantiate one
  Engine per tenant; each owns its own caches and cannot be evicted by
  hostile-tenant pattern flooding. `flushSharedCaches()` remains for
  legacy callers.
- **Drizzle typed selects**: 7 `as unknown as` casts at module-edge
  consolidated into 3 typed helpers (`_selectAll`, `_selectFirst`,
  `_selectWhere`). Type system is load-bearing again.
- **Adapter compliance suite** at `src/adapters/__compliance__/`. Every
  shipped adapter passes the same 21 scenarios. Caught a `revokeRole`
  drift in `MemoryAdapter` and `FileAdapter` (omitting `scope` should
  remove all matching role rows, not just the unscoped one).
- **Builder auto-validate**: `PolicyBuilder.build()` and
  `RoleBuilder.build()` run `validatePolicy` / `validateRole` and throw on
  error. Power-users wiring the adapter directly (bypassing
  `engine.admin.savePolicy`) see failures where the bug was introduced.

#### Bundle slim

- **Lazy validator**: `engine.libs.ts` admin write paths
  (`savePolicy / saveRole / import`) now `await import('../validate')` on
  first call. The 12 KB validator chunk is skipped entirely by read-only
  services.
- **Subpath splits**: `@gentleduck/iam/core/validate`,
  `@gentleduck/iam/core/builder`, `@gentleduck/iam/core/explain`,
  `@gentleduck/iam/core/schema` each ship as separate entries.
  Tree-shaking drops them for consumers that don't import the subpath.
- **Barrel cleanup**: `src/index.ts` no longer re-exports `FileAdapter`,
  `MemoryAdapter`, or the validator. Adapter consumers go through subpath
  imports (`@gentleduck/iam/adapters/memory`).
- **Drop 26 `@deprecated` 2.0->3.0 type aliases**. `.d.ts` surface clean.
  The deprecation window from 2.0.0 is closed; consumers were warned for
  two minor versions.
- **Forensic comments scrubbed**: 452 redundant `@author` JSDoc tags and
  326 audit-trail reference comments removed from source.

#### New APIs

- **`flushSharedCaches`** module-level export (`@gentleduck/iam` and
  `@gentleduck/iam/core`). The instance method `Engine#flushSharedCaches`
  is deprecated - it wiped process-globals despite being instance-bound.
- **`engine.preload({ validator: true })`** eagerly loads the lazy
  validator chunk at boot for operators who want every cost up front.
- **`engine.permissions(..., { telemetry: false })`** opt-out of per-check
  `onMetrics` + `signals` allocation. Restores 2.0.x throughput on hot UI
  gates where `authorize()` already captures the metrics signal.
- **`escapeHtml`** from `@gentleduck/iam/core/explain`. Safe HTML escape
  for consumers rendering `Explain.IResult.summary` into a debug panel.
- **`createEvalCaches`** from `@gentleduck/iam/core` constructs a fresh
  per-Engine cache pair if a consumer needs to build their own evaluator
  pipeline.
- **`splitPermissionKey`** from `@gentleduck/iam/shared/keys` reverses
  `buildPermissionKey` honouring escape sequences.

#### Tests

- 836 -> **943** (+107). The +107 is the new adapter compliance matrix
  applied to 5 adapters.

#### Stryker mutation testing scaffold

`bun run mutation` wires Stryker against engine + evaluate + conditions +
resolve + validate + server/generic + all 5 adapters. Not in CI by default
(5-15 min runtime); operators run on demand or via scheduled job.

#### Benchmarks

Measured baselines (2.0.1 from `git worktree` clean build, not eyeballed):

| Path                          | 2.0.1       | 2.1.0    | 2.2.0        |
| ----------------------------- | ----------- | -------- | ------------ |
| `evaluatePolicy` (conditions) | 1.33 µs     | 1.00 µs  | 1.00 µs      |
| `engine.can()` cached         | 4.86 µs     | 5.85 µs  | 5.18 µs      |
| `engine.permissions()` x20    | 20.06 µs    | 42.71 µs | 48.08 µs     |
| Bundle "import everything"    | **38.4 KB** | 44.8 KB  | **41.3 KB**  |
| Bundle realistic profile      | n/a         | n/a      | **15-25 KB** |

Net 2.0.1 -> 2.2.0 bundle delta: **+2.9 KB (+7.5%)**. Earlier docs cited
a ~21 KB pre-cycle number - that was estimated from a partial dist, not
a clean build. The full security cycle cost ~6 KB raw; the bundle slim
cycle recovered ~3 KB; net is +2.9 KB for fail-closed hook contracts,
per-Engine caches, default-on CSRF, and lazy validator scaffolding.

`engine.permissions(..., { telemetry: false })` cuts the batch path back
to ~22 µs for callers who opt out.

`engine.permissions(..., { telemetry: false })` cuts the batch path back
to ~22 µs for callers who opt out.

## 2.1.0

### Adversarial security audit cycle

A second multi-round audit pass after 2.0.0. Spans **21 rescan cycles** across two adversarial security-auditor agents plus a silent-failure hunter and a code-smell scanner. Resulted in **~60 fix commits** addressing 1 CRITICAL, 7 HIGH, 11 Medium, 12 Low, and 4 Info findings on top of the 2.0.0 hardening. Three consecutive clean rescans (Med+ free) declared the source tree exhausted: _"the package is genuinely hard to break."_

The change set is **mostly backward compatible** with two notable defaults:

1. **Hono `accessMiddleware` + `guard` no longer default to `x-user-id` header**. Spoofable. Now reads only `c.get('userId')` populated by upstream auth. Operators relying on the header must wire `getUserId` explicitly.
2. **Next `withAccess` requires `getUserId`**. Previous default also trusted the header. Throws at construction when omitted.
3. **Admin routers CSRF-check by default** (CAVEAT-2). New `defaultCsrfCheck` rejects browser requests with `Sec-Fetch-Site: cross-site|cross-origin`. Bearer/mTLS APIs opt out via `csrfCheck: false`. Cookie-auth admin UIs get protection without any opt-in.

#### CRITICAL (1)

- `FileAdapter._loadState` swallowed every `readFile` error and silently fell back to an empty store. EACCES (permissions drift), EISDIR (path overwritten), EIO (disk corruption) became `{policies:{},roles:{},...}`. With `defaultEffect:'allow'+allowFailOpen` this is total silent fail-open; with `'deny'` it's total silent outage. Only `ENOENT` now recovers as empty; everything else throws a wrapped Error.

#### HIGH (8)

- HTTP adapter followed fetch redirects without re-validation. A 302 to `169.254.169.254` or `10.0.0.5:6379` bypassed the construction-time `allowedHosts` / private-IP guard. `_fetchOnce` now passes `redirect: 'error'`.
- `_emitMetrics` invoked `onMetrics` without a try/catch. A throwing operator hook escaped `authorize`'s catch arm and replaced the documented fail-closed deny with a raw error. Wrapped via `_safeHookCall`; double-wrapped around `console.error` itself.
- `afterEvaluate` / `onDeny` ran inside `authorize`'s main try block; throws caught by the evaluation catch silently rewrote an allow verdict into a fail-closed deny. Trailing hooks now run outside the evaluation try; throws routed to console.error without reshaping the decision.
- `engine.permissions()` passed `undefined` for `onPolicyError` to evaluator - per-policy throws vanished. UI gates silently allowed under `defaultEffect:'allow'`. Now forwards the same shim `authorize()` uses.
- Redis + Drizzle `getSubjectAttributes` returned `{}` on JSON.parse failure or non-object root. ABAC conditions silently flipped to deny. Now throws; engine routes through `onError` + fail-closed deny.
- `FileAdapter` JSON parse failure silently populated `_cache = {}`. Next `_flush()` overwrote the recoverable-but-corrupt file. **Permanent data destruction triggered by a single transient parse error.** Now throws "store corrupt - refusing to load; restore from backup before retrying".
- `can()` / `check()` invoked `this._hooks.onError?.()` unwrapped - /058 throws routed through these catches; a throwing operator `onError` propagated as unhandled rejection. Now `_safeHookCall`.
- Hono / Next default `getUserId` trusted spoofable `x-user-id` header. **Trivial auth bypass via curl.** Hono: no header fallback. Next: required option, throws on construction without it.

#### Medium (11)

- Admin write path skipped validation. Hostile admin (or buggy UI) could persist a policy that adapter read-side validator silently drops -> tenant ends up with zero policies -> `defaultEffect` decides every request. `createAdmin.savePolicy / saveRole / import` now call `validatePolicy / validateRole` and throw on error.
- `assertValidOrThrow` echoed attacker-controlled values (`Invalid algorithm "<value>"`). Operator who opted into `includeErrorMessage:true` + HTTP body echo got a probe oracle. Now emits `INVALID_ALGORITHM at "algorithm"` - structural codes only.
- Redis migration vs `revokeRole` race. `_migrateLegacyAssignment`'s SADD-then-SREM let migrator resurrect a just-revoked assignment. `_runSerialised` per-key chain orders writes; revoke now SREMs both encodings.
- File `_assertWithinRoot` ran once per adapter; attacker swapping the file for a symlink after first I/O steered subsequent writes. Drops latch; realpath re-checks every read/write.
- `_assertWithinRoot` outside the load try; rejected promise stuck forever in `_loadInFlight`. Restructure clears in-flight via finally on any throw.
- caused admin lockout: `setSubjectAttributes` called the getter first, getter now throws on corrupt existing data -> operator could not overwrite. Setter catches the throw, logs, treats existing as `{}`.
- HTTP adapter `getSubjectRoles` forwarded server response verbatim; other adapters enforce unscoped-only. JSDoc now documents operator's contract responsibility.
- Admin router shipped without CSRF guidance. Cookie-auth deployments exposed to cross-site forms. Optional `csrfCheck` added to all 4 framework adapters; default-on via `defaultCsrfCheck` (CAVEAT-2).
- `engine.permissions()` had no outer try around `Promise.all([_resolveSubject, _loadAllPolicies])`. Adapter rejection crashed the whole batch without `onError` + fail-closed map. Now wraps in try; returns all-deny map keyed by every requested check + invokes `onError`.
- `_loadAllPolicies` merger had no in-flight sentinel; concurrent invalidate-mid-load repopulated stale data. Added `_mergedInFlight` sentinel.
- `getSubjectRoles` semantic drift: file/memory returned unscoped-only; redis/drizzle/prisma returned all collapsed. Same subject resolved differently across backends. Aligned all to unscoped-only; documented in `Adapter.ISubjectStore`.

#### Low (15)

- No way to chart fail-open rate. Added `failOpen: boolean` to `IMetricsEvent` + counter to `createMetricsAggregator`. Threaded through `evaluate`/`evaluateFast` via optional `IEvalSignals`.
- Redis invalidator v:1 envelope was unwrapped without HMAC verification when `secret: null` - attacker chose `instanceId`, silenced legitimate cross-instance invalidates. v:1 in unsigned mode now dropped + warned.
- `permissions()` bypassed `_emitMetrics` entirely; dashboards charting fail-open missed every batch UI gate. Now emits per check.
- File `rootDir` warn fired every construction -> log spam -> operators filter the warning. Module-global latch fires once per process.
- File warn echoed resolved path -> path-existence oracle via log scraping. Path stripped from message.
- Redis invalidator one-shot per-channel warn latch let attacker burn the first warn on a benign reason then silently flood. Replaced with 60s rate-limit + suppressed-count surfacing.
- `errorToAuditString(includeMessage=true)` returned raw `String(err)` for non-Error throws - unbounded leak. Now tagged `<non-Error <typeof>>` + capped at 256 chars + `JSON.stringify` fallback.
- Devtools `localStorage` prefix `__IAM_DEVTOOLS` -> vendor-namespaced `__GENTLEDUCK_IAM_DEVTOOLS_V1`.
- `_assertWithinRoot` parent-realpath fallback fired on ANY error; ELOOP / EACCES bypassed symlink check via reconstructed path. Now gated on `code === 'ENOENT'`.
- Vanilla client listener-throw was totally silent. `console.error` surfacing.
- Invalidator dropped shape-mismatched inner payloads without `warnDropOnce` - operators saw nothing on sustained schema drift. Routed through warn.
- Invalidator `publish()` failure silently swallowed. Added optional `onPublishError(err, channel)` hook + rate-limited console fallback.
- `_safeHookCall` / `_emitMetrics` called `console.error` unwrapped; throwing logger (closed stdout, broken pipe) would resurrect . Defensive double-wrap.
- `dt/lib/flow.ts` listener `catch{}` silent. console.error added.
- Vanilla `extractAction` split key on `:` naively; resources containing `:` mis-tokenised. Added `splitPermissionKey` that honours `\\:`/`\\\\` escapes from `buildPermissionKey`.

#### Info (4)

- `createNextMiddleware` JSDoc example demonstrated the unsafe pattern. Replaced with `getServerSession` example + warning.
- Only express had a CSRF regression test; hono/next/nest needed parity. Added.
- **INFO-A** `LRUCache` + Engine `maxPolicies/maxRoles/adapterTimeoutMs` accepted NaN (silently disabled bound). Now `Number.isFinite` required.
- **INFO-B** `Explain.IResult.summary` is plain text with attacker-influenced values; consumers rendering as HTML must escape. JSDoc added.

#### Deployment hardening (CAVEAT-1/2/3)

- **CAVEAT-1**: `createRedisInvalidator({ tenantId })` auto-prefixes the channel `'duck-iam:invalidate:tenant:${tenantId}'`. Validates `tenantId` against `/^[A-Za-z0-9_-]{1,64}$/` so attacker-controlled tenant slugs cannot inject pub/sub wildcards.
- **CAVEAT-2**: Admin routers default-on CSRF via `defaultCsrfCheck` (Sec-Fetch-Site check). `csrfCheck: false` opts out for bearer/mTLS APIs.
- **CAVEAT-3**: `SECURITY.md` adds a 10-section **Deployment Hardening Guide** covering identity sourcing, admin CSRF, Redis tenancy, cache scoping, `defaultEffect:'allow'`, `explain()` output trust, adapter trust, file `rootDir`, HTTP `allowedHosts`, observability wiring.
- \*\*\*\*: `getCachedRegex` / `getSegments` accept optional per-instance cache override. `clearRegexCache()` / `clearPathCache()` exported. `Engine.flushSharedCaches()` ergonomic operator API for multi-tenant deployments.

#### New APIs (additive)

- `Engine.flushSharedCaches()` - wipe process-wide regex + path caches.
- `defaultCsrfCheck(req)` - exported from `server/generic`; built-in Sec-Fetch-Site predicate.
- `AdminAudit.IOptions.csrfCheck?: ((req) => boolean) | false`.
- `RedisInvalidator.IConfig.tenantId?: string`.
- `RedisInvalidator.IConfig.onPublishError?: (err, channel) => void`.
- `IMetricsEvent.failOpen: boolean`.
- `Metrics.ISnapshot.failOpen: number`.
- `splitPermissionKey(key)` - exported from `shared/keys`; escape-aware split.
- `clearRegexCache()` / `clearPathCache()` - process-wide cache flush.
- `Validate.ValidationCode` extended with `'ERR_REGEX_CATASTROPHIC'`.

#### Behaviour changes

- `adminRouter`/`bindAdminRouter`/`createAdminHandlers`/`createAdminOperations` enforce `defaultCsrfCheck` by default. Pass `csrfCheck: false` to restore old behaviour.
- Hono `accessMiddleware`/`guard` no longer fall back to `x-user-id` request header.
- Next `withAccess` requires `getUserId` (throws at construction).
- `FileAdapter.listPolicies/...` throws on non-ENOENT load failures (was silently empty).
- `FileAdapter` throws on malformed JSON (was silently empty + permanent file destruction on next flush).
- Redis/Drizzle `getSubjectAttributes` throws on corrupt blob (was `{}`).
- All 5 adapters' `getSubjectRoles` return unscoped-only (`getSubjectScopedRoles` still surfaces scoped separately).
- Engine ctor rejects NaN/Infinity for `maxPolicies`/`maxRoles`/`adapterTimeoutMs`.
- `LRUCache` ctor rejects NaN/Infinity for `maxSize`/`ttlMs`.

#### Tests

- 785 -> **836** tests (+51).
- 5 consecutive clean rescans (Med+ free): 010, 011, 012, 014, 017, 019, 020, 021 (intermediate Med+ found-and-fixed in 015, 018).

#### Audit hygiene

- `audit/` directory gitignored; per-finding markdown reports + per-cycle `rescan-NNN.md` reports tracked locally in `audit/STATE.md`.

## 2.0.1

### Patch Changes

- 41a45ac: Standardize README header to match the @duck-md template (centered logo, h1, tagline, nav, npm badges). Switch docs links from `iam.gentleduck.org` to path-based `gentleduck.org/duck-iam`. No runtime code changes.

## 2.0.0

### Breaking

- **Type API rewrite**: every interface now lives under a per-module namespace (`AccessControl`, `Request`, `Adapter`, `Primitives`, `Client`, `DotPath`, `EngineTypes`, `Evaluate`, `Explain`, `Validate`, `Config`, `Memory`, `File`) with an `I` prefix. Migration: rename `Policy` -> `AccessControl.IPolicy`, `Decision` -> `AccessControl.IDecision`, `AccessRequest` -> `Request.IAccessRequest`, etc.
- **`Adapter.IAdapter` read methods accept an optional `IReadOptions`** with an `AbortSignal`. Backwards-compatible for adapters that ignore the parameter; custom adapters should plumb the signal through to their underlying driver where possible.
- **`adminRouter` (Express) signature changed**: now requires `{ authorize: (req) => boolean }` as the second argument. Mounting unguarded admin endpoints used to be possible; it is no longer.

### Added

- **`policyCombine` cross-policy combine** (`'and'` / `'allow-overrides'` / `'first-applicable'`) configurable via `IConfig.policyCombine`.
- **`hooks.onMetrics`** primitive-only telemetry event fired once per evaluation in both modes.
- **`hooks.onPolicyError`** routed when a single policy throws during evaluation (fail-skip, not fail-crash).
- **`engine.preload()`** warms `mergedPolicyCache` so the first request after boot is hot.
- **`engine.healthCheck()`** returns `{ ok, adapter, cacheHitRate, adapterLatencyMs, lastError? }`.
- **`engine.admin.export()` / `engine.admin.import(snapshot, { mode })`** - schema-versioned policy + role snapshots; `'merge'` and `'replace'` modes.
- **`engine.dispose()`** releases the cross-instance invalidator subscription.
- **`IConfig.adapterTimeoutMs`** (default 5 s) wraps every adapter read in a timeout that triggers `AbortController.abort()`.
- **`IConfig.maxPolicies` / `maxRoles`** load-time caps; over-cap throws and routes to fail-closed deny.
- **`IConfig.allowFailOpen`** required to combine `mode: 'production'` with `defaultEffect: 'allow'`.
- **`IConfig.invalidator`** - cross-instance cache-invalidation broadcaster contract.
- **`createRedisInvalidator`** at `@gentleduck/iam/invalidators/redis` - pub/sub helper with self-echo filtering.
- **`createMetricsAggregator`** at `@gentleduck/iam/observability/metrics` - p50/p95/p99 over `onMetrics` events.
- **Hono `bindAdminRouter`**, **Next.js `createAdminHandlers`**, **NestJS `createAdminOperations`** - all require the `authorize` callback at construction time.
- **HttpAdapter** retry + per-request timeout + circuit-breaker (`retries`, `backoffMs`, `timeoutMs`, `circuitBreakerThreshold`, `circuitBreakerCooldownMs`).
- **FileAdapter** at `@gentleduck/iam/adapters/file` - JSON-on-disk store with pluggable `File.IFS` interface.
- **`POLICY_JSON_SCHEMA`** - Draft 2020-12 JSON schema export.
- **`engine.stats()` / `resetStats()`** - cache hit/miss counters per cache.

### Fixed

- `first-match` combiner now honors `rule.priority` across trace, fast, precomputed, and explain paths.
- `engine.explain()` populates `Decision.rule` from the deciding policy's trace.
- `engine.invalidateRoles(roleId?)` is scoped - only subjects holding the named role are evicted.
- `setSubjectAttributes` documented contract is now `merge`, matching every built-in adapter.
- Single-flight on `loadPolicies` / `loadRoles` / `resolveSubject` / `loadRbacPolicy` coalesces concurrent cold-start adapter calls. Sentinel-compare-on-resolve so a pending load can't write stale data after an invalidate.
- **NotApplicable semantics**: a policy whose `targets` don't match is skipped by the cross-policy combine, not folded as the default effect.
- Empty RBAC policy is skipped from the per-request policy set.
- Fast path matches colon-prefix actions (`'posts:*'`), dot-hierarchy resources (`'dashboard.*'`), and parent-prefix patterns.
- `evaluatePolicyFast` returns `boolean | null` (null = NotApplicable). `evaluateFast` skips null in every combine mode.
- Engine ctor refuses `mode: 'production'` + `policyCombine: 'first-applicable'`.
- RBAC rule ids are opaque (`__rbac__#N`) - no longer dotted.
- `matches` operator refuses `$`-resolved RHS values (ReDoS via user-controlled regex).
- HttpAdapter `getPolicy` / `getRole` return `null` on 404 instead of throwing.
- Validator depth bound (`MAX_CONDITION_DEPTH=10`) and field-length cap (`MAX_FIELD_LENGTH=256`).
- Regex cache is LRU on hit, not FIFO on insert.
- Synthesised RBAC policy is deep-frozen (every rule + conditions tree).
- `Number.isFinite` priority check in validator.

### Tests

- 629 tests across 29 files (up from 309 at 1.7.0).
- Property-based oracle asserts `evaluate == evaluateFast` over 1000 random policy sets per `(combine, defaultEffect)` pair.
- Bench harness: `evaluate.bench.ts` + `resolve.bench.ts` + competitor benchmarks.

### Dot-path attribute access (`When` builder)

The `When.attr()` / `When.resourceAttr()` / `When.env()` methods now accept dot-paths into nested attribute bags. Previously `resourceAttr` and `env` required `keyof` on the raw object shape (one level deep). Now `'profile.tier'` typechecks against `{ profile: { tier: string } }` and the value parameter narrows correctly.

New + reorganized in `DotPath`:

- **`SubjectAttrShape<TContext>`** - raw subject attribute bag object.
- **`ResourceAttrShape<TContext>`** - raw resource attribute bag object.
- **`EnvAttrShape<TContext>`** - raw environment object.
- **`SubjectAttrs<TContext>` / `ResourceAttrs<TContext>` / `EnvAttrs<TContext>`** - now return dot-path string unions (consistent), not raw objects.
- **`AttrValueAt<T, P>`** - walks a dot-path inside an attribute bag to resolve the leaf type.
- **`AttrValue<T, P>`** - rewritten on top of `AttrValueAt`, with `AttributeValue` fallback.
- **`ResolvedResourceAttrPaths<TContext, TResource>`** - dot-paths into per-resource attribute narrowing.
- **`ResolvedResourceAttrs`** - now returns the resolved attribute SHAPE (object), paired with `ResolvedResourceAttrPaths` for keys.

`When` method signatures dropped `keyof` in favour of these dot-path types. Open attribute bags (`IAnyAttributes` via `string` index signature) widen to `string` so the legacy `keyof IAnyAttributes` behaviour is preserved for `IDefaultContext`. File reorganized into 8 labeled sections (context paths, condition adapters, shape extractors, attribute paths, per-resource narrowing, value resolution, defaults, internal helpers).

### Module-local namespaces (added 2.0)

Every bare integration-config interface is now wrapped in a type-only namespace; deprecated bare aliases are kept for back-compat and will be removed in `3.0`.

- `Http.IConfig` (was `IHttpAdapterConfig`) - `@gentleduck/iam/adapters/http`
- `Redis.ILike` + `Redis.IConfig` (was `RedisLike` / `RedisAdapterConfig`) - `@gentleduck/iam/adapters/redis`
- `Drizzle.IConfig` (was `IDrizzleConfig`) - `@gentleduck/iam/adapters/drizzle`
- `Express.IOptions` + `Express.IAdminAuthorize` + `Express.IAdminRouterOptions` (were `IExpressOptions` / `IAdminAuthorize` / `IAdminRouterOptions`) - `@gentleduck/iam/server/express`
- `Hono.IOptions` + `Hono.IAdminAuthorize` + `Hono.IAdminOptions` + `Hono.IRouterLike` (were `IHonoOptions` / `IHonoAdminAuthorize` / `IHonoAdminOptions` / `IHonoRouterLike`) - `@gentleduck/iam/server/hono`
- `Nest.IAuthorizeMeta` + `Nest.IGuardOptions` + `Nest.IAdminAuthorize` + `Nest.IAdminOptions` (were `IAuthorizeMeta` / `INestGuardOptions` / `INestAdminAuthorize` / `INestAdminOptions`) - `@gentleduck/iam/server/nest`
- `Next.IWithAccessOptions` + `Next.IMiddlewareOptions` + `Next.IAdminAuthorize` + `Next.IAdminOptions` (were `IWithAccessOptions` / `INextMiddlewareOptions` / `INextAdminAuthorize` / `INextAdminOptions`) - `@gentleduck/iam/server/next`
- `ReactClient.IContextValue` (was `IContextValue`) - `@gentleduck/iam/client/react`
- `RedisInvalidator.IPubSubLike` + `RedisInvalidator.IConfig` (were `IRedisPubSubLike` / `IRedisInvalidatorConfig`) - `@gentleduck/iam/invalidators/redis`
- `Metrics.IAggregator` + `Metrics.ISnapshot` + `Metrics.IConfig` (were `IMetricsAggregator` / `IMetricsSnapshot` / `IMetricsAggregatorConfig`) - `@gentleduck/iam/observability/metrics`
- `AccessControl.OpFn` (was bare `OpFn` in `conditions.libs.ts`)

Every new namespace is **type-only** (interfaces + type aliases only, no runtime values) so it compiles to nothing and bundle size stays unchanged. Runtime helpers (`evaluatePolicyFast`, `ops`, `regexCache`, `MAX_*`, `POLICY_*`, every adapter class, every server factory, every client factory) remain bare module exports so tree-shaking still works.

### Stability

`2.0.0` commits to SemVer. The type-API namespace rewrite is load-bearing; no further public-API renames until `3.0.0`. Patch + minor releases stay non-breaking.

## 2.0.0 - detailed notes

### Major refactor: namespaced type API + correctness hardening

> These are the working notes for the 2.0.0 release above. They were written
> before the version was cut and kept their `Unreleased` heading afterwards,
> which put an "unreleased" section in the middle of shipped history. Retitled;
> content is unchanged.

13-round audit-driven hardening pass plus a full type-API refactor matching the duck-\* monorepo convention.

**Type API: namespaced + I-prefixed.** Every interface now lives under a per-module namespace (`AccessControl`, `Request`, `Adapter`, `Primitives`, `Client`, `DotPath`, `EngineTypes`, `Evaluate`, `Explain`, `Validate`, `Config`, `Memory`, `File`). Interface names carry an `I` prefix; type aliases stay bare.

**Engine correctness fixes:**

- `first-match` combiner now honors `rule.priority` across trace, fast, precomputed, and explain paths.
- `engine.explain()` populates `Decision.rule` from the deciding policy's trace.
- `engine.invalidateRoles(roleId?)` is scoped - only subjects holding the named role are evicted.
- `setSubjectAttributes` contract is now `merge`, matching every built-in adapter.
- Single-flight on `loadPolicies` / `loadRoles` / `resolveSubject` coalesces concurrent cold-start adapter calls.
- `invalidate()` family clears in-flight slots + sentinel-compare-on-resolve so a pending load can't write stale data.
- **NotApplicable semantics**: a policy whose `targets` don't match is skipped by the cross-policy combine, not folded as the default effect. Largest correctness fix in the project's history.
- Empty RBAC policy is skipped from the per-request policy set so it doesn't contribute a default-deny under AND combine.
- Fast path matches colon-prefix actions (`'posts:*'`), dot-hierarchy resources (`'dashboard.*'`), and parent-prefix patterns (`'org'` matching `'org:project'`) consistently with the trace path.
- `evaluatePolicyFast` returns `boolean | null` (null = NotApplicable). `evaluateFast` skips null in every combine mode.
- Engine ctor refuses `mode: 'production'` + `policyCombine: 'first-applicable'`.
- RBAC rule ids are opaque (`__rbac__#N`) - no longer dotted.

**New APIs:**

- **`AccessControl.PolicyCombine`** - cross-policy combine strategy (`'and'` / `'allow-overrides'` / `'first-applicable'`). Configurable via `Engine.policyCombine`.
- **`EngineTypes.IMetricsEvent` + `onMetrics` hook** - primitive-only telemetry payload fired once per evaluation in both dev and prod modes. Zero overhead when unwired.
- **`FileAdapter`** at `@gentleduck/iam/adapters/file` - JSON-on-disk store with pluggable `File.IFS` interface.
- **`POLICY_JSON_SCHEMA`** - Draft 2020-12 JSON schema export for non-TS consumers and editor tooling.
- **`Engine.stats()` / `resetStats()`** - cache hit/miss counters per cache.
- **Validator semantic checks** - emits `UNRESOLVABLE_FIELD`, `UNRESOLVABLE_VALUE`, `INHERITANCE_TOO_DEEP`, `BROAD_ALLOW`, `LIMIT_EXCEEDED` codes.
- **`POLICY_LIMITS`** - DoS bounds (1000 rules/policy, 100 actions/rule, 100 resources/rule, 1000 actionxresource cartesian/rule).
- **`MAX_INHERITANCE_DEPTH = 32`** exported from `core/rbac`. Validator errors on chains that exceed it.

**Build / package:**

- `sideEffects: false` in `package.json` for tree-shaking.
- `./adapters/file` subpath export added.

**Testing:**

- 584 tests across 28 files (up from 309 at 1.7.0).
- Property-based oracle asserts `evaluate == evaluateFast` over 1000 random policy sets per `(combine, defaultEffect)` pair.
- Bench harness: `evaluate.bench.ts` + `resolve.bench.ts` + competitor benchmarks.

## 1.7.0

### Minor Changes

- 0e80f84: Add Redis adapter, Drizzle schemas, and full integration test coverage.

  **New: `RedisAdapter`** at `@gentleduck/iam/adapters/redis`. Distributed key/value backend with idempotent `assignRole` (set semantics), multi-tenant `keyPrefix`, and a minimal `RedisLike` interface that ioredis, node-redis v4+, and Upstash all satisfy directly.

  **New: pre-built Drizzle schemas** at `@gentleduck/iam/adapters/drizzle/schema/{pg,mysql,sqlite}`. Drop-in tables for all three SQL dialects with the right column types, FK cascade on `roleId`, unique index on `(subjectId, roleId, scope)`, and auto-managed `created_at`/`updated_at`. Generate migrations via `drizzle-kit generate`.

  **Test coverage expansion**: every adapter, server middleware, and client integration now has dedicated tests. Total test count went from 309 to 498. New test files:

- `adapters/prisma`, `adapters/drizzle`, `adapters/http`, `adapters/redis`
- `server/express`, `server/hono`, `server/nest`, `server/next`
- `client/react`, `client/vue`

**Optional peer deps added**: `drizzle-orm`, `ioredis`, `redis` (all optional).

## 1.6.2

### Patch Changes

- 918b34c: Strip `workspace:*` and `catalog:` protocol tokens from `devDependencies`/`dependencies`/`peerDependencies` of every public package before `changeset publish`. Previously published artifacts leaked these tokens into npm metadata, which broke strict resolvers (bun, deno) for downstream consumers. Adds `scripts/clean-publish.ts` and wires it into the root `release` script with a `git checkout` restore step so source remains workspace-friendly.

## 1.6.1

### Patch Changes

- Add package README for npm page. Remove special characters from all documentation.

## 1.6.0

### Minor Changes

- Performance: evaluatePolicyFast now 2x vs CASL (was 5.2x). Inlined hot path, added pre-computed results cache for unconditional rules, fixed empty conditions bug, added combined action+resource index.

## 1.5.0

### Minor Changes

- e682b61: Add optional scope parameter to grant() for permission-level scoping

The `grant()` method now accepts an optional third `scope` argument:
`.grant('update', 'post', 'org-1')`. This enables permission-level
scoping directly without needing `grantScoped()`. The existing
`grantScoped(scope, action, resource)` method remains available.

Also fixed incorrect `first-applicable` references in JSDoc comments
to use the correct algorithm names `first-match` and `highest-priority`.

## 1.4.0

### Minor Changes

- 72c449b: Add FlexibleDollarPaths for $-value autocomplete and fix AttrValue for optional properties

- FlexibleDollarPaths<TContext> added directly to method value signatures so the IDE shows $-prefixed autocomplete (e.g. $subject.id) even without a custom context
- AttrValue now strips undefined from optional properties - yearsExperience?: number correctly resolves to number instead of falling back to AttributeValue
- StringConditionValue no longer includes (string & {}) internally - the flexible string fallback is handled at the method signature level via FlexibleDollarPaths

## 1.3.2

### Patch Changes

- 2dd9f8b: feat: FlexibleDotPaths for DefaultContext autocomplete and strict ConditionValue type safety

- DotPaths now bails to `never` (not `string`) for string-indexed types, preventing
  union pollution that killed IDE autocomplete.
- New FlexibleDotPaths<T> detects open-ended attribute bags (like DefaultContext) and
  adds `(string & {})` so known structural paths autocomplete while arbitrary strings
  are still accepted. Fully typed contexts remain strict.
- ConditionValue correctly restricts non-string value types: `env('hour', 'lt', '')`
  now errors when `hour` is `number`, instead of accepting any AttributeValue.

## 1.3.1

### Patch Changes

- b62bb5b: fix: prevent DotPaths from recursing into array methods and functions

DotPaths now treats arrays as leaf paths and skips function-valued properties,
so autocomplete only shows real data properties instead of array methods like
`length`, `push`, `toString`, etc.

## 1.3.0

### Minor Changes

- Add DollarPaths type for $-variable autocomplete in conditions, refactor core into modular folders, and add JSDoc and inline FAQs to documentation

## 1.2.0

### Minor Changes

- 7fe860f: Add TContext type parameter for typed dot-path intellisense and per-resource attribute narrowing. Split types.ts into modular types/ directory. Add JSDoc across all source files.

## 1.1.2

### Patch Changes

- 66608fe: Add publishConfig with public access for scoped npm package.

## 1.1.1

### Patch Changes

- 37339e8: Fix release workflow to skip redundant CI checks during publish.

## 1.1.0

### Minor Changes

- 29ed55d: Initial release of @gentleduck/iam - identity and access management utilities.
