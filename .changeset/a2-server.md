---
'@gentleduck/iam': patch
---

**Nothing more is sent once the app has answered an Express request.** An extractor, a CSRF check, `authorize` or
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
