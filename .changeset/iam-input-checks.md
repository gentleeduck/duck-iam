---
'@gentleduck/iam': major
---

**Twenty security weaknesses of 5.x are fixed.** Each of them now refuses what it used to let through, so look at what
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
goes for `eq` and `neq` too, for a number that is `NaN`, and for a list that holds none of the type it is compared with.
A value that a `$`-reference reads from the request is held to the same rule, so `deny if environment.now after
$resource.attributes.expiresAt` no longer passes over an `expiresAt` of `''`. A missing field answers as before, and a
`Date` is there for `exists` and `not_exists`. **Convert what your database returns before the check**: numbers with
`Number()`, ids as text, as `subject.id` is, and a `Date` with `getTime()` or `toISOString()`. A rule that compared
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

Node 24 and 25 read some `(?i:...)` patterns wrong, so a rule written with one can match the wrong values. The page on
conditions says which, and what to write instead.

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
