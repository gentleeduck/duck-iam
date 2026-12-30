---
'@gentleduck/iam': patch
---

**The Fastify hook on the generic server page checks the route Fastify matched.** The hook built the resource from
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
