---
'@gentleduck/iam': patch
---

**A failing Express hook no longer stops the process.** The Express gates and admin router called `onDenied`, `onError`
and `onUnauthorized` without awaiting them or catching what they threw. Express 4 ignores the promise a middleware
returns, so a hook that threw stopped the process under Node's default rule for an unhandled rejection. On Express 5 an
async hook that rejected did the same, as an audit write to a sink that is down does. Every hook is now awaited and
caught. A failing `onDenied` or `onUnauthorized` hands its error to `onError`, so the request gets a 500 by default, as
on Hono and Next. A failing `onError` gets the default 500, and its error goes to `console.error`. A hook that fails
after it has answered keeps its answer.

**An Express hook that sends nothing gets the default answer.** A hook that only logs left the request open until the
client gave up. It now gets 403, 401 or 500 for its outcome, as on Hono and Next. A hook that answers after it returns,
as `res.render` does with a view engine that reads from disk, must set the status first, as in
`res.status(403).render('forbidden')`. The gate then leaves the answer to it. If one of your hooks renders without a
status, add one.

**An admin `authorize` must return `true` or an actor to let a caller in.** The admin routers of all four frameworks
took any truthy answer as a yes. In development mode `engine.check()` answers a decision object, which is truthy even
when it denies, so `authorize: (req) => engine.check(...)` let every caller into the admin API. Now only `true`, a
non-blank string, or an object that names the caller admits. Anything else is refused with 401: a decision, a number,
an array, a blank string. The first such answer logs one `console.warn` that says what to return instead. If your
`authorize` returns `engine.check(...)`, return `engine.can(...)`, which is a boolean in both modes, or the subject id
when it allows. If it returns a number such as a database's `1`, compare it, as in `row.is_admin === 1`.

**The Nest guard awaits an async `getUserId`.** It read the promise as no subject, so every request got a 401, and a
promise that rejected went unhandled. It now reaches `onError`, as on the other frameworks.

**An async `onAuditHookError` that rejects is caught.** Its rejection went unhandled and stopped the process. It now
gets the same last-resort `console.error` as a sink that throws.
