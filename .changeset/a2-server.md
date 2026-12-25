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

**An admin `authorize` must name the caller to let them in.** This is a security weakness that 6.0.0 has. The gate
told an answer from an actor by its shape, so text that carries a claim, such as `'false'` or `'0'`, let a caller in
whom the claim refused. So did a role id, as `authorize: (req) => req.user.role` answers, and an object of a class
that holds no one, such as a `pg` query result with no rows, a `Map` or a `Set`. The rule is now an allowlist: `true`,
a plain object that names the caller, a string that is not a claim and not a role id the store holds, or an object of
a class that `getMutationActor` names someone in. `'1'` is still accepted, since it is often the first user's id.

After the upgrade, check your admin `authorize`. If it returns a user entity of a class, such as an ORM row, set
`getMutationActor` to pick its id, or return the id. If your subject ids can equal a role id, return another field
that names the caller. Each admin request that answers a string now reads the role from the store once, and a read
that fails is answered with 500.
