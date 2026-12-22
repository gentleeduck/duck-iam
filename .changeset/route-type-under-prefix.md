---
'@gentleduck/iam': patch
---

**Hono and Nest apps under a prefix are checked as the real type.** The Hono middleware read the whole path, so under
`app.use('/api/*', ...)`, the way the docs mount it, and under `app.route('/api', ...)` or `basePath('/api')`, every
request was checked as the type `api`, with the real type as its id. The Nest guard with `@IamAuthorize()` read the type
from the matched route, which starts with the global prefix, so under `app.setGlobalPrefix('api')` every route was `api`
too, `v1` under URI versioning, and the module's path under `RouterModule`. A deny on `admin` never fired for
`/api/admin/1`, where Express, mounted with `app.use('/api', ...)`, refused it.

The Hono middleware now reads the path below the point where `app.use()` or `app.all()` mounts it, as Express reads
`req.path`. A route registered for one method is a route of its own, even when its pattern ends in `/*`:
`app.get('/api/admin/:id', mw, handler)` and `app.get('/files/*', mw, handler)` read the path below the base path of
their app, as an Express route does, and `app.post('/api/*', mw)` reads the whole path, as before. Mounted on every path
with `app.use('*', ...)`, it reads the whole path, as before. A mount point with a regular expression, an optional
parameter or a wildcard can cover more than one segment, so it is refused: pass `getResource` there. The Nest guard now
reads the type from the paths of the controller and the handler, without the prefix, the version and the module path, on
Express and on Fastify alike.

If you wrote a policy for the prefix type, such as `api`, it stops matching on upgrade. Write it for the real type, such
as `admin` or `posts`. To see what each request is checked as, log `req.resource` from the engine's `afterEvaluate`
hook. The Hono and Nest pages show how.

**The Nest guard names the file a wildcard route matched.** `@Get('files/*')` gives the path as `params['*']` on
Fastify, and as the list `params.path` on Express, where Nest renames the route `/files/{*path}`. The guard read only
`params.id`, so the check ran with no id on both platforms and a deny on `secret.txt` never fired. The guard now reads
the wildcard when the route names no `:id`, and refuses a path with an empty, `.` or `..` segment, or with a `\`, as it
does for the list `/files/*id` gives on Express. `/files/` itself names no file. A wildcard of another name, such as
`files/*rest`, is still not read: name it `id`, or pass `getResourceId`.
