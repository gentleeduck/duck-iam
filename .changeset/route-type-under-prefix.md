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
