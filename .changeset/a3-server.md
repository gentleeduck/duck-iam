---
'@gentleduck/iam': patch
---

**A server option is checked wherever the options object holds it.** The integrations refused an unknown option key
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

**`createIamSubjectCan` takes the scope by name.** Its positional form took the scope, the environment and the
attributes after the id, so a call that skipped one put the next in its place. `can.with(action, resourceType,
{ resourceId, scope, environment, attributes })` names each; a key it does not read is refused. The positional form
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
