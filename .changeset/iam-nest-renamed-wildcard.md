---
'@gentleduck/iam': patch
---

**`@IamAuthorize()` infers the type of a legacy `*` route under a controller with several paths.** On Express 5 Nest
renames `@Get('files/*')` to `files/{*path}`, and `raw/*/meta` to `raw/*path10/meta`. The guard compared the route's
own `*` with that text, matched no path of `@Controller(['posts', 'articles'])`, and refused every request on the route
as one it could not place. A `*` of the route's own path now stands for the name Nest gave it, and every literal
segment must still be equal.
