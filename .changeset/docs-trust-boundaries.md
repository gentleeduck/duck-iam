---
'@gentleduck/iam': patch
---

**The server docs no longer take the scope from a header the client sends.** The Express, Hono and Nest pages and the
server reference read the scope from an `x-org-id` or `x-tenant` header, while the guards check a record by its id
alone. A member of one org could name that org and pass the check for a record of another org, unless the handler looked
the row up inside the org itself. The samples now take the scope from the session. The docs say that a scope the request
names, in a header, the path, the query or the body, is only a claim, and that the record must belong to the scope it is
checked in. The code is unchanged. If you copied one of those samples, take the scope from your session, and check that
each handler loads the record inside the org the check ran in, or that a policy denies when the record's org differs from
`$scope`. `SECURITY.md` has a new section on this, "Scope sourcing".

**One id per file holds only where the file system tells every spelling of a name apart.** The server overview promised
one id per file however the path is written. That holds for slashes and dots only. macOS and Windows ignore case, and
macOS also ignores Unicode normalization, so `SECRET.txt` opens `secret.txt` under another id, and a deny on
`/secret.txt` misses it. The docs now key such rules on the file's record id, or on its real path from
`fs.realpathSync.native`. If you serve files from macOS or Windows with rules on the file's path, check which id your
rules name.

**A Next middleware rule does not see where a rewrite goes.** Middleware runs before the rewrites in `next.config`, so a
`/admin` rule does not cover the admin page that a rewrite serves at `/dashboard`, nor the server actions on that page.
The Next page and the server reference now say so. If your app rewrites a path to a guarded page, give each rewrite
source a rule of its own inside the middleware's `matcher`, or check in the page and its server actions with
`checkIamAccess`.
