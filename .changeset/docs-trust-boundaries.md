---
'@gentleduck/iam': patch
---

**The server docs no longer take the scope from a header the client sends.** The Express, Hono and Nest pages and the
server reference read the scope from an `x-org-id` or `x-tenant` header, while the guards check a record by its id
alone. A member of one org could name that org and pass the check for a record of another org, unless the handler looked
the row up inside the org itself. The samples now take the scope from the session. The docs say that a scope the request
names, in a header, the path, the query or the body, is only a claim, and that the record must belong to the scope it is
checked in. The `getScope` comments your editor shows say so as well, and no code changes. If you copied one of those
samples, take the scope from your session, and check that each handler loads the record inside the org the check ran in,
or that a policy denies when the record's org differs from `$scope`. `SECURITY.md` has a new section on this, "Scope
sourcing".

**One id per file holds only where the file system tells every spelling of a name apart.** The server overview promised
one id per file however the path is written. That holds for slashes and dots only. macOS and Windows ignore case, and so
do some Linux mounts, such as a CIFS share, a vfat or exFAT disk, an ext4 casefold folder or a folder Docker mounts from
a Mac. macOS also ignores Unicode normalization. So `SECRET.txt` opens `secret.txt` under another id, and a deny on
`/secret.txt` misses it. The docs now key such rules on the file's record id, or on its real path with each name checked
against what its directory lists. `fs.realpathSync.native` alone is not enough on Linux, where it keeps each name as the
request spelled it. A hard link is a second real path, so only the record id covers it. If you serve files from macOS,
Windows or such a Linux mount with rules on the file's path, check which id your rules name.

**A Next middleware rule does not see where a rewrite goes, and never gates a server action.** Middleware runs before
the rewrites in `next.config`, so a `/admin` rule does not cover the admin page that a rewrite serves at `/dashboard`,
nor a route handler that a rewrite reaches. Nor does a rule guard a server action: Next runs an action posted to any
page whose Server Components import its module, not only to its own page. The Next page and the server reference now
say so. If your app rewrites a path to a guarded page or route handler, give each rewrite source a rule of its own
inside the middleware's `matcher`, or check where the code runs: in the page with `checkIamAccess`, and in a route
handler with `withIamAccess`. Check inside every server action with `checkIamAccess`, on the org or row it takes.
