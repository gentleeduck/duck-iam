---
'@gentleduck/iam': patch
---

**A wildcard grant costs the same however many roles have one.** A role permission on `*`, or on a pattern such as
`posts:*` or `org.*`, stayed outside the compiled table. Every check went through all of them, so each role that had one
made it slower. They are now looked up by pattern. With 14 to 32 such roles a check is two to six times faster, and with
10,000 it costs about what it does with 14.
