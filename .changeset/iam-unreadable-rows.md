---
'@gentleduck/iam': major
---

**Conditions that cannot be read never grant.** On a role permission, `conditions` of `''`, `0` or `false` counted as no
conditions, so everyone with the role got the permission. They now skip it, like any other `conditions` that cannot be
read. Leaving `conditions` out, or `null`, still means there are none.
