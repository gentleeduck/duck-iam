---
'@gentleduck/iam': patch
---

**A wildcard grant costs the same however many roles have one.** A role permission on `*`, or on a pattern such as
`posts:*` or `org.*`, stayed outside the compiled table. Every check went through all of them, so each role that had one
made it slower. They are now looked up by pattern. With 14 to 32 such roles a check is two to six times faster, and with
10,000 it costs about what it does with 14.

**A request whose `action` or `resource.type` is not text no longer depends on the order of your roles.** Both are
required, but a caller without type checking can leave one out. A grant on `*` still covers such a request. If any role
also grants a pattern such as `org.*`, the check is now denied, and `onError` gets `IAM_VALIDATION_FAILED`. It used to be
allowed when the role with `*` came first. With more than 32 roles, a deny on a pattern such as `posts:*` also stopped
such a request when it asked for another resource. Now, as with fewer roles, it does not.
