---
'@gentleduck/iam': minor
---

**Any number of roles runs at full speed.** The compiled table could hold 32 roles. One more, and every check went to
the interpreter, which is far slower and gets slower with every role you add. The table now holds any number of roles,
and a check looks only at the ones the person holds, so its cost does not grow with the catalog. The exception is a
grant on a wildcard action or resource, which still costs every check a little for each role that has one.
`IAM_ROLE_LIMIT_EXCEEDED` is no longer thrown and `healthCheck().compiledTable` is no longer set.

**The first check for a person costs the same however many roles you define.** Loading a person used to go through the
whole role catalog. The catalog is now indexed once, when it is loaded. `resolveEffectiveRoles` also accepts a map of
roles by id, for code that resolves many people against one catalog.

**`preload({ validator: true })` accepts a large role catalog.** It threw once your roles had more than 1,000
permissions between them, because it also validated the policy the engine generates from them. It now validates what
you stored: every policy and every role.

**A `beforeEvaluate` hook that loses the role list is refused.** If the hook returns a request whose `subject.roles`
is not an array, the check is denied and `onError` gets `IAM_VALIDATION_FAILED`. Some of these used to count as
holding no roles, which skipped every deny that targets a role. `explain()` throws the same error.
