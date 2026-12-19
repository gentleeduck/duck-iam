---
'@gentleduck/iam': major
---

**The 32-role limit is gone, and so is everything that served it.** The compiled table holds any number of roles, so
there is no slower path left to fall back to. If your code names one of these, delete that code. Nothing replaces them:

- the error code `IAM_ROLE_LIMIT_EXCEEDED`
- `healthCheck().compiledTable`. A table that cannot be built turns `ok` to `false`.
- the console warning about more than 32 roles, if one of your log alerts looks for it

**Production no longer falls back to the interpreter.** The interpreter is there for development: `explain()`,
`policyCombine: 'first-applicable'`, and the double-check of the table. `permissions()` and `preload()` no longer turn
your roles into the policy rules that only it reads, so both do less work after a role or policy changes.
`stats.get().rbacPolicy` and `stats.get().mergedPolicies` count those rules and stay at zero in production. Take them
off your production dashboards.

**`permissions()` reports a broken policy once.** When the table cannot be built, `onError` and `onPolicyError` used to fire
for every check in the batch. They now fire once. `onDeny` still fires for every check.

**5.x gets no more fixes.** Security fixes go to the latest minor version only, and that is now 6.0.
