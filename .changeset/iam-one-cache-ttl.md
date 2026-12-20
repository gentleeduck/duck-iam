---
'@gentleduck/iam': patch
---

**A changed role or policy is seen within one `cacheTTL`.** When something else changes your store, the engine has to
notice by itself within one `cacheTTL`. It could take two. If the cached roles lapsed while the policies were still
being read, or the other way round, what was built from the old list was kept for another full `cacheTTL`. A right you
had taken away lasted that much longer. Everything built from a list now lapses with that list. That also holds when an
adapter of your own answers `getSubjectGrantBoundary` with something that is no moment, such as `NaN`.

**Development no longer reports a disagreement that is not there.** It checks the table against the interpreter. When
the store changed between the two, they could read different rows, and the check was denied with
`IAM_ENGINE_INTERPRETER_DISAGREEMENT`. Both now read the same rows. So in development too, `stats.get().rbacPolicy` and
`stats.get().mergedPolicies` count only what `explain()` and `'first-applicable'` read.

**A policy that your adapter edits in place is read again after `invalidate()`.** If the policy had a wildcard, an edited
rule kept the actions, resources and conditions it had before.
