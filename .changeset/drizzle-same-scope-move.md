---
'@gentleduck/iam': patch
---

**A Drizzle move to the scope a grant already has no longer deletes it.** `updateAssignmentScope` with the same
`fromScope` and `toScope` took the grant for the row already at the target, deleted it, and returned `true`. So
`engine.admin.updateAssignmentScope('alice', 'editor', 'org-1', 'org-1')`, or a `moveRoleScopes` row that changes
nothing, took the role away. This happened on every dialect, in 6.0.0 too. The grant now stays as it is, and the actor,
when one is named, lands in `updated_by`. The memory, file and Prisma adapters already kept it. If your app may have
made such a move on Drizzle, check the grants of the subjects it moved, and grant again what is missing. A
`role.scope-changed` event whose `fromScope` and `toScope` are the same, or both absent, marks one.

**A move to a scope that the column takes for the grant's own no longer deletes it either.** On a scope column that
ignores case, `updateAssignmentScope('alice', 'editor', 'org-1', 'ORG-1')` found the grant itself at `ORG-1`. On
Drizzle it deleted the grant as one already held there, and returned `true`. On Prisma the delete at `ORG-1` took the
grant, and the move returned `false`. That is a Postgres `citext` or a SQLite `COLLATE NOCASE` column of your own, and
on MySQL a table made before 6.0.1, with either adapter. This happened in 6.0.0 too. Both adapters now tell the rows
at the target from the source row by the grant each row stores, so the grant stays, and takes the scope as written.
If your app may have moved a grant to another case of its scope on such a column, check the grants of those subjects,
and grant again what is missing. On Drizzle, a `role.scope-changed` event whose two scopes differ only in case marks
one. On Prisma the move reported `false`, so the engine sent no event: look in your app's own records of the moves.
