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
