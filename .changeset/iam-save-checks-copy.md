---
'@gentleduck/iam': patch
---

**A save checks the copy it stores.** This is a security weakness that 6.0.0 has. `engine.admin.savePolicy`, `saveRole`
and `import`, and the `savePolicy` and `saveRole` of every built-in adapter, checked the row they were given and then
stored a copy of it. The memory and file adapters keep a `structuredClone`, and the Redis, HTTP, Drizzle and Prisma
adapters send JSON. Both keep only an object's own enumerable data. A condition written as a class with getters, made
with `Object.create`, or holding a key that is not enumerable passed the check and was stored without that data.

What that did depends on the key. A grant whose `conditions` was a getter was stored with no conditions, and a policy
whose `targets` was one was stored without them, so it applied to every request. Both read back as valid rows, on every
adapter, and grant more than the row as written. A condition group came out as `{}`, which reads as no condition: the
memory adapter, and the file adapter until it read its file again, let everyone through a rule meant for owners only.
The other adapters refuse such a row when they read it, so their checks failed with `IAM_UNREADABLE_POLICY` or
`IAM_UNREADABLE_ROLE` instead. This affected you if your code builds policies or roles from class instances or other
objects that are not plain, and saves them. Rows written as plain objects, as the builders write them, were stored as
written.

Now each save copies the row, refuses it when the copy lost a key the row shows, validates the copy, and stores or sends
that same copy. `engine.admin` hands your adapter the copy it checked, not your object. A refused row throws
`IAM_VALIDATION_FAILED` with the issue `INVALID_TYPE` at the key the copy lost, and nothing is written. In `replace`
mode, `import` refuses it before it deletes anything. A memory adapter seed is checked the same way, so a seed whose copy
would lose a key throws from the constructor. The seed is still not validated otherwise.

**Check after you upgrade.** A save that passed before can now be refused, if the row held getters or inherited keys.
Write such rows as plain objects; a class whose fields are its own is fine. Rows already stored by 6.0.0 were stored as
copies, so the lost data is not in them. Look for a condition group that is `{}`, and for a grant or a policy that lost
its `conditions` or `targets`. `engine.preload({ validator: true })`, `validatePolicy` and `validateRole` refuse a group
that is `{}`. A missing `conditions` or `targets` is valid, so compare those rows with the code that wrote them.
