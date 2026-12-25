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
would lose a key throws from the constructor. The seed is still not validated otherwise, except that a row nested deeper
than that check walks, 64 steps or about 30 condition groups, throws with `LIMIT_EXCEEDED`. No check reads that deep.

**A save refuses an operand that JSON would write as `null`.** This is a security weakness that 6.0.0 has too. The
validators accepted `NaN`, `Infinity` and `-Infinity` as a condition's operand, alone or in a list, and passed over a
hole in a list. Every adapter but memory writes a row as JSON, which writes each of them as `null`: the Redis and HTTP
adapters, the Drizzle and Prisma JSON columns, and the file adapter once it reads its file again. `eq null` and
`in [null]` match a subject that lacks the attribute, so an allow on `subject.attributes.team` with `eq NaN`,
`in [Infinity, 'eng']` or a list with a hole before `'eng'` was stored as a rule that also let in every subject with no
team. The memory adapter answered the rule as written, so the same row decided differently by store.

Now the validators refuse such an operand with the issue `OPERAND_TYPE_MISMATCH` at its `value`, so every save and
`import` refuses it and nothing is written. The evaluator refuses it too, with `IAM_CONDITION_OPERAND_TYPE`, so a row
seeded into the memory adapter past the validator is Indeterminate when a check reads it, as an operand of the wrong
type is. A `$`-reference that resolves to such a value is refused the same way. A literal `null` is kept as it is.

**A row that is not plain data is refused with its code.** 6.0.0 failed closed here, but without a code or a path. A
save of a `Proxy`, or of a row holding a function or a symbol, threw the runtime's own `DataCloneError`. A `bigint` in
`metadata`, or an object that holds itself, threw a bare `TypeError` from `JSON.stringify` on the five adapters that
write JSON. Both came from the adapter, so in `replace` mode `import` had already deleted the stored rows it did not
bring. Now each is refused with `IAM_VALIDATION_FAILED` and the issue `INVALID_TYPE` at the first such value, and
nothing is written: `engine.admin` refuses it before it calls the adapter. The memory adapter refuses a row JSON cannot
write too, so that it stores what the others store, and a memory adapter seed that no copy can be made of throws
`IAM_VALIDATION_FAILED` from the constructor.

**Check after you upgrade.** Stop every 6.0.0 process that writes to the store first, an admin API, an import or a script among them, and check once all of them run this version: a 6.0.0 process still writes the rows below, and the upgraded ones answer from them. A save that passed before can now be refused, if the row held getters, inherited keys or
keys that are not enumerable, an operand JSON would write as `null`, or a value that is not plain data, as above. Write
such rows as plain objects; a class whose fields are its own is fine. Rows already stored by 6.0.0 were stored as
copies, so the lost data is not in them. Look for a condition group that is `{}`, and for a grant or a policy that lost
its `conditions` or `targets`. `engine.preload({ validator: true })`, `validatePolicy` and `validateRole` refuse a group
that is `{}`. A missing `conditions` or `targets` is valid, so compare those rows with the code that wrote them. A row a
JSON adapter stored under 6.0.0 holds `null` where such an operand was, and `null` is a valid operand. Look for
`eq null`, `neq null` and a `null` in an operand list, and compare them with the code that wrote them too.
