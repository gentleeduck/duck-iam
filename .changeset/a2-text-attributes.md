---
'@gentleduck/iam': patch
---

**An attribute write is refused when the store would not keep the bag as written.** This is a security weakness that
6.0.0 has. `engine.admin.setAttributes` and every adapter's `setSubjectAttributes` stored a nested value. The file,
Drizzle and Prisma adapters then read the whole bag as corrupt, and the next `setAttributes` merged onto an empty bag, so
a deny attribute such as `suspended` was gone. `Infinity` came back as `null`, which turns off a deny on
`lockedUntil gt now`. A key set to `undefined` was removed on the SQL, file and Redis adapters, kept its old value on
HTTP, and was stored as `undefined` in memory. This affected you if a bag you write holds values from a request or from
objects of your own.

Now one check runs before every attribute write, in the engine and in each adapter. It refuses a bag that is not plain
data, such as a class instance or a `Map`. It refuses a value no store keeps as it is: `undefined`, a `bigint`, a `Date`,
a function, a list with a hole, or anything nested deeper than a flat record of scalars. It refuses `NaN`, `Infinity` and
`-Infinity`, alone, in a list or in a record. The engine throws `IAM_ENGINE_ATTRIBUTES_PARAM_INVALID` and an adapter
throws `IAM_ATTRIBUTES_INVALID`, with `reason` `'not-plain'`, `'not-storable'` or `'not-finite'`, and the `key`. Nothing
is written. The same check runs on a grant's `attributes`, in `engine.admin.assignRole` and `assignRoleMany` and in the
Drizzle adapter's own `assignRole` and `assignRoleMany`. The engine no longer raises `'too-deep'`: a nested value is
`'not-storable'`.

**An id, a scope or a request that a SQLite driver reads as other text is refused.** This is a security weakness that
6.0.0 has. Node's `node:sqlite` reads a text column only up to its first U+0000. So a grant at `acme\u0000x`, a scope a
user could choose such as an org slug, read back as a grant at `acme`, and every check honored it there. A revoke at
`acme` missed it. `bun:sqlite` drops a U+FEFF or U+FFFE at the start of a text it binds. So a check for `\uFEFFbob` read
the grants and attributes of `bob`, with no write at all. This affected you if you use the Drizzle adapter on one of
these drivers and an id or a scope can come from a user. better-sqlite3 keeps such text, and Postgres refuses U+0000.

Now the engine refuses text that holds U+0000 or starts with U+FEFF or U+FFFE wherever it refuses half of a surrogate
pair. A check whose subject id, `scope` or `resource.id` holds such text is denied before the adapter is asked.
`engine.admin` refuses it in a grant's subject id, role id and scope, the scope a move goes to, and the subject id of
`setAttributes` and `getAttributes`. `savePolicy` and `saveRole` refuse it at the start of an id or a role's scope, as
they already refused U+0000. The Drizzle adapter's own `assignRole` and `assignRoleMany` refuse it, and half of a
surrogate pair too. Revokes, deletes and the scope a move starts from still take such text, so what 6.0.0 stored can be
removed.

A check refused for its subject id now reports `failure: 'input'` to `afterEvaluate`, `onDeny` and `onMetrics`, not
`'resolution'`. That holds for half of a surrogate pair too, so an alert on resolution failures no longer fires for a
caller who sends a bad id.

**A subject with a stored grant that no request can name is denied on every path.** This is a security weakness that
6.0.0 has. The memory, file and HTTP stores keep a grant whose role id or scope holds half of a surrogate pair, such as
an emoji cut in half. A check with a hook refused such a subject, and one without a hook used the grant, so the same
subject was allowed or denied by which path asked. Now loading the subject refuses it, on every path, with
`IAM_VALIDATION_FAILED` and an issue that names the grant. Revoke the grant by its exact text and the subject is
answered again. When the grant is of a role that a deny targets, such as a ban, grant that role at a well-formed scope,
or under a well-formed id that every policy points at, first, since the revoke lifts the ban. The memory and file adapters' own `assignRole` still take such a scope.

**A row nested too deep to copy is refused with a code.** On Node a copy of a row nested about 2,200 levels deep
overflows the stack, and on Bun JSON does at about 40,000. A policy or role whose `metadata` was nested that deep, a few
kB of JSON, made a save throw a bare `RangeError`, so a server's admin route answered 500, not 400. Now a save, an
`import`, each adapter's own `savePolicy` and `saveRole`, and a memory adapter seed refuse it with
`IAM_VALIDATION_FAILED` and the issue `LIMIT_EXCEEDED` at the value where the nesting starts, such as
`rules[0].metadata`. Nothing is written. A row already stored is read as before.

**A memory adapter seed nested too deep says so.** The seed's check for lost keys walks 64 steps into a row, about 30
condition groups. A row nested deeper threw `IAM_VALIDATION_FAILED` with a message that blamed a getter. It now throws
the issue `LIMIT_EXCEEDED` where the walk stopped. No check reads a group that deep, so such a row granted nothing.

**Check after you upgrade.** An attribute write that passed before can now be refused. Set a key to `null` to blank it,
and write a date as a number or a string. A bag the file, Redis, Drizzle or Prisma adapter reads as
`IAM_ATTRIBUTES_CORRUPT` holds a nested value 6.0.0 stored, or a hand edit. If 6.0.0 wrote to it since, its deny
attributes were lost: set them again. If not, it still holds them, and a write onto it is refused until it names every
key the read refuses, which repairs the bag and keeps the keys that read. Find such bags before the app writes to them:
read each subject's attributes and look for that code, as the Drizzle and Prisma pages show. A bag a JSON
adapter stored holds `null` where `Infinity` was, so look at `null` in limits and dates such as `lockedUntil`.

On SQLite, these find grants that hold U+0000, U+FEFF or U+FFFE. Read the hex, since `node:sqlite` gives back only the
part before U+0000, and revoke each by its exact text. A grant `bun:sqlite` was asked to make at `\uFEFFacme` is stored
at `acme`, so look for it in your audit log instead.

```sql
SELECT hex(subject_id), hex(role_id), hex(scope) FROM iam_assignments
WHERE instr(cast(subject_id || role_id || coalesce(scope, '') AS blob), x'00') > 0
   OR instr(cast(subject_id || role_id || coalesce(scope, '') AS blob), x'efbbbf') > 0
   OR instr(cast(subject_id || role_id || coalesce(scope, '') AS blob), x'efbfbe') > 0;
```

If `onError` reports a subject refused for a grant that is not well-formed, revoke that grant by the text the issue
names, after you grant what it held again in well-formed text when it is a ban.
