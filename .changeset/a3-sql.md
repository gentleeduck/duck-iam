---
'@gentleduck/iam': patch
---

**A Drizzle grant bound that no read can place now denies.** This is a security weakness that 6.0.0 has. A stored
`startsAt` or `expiresAt` that read as `NaN` made its row inactive, which lifts a ban for good: a hand-written forever
such as `'infinity'` or INT64 max in a SQLite integer column did it, and so did a Postgres bound past the range a `Date`
holds. Such a bound now throws `IAM_DRIZZLE_TIMESTAMP_UNREADABLE` from every read and from the grant boundary. The
Postgres reader takes only `DateStyle` ISO: the German and Postgres styles print a zone by name, and a POSIX zone such as
`UTC-8` prints as `UTC`, so their bounds were read off by the offset. The grant boundary also names a bound that passed
in the last second, so a grant that ended between the engine's two reads is no longer cached as live for a full TTL. An
app that runs Postgres sessions in another `DateStyle` must set `DateStyle` to ISO; a row holding a forever must hold a
real date or `NULL`.

**A Drizzle grant whose start is still ahead is held like an active one.** This is a security weakness that 6.0.0 has.
Such a grant was taken for an elapsed one, deleted and written again with whatever window the next call named, so a
booked ban could be replaced by a one-second one. An exact repeat is now a no-op and any other window or bag throws
`IAM_ASSIGN_GRANT_HELD`. Only a grant whose end has passed is cleared. Nothing to change.

**Drizzle compares role ids, policy ids and scopes exactly on every dialect.** This is a security weakness that 6.0.0
has. On a `citext`, `collate nocase` or `uuid` column of an app's own, a grant at another spelling of its scope or role
was stored folded and reported done, while the engine matches roles and scopes exactly, so the check never saw the ban.
A replace import deleted a deny whose id changed only in case, and a merge of `p1` and `P1` kept the allow. Such grants
are now refused with `IAM_ENGINE_PARAM_INVALID`, reason `collides`, and a row the write stored in another spelling is
deleted again. A policy or role stored only under another case reads as absent, a save or delete under another case is
refused, and `idsKeptAsOne` asks Postgres and SQLite too, so such an import is refused before any write. Batches
compare their subjects as the column does before they write, and credit a row the column matched in another spelling.
An app whose ids differ only in case on such a column must rename them; a `uuid` column must be given lower-case ids.

**A Drizzle grant keeps the window and bag it asks for, or is refused.** This is a security weakness that 6.0.0 has. A
window or a bag on a table without that column was dropped and the grant stored permanent, so "admin for one hour" was
admin forever; a bag on a grant with no scope was stored where no read returns it. Both are now refused with
`IAM_ASSIGN_OPTIONS_UNSUPPORTED`. A bound outside years 1 to 9999, or one a column of whole seconds would move by up to
999 ms, is refused with `IAM_ASSIGN_WINDOW_INVALID_DATE` instead of a raw driver error. `attributes: null` is taken as no
bag, where it wrote the grant and then threw. An app on tables without the window columns must add them or stop passing
windows.

**Large Drizzle grant and revoke batches stay under the driver's limits.** This is a weakness that 6.0.0 has. A batch over
SQLite's 32,766 bound parameters, Postgres's 65,535 or SQLite's expression depth failed with a raw driver error after
the adapter had cleared ended grants. Batches are now split into statements under those limits. A batch refused after
its insert deletes the grants it stored, a revoke with no scope is credited before the narrower rows it covers, and
both name only key columns in `RETURNING`, so a write that landed is never reported failed. Nothing to change.

**A Drizzle scope move keeps the grant it moves.** This is a security weakness that 6.0.0 has. A move onto a scope that
already held the grant dropped the moved row, so a ban ending tonight moved onto a grant that never ends became that
grant, and a booked ban at the target was deleted to make room. The move is now refused with `IAM_ASSIGN_GRANT_HELD`
when any held row at the target differs from any source row, and drops the source only when they match. It clears only
target rows whose end has passed, by their id, so a grant stored there meanwhile stays, and on Postgres and MySQL it
reads with `FOR UPDATE` inside one transaction. It answers `false` when its write touched no row, as after a racing
revoke, so no `role.scope-changed` event names a grant that is gone. Without `ops.isNull` it throws
`IAM_ENGINE_INVALID_CONFIG`, where every move answered `false` while the engine reported it applied. A move to no scope of
a grant with a bag, and a target scope holding U+0000 or a leading U+FEFF, are refused. An app must pass
`ops: { eq, and, isNull, or }`. On SQLite, and on drivers with no transaction such as neon-http, run the move inside
`engine.withTransaction` to make it atomic.

**A SQL write onto a corrupt attribute bag no longer drops its deny keys.** This is a security weakness that 6.0.0 has.
A bag the read refuses, a nested value 6.0.0 stored or a hand edit, was merged onto `{}` by the next write of any key, so
a `suspended` beside it was erased and the user let in. Drizzle and Prisma now refuse such a write with
`IAM_ATTRIBUTES_CORRUPT`, unless it names every key the read refuses: then the keys that still read are kept. A bag that
does not parse, or is no object, is repaired by hand. An app with such bags must repair them before it writes to them,
or write `null` to each nested key.

**A SQLite BLOB in an attribute column reads as corrupt.** This is a security weakness that 6.0.0 has. node:sqlite hands
a BLOB over as bytes, which read as a bag of byte indices, so the deny on `suspended` missed with no report and the next
write erased it. A stored bag now reads only as a plain object: a BLOB bag throws `IAM_ATTRIBUTES_CORRUPT`, and a grant's
BLOB bag is reported and dropped. Nothing to change, unless such rows exist: they must be written as text.

**An attribute key or value that a store would refuse or cut is refused before the write.** This is a weakness that
6.0.0 has. U+0000 or half a surrogate pair failed the whole write on Postgres or MySQL with raw driver text, a suspension
sent in the same call with it, and node:sqlite cut such text short. Every adapter now refuses it with
`IAM_ATTRIBUTES_INVALID`, reason `not-storable`, naming the key. Drizzle's `setSubjectAttributes` also refuses a subject id
holding U+0000 or U+FEFF. An app must strip such text from attribute values.

**A Postgres attribute write no longer loses a write that ran at the same time.** This is a security weakness that 6.0.0
has. The read, merge and upsert lost a suspension written at the same moment as a subject's first bag, and no row lock
reaches a row not yet there. On a `jsonb` bag column with `json: 'native'`, Drizzle now merges in the upsert itself, and
a bag kept as a jsonb string merges as the object it holds. Every Drizzle JSON value on Postgres is written as its JSON
text cast to the column's type, so bun-sql stores objects a GIN containment search finds, not strings. Prisma keeps its
read, merge and upsert: run concurrent attribute writes there in a Serializable transaction with a retry.

**Drizzle on `withReplicas` writes against the primary.** This is a security weakness that 6.0.0 has. The attribute merge
read the replica's bag, which lacked the suspension the call before wrote, and a grant cut short during the lag read "no
grant" and stayed permanent. Every write, and each read it depends on, now goes to `$primary`. Checks still read the
replica and the engine caches that answer for `cacheTTL`: give the adapter the primary where that lag is not acceptable.

**The Drizzle adapter reads its options by name and refuses an unknown one.** This is a security weakness that 6.0.0 has.
`withClient` rebuilt the transaction adapter from a spread of the caller's config, so a config built from a class or
`Object.create(defaults)` fell back to dialect `pg` and `json: 'native'` inside `withTransaction`, and on an unmigrated
MySQL table `ALICE` read `alice`'s grants. A misspelt `dialect` or `json` fell back the same way with no error. The
constructor now reads each option by name and throws `IAM_ENGINE_INVALID_CONFIG` for an unknown option, a missing `db`,
`tables` or `ops`, and a `dialect` or `json` it does not speak. An app must remove any other key from the config.

**Prisma checks every value a MySQL varchar(191) column would cut.** This is a security weakness that 6.0.0 has. Only the
import's row check counted, so a longer subject id, role id, scope or actor on a grant, a scope move, a save or a bag was
cut by the database, which could fold two grants into one or move a ban to a shorter scope. Each is now refused with
`IAM_ENGINE_PARAM_INVALID`, reason `too-long`, counted in characters as MySQL counts them, so an id of 191 astral
characters fits where it was refused. Nothing to change.

**A Prisma scope move onto a held scope keeps the target grant.** This is a security weakness that 6.0.0 has. The move
deleted the target row and then updated the source, so a crash or a check between the two found the grant at neither
scope, and a revoke of the source between them took the subject's last grant. The move now deletes the source and keeps
the target. Nothing to change.

**Prisma refuses a grant or a bag the column keeps under another id.** This is a security weakness that 6.0.0 does not
have. A Postgres `uuid` subject column stores a capitalised id in lower case, so a ban given to such an id was stored,
reported done and never read. The row is now deleted again and the write refused with `IAM_ENGINE_PARAM_INVALID`, reason
`collides`. A `uuid` column must be given lower-case ids.

**Prisma grant batches no longer leave rows the engine was told were not written.** This is a weakness that 6.0.0 does not
have. A batch whose role was deleted right after it committed was refused with `IAM_ROLE_NOT_FOUND` but kept its other rows,
with no event for them; those rows are now taken away too. Where `$transaction` refuses an interactive transaction, as
Neon's HTTP adapter and the old Data Proxy do, every batch threw; it is now written row by row, and a refused row takes
back the rows the call wrote before it, so the batch is atomic only where interactive transactions run. Inside a
transaction of the app's own, a grant another connection committed meanwhile now throws an error that asks for the
transaction to run again, where MySQL threw a misleading `collides` and Postgres raw text. An app must retry its
transaction on that error.

**A Drizzle grant key over what a Postgres index holds is refused before the write.** This is a weakness that 6.0.0 does not
have. Each part passed its column's check, and Postgres refused the key they make together, or a long subject id alone, with a
raw 54000. A grant, a scope move and a bag now refuse it with `IAM_ENGINE_PARAM_INVALID`, reason `too-long`, and a 54000
at a grant write gets the same code. Nothing to change.

**Drizzle's `deleteRole` finishes across a role saved and saved back.** This is a weakness that 6.0.0 has. A `saveRole`
that changed a role just before the rewrite's write and back just after looked like a row that cannot compare, so the
call gave up and left that role's edge to the deleted role. The rewrite now compares `updatedAt` too and writes such a row
again. Nothing to change.

**MySQL tables fill `created_at` and `updated_at` in UTC.** This is a weakness that 6.0.0 has. The `CURRENT_TIMESTAMP(3)`
default wrote the session's local time, while drizzle writes and reads UTC, so on a host not on UTC a grant's
`created_at` was off by the zone. Both default to `UTC_TIMESTAMP(3)` now. An app on MySQL must generate a migration,
which sets the new default on existing tables.

**The Prisma adapter's example writes through the engine.** It called a `createRole` that does not exist and wrote past
the engine's caches; it now saves the role with `engine.withTransaction(tx).admin.saveRole`.
