---
'@gentleduck/iam': patch
---

**A Postgres grant window reads as the instant it holds, whatever the DateStyle.** This is a security weakness that
6.0.0 has. The Drizzle pg schema handed the `timestamptz` text node-postgres and postgres.js return to `new Date`.
Under `DateStyle` German, or SQL with DMY, that swapped the day and the month, it read `CST` in a China or Taiwan zone
as US Central, and it read a year from 1 to 99 as another year. A grant that had ended read as live. The schema now
reads each field by hand. ISO text reads in every zone, and German and Postgres text when the zone is UTC, GMT or an
offset. SQL text, which prints two days the same way, and any other zone abbreviation throw
`IAM_DRIZZLE_TIMESTAMP_UNREADABLE`, so the read fails and the check is denied. If your database or role sets another
`DateStyle`, set it to ISO, or every check of a grant with a window is denied. On bun-sql, which hands over a `Date`
and the infinities as numbers, a grant that never ends no longer reads as ended.

**An ending Drizzle grant is no longer cached past its end.** This is a security weakness that 6.0.0 has.
`getSubjectRoles`, `getSubjectScopedRoles` and `getSubjectGrantBoundary` read the clock after their query, so a grant
that ended while the rows came back was cached for a full `cacheTTL`. They now read the clock first. An adapter of
your own should do the same.

**A Drizzle re-assign that asks for another window or other attributes is refused.** This is a security weakness
that 6.0.0 has. `assignRole` and `assignRoleMany` skipped the insert when the grant was held, dropped the new
`startsAt`, `expiresAt` and `attributes`, and reported success. A grant cut short kept granting. Now such a call
throws `IAM_ASSIGN_GRANT_HELD` with the fields in `meta.fields` and writes nothing. An exact repeat is still a no-op.
To change a window, revoke the grant and assign it again, in one transaction where the driver holds one. Each call
costs one more read, after the insert.

**A grant under another spelling of a stored subject is refused.** On a MySQL table not yet migrated to exact ids, or
a Prisma column that folds case such as `citext`, a grant to `ALICE` while the rows of `alice` were stored landed
under `ALICE`, which no read for `alice` takes. A ban granted that way did nothing, and the call reported success.
`assignRole` on Prisma, and `assignRole` and `assignRoleMany` on Drizzle with MySQL, now throw
`IAM_ENGINE_PARAM_INVALID` with `reason: 'collides'` before they write. A Drizzle batch that grants to `alice` and
`ALICE` together is refused too: it reads the subject column's collation from `information_schema` once, and asks
the database to compare the batch's ids. On Prisma the engine wrote a batch row by row, so the rows before a refused one stayed. Prisma now has `assignRoleMany`, which `assignRoles` uses: it checks every row before its first write, writes the batch in one `$transaction`, and reads each subject again there, after the rows before it, so a batch to `alice` and `ALICE` is refused and writes nothing. `assignRoles` on Prisma now reports `changed` for each row. Prisma ends an interactive transaction after 5 seconds by default, so split a batch that takes longer. `mysql-exact-ids` says grants of another spelling are skipped on read; they
are now refused on write as well. Each grant costs two more reads, of the subject's grants and of its attributes. The upgrade queries on the
Drizzle and Prisma pages now also find a user whose only grant is a ban under another spelling.

**A MySQL connection whose character set is not utf8mb4 is refused.** This is a security weakness that 6.0.0 has.
mysql2 sends text in the connection's character set and reads JSON as UTF-8. With `charset: 'latin1'` a grant landed
under another id, and a non-ASCII deny condition stopped applying. The Drizzle adapter now reads the three character
set variables before its first statement, once per adapter and once per transaction client, and refuses every call
with `IAM_DRIZZLE_CHARSET_UNSUPPORTED` unless all three are utf8mb4. Leave mysql2's `charset` unset, or set it to
utf8mb4.

**An import checks every row against the store before its first write.** This is a security weakness that 6.0.0 has.
A role whose description was not text, a MySQL name or actor over 191 characters, a Postgres id or role scope over
the index key limit, or JSON nested deeper than MySQL keeps, failed at its own write, after the rows before it had
landed. In replace mode that could leave a stored deny deleted. Adapters gain an optional `assertWritableRow`, which
the import awaits for every row with its actor, and it now awaits an async `assertWritableId` too. Drizzle and Prisma
implement both. A Postgres `text` id is no longer quite free of a length limit: an id or scope over 2,692 bytes of
UTF-8 is refused. A refused row is named by its place, such as `policies[37].name`, so `IAM_ENGINE_PARAM_INVALID`
names `roles[3].id` where it named `id`. Every save refuses a role or policy `description` that is not text.

**An import refuses ids the store keeps as one before it writes.** A save on Drizzle with MySQL, and on Prisma, refuses an
id while another spelling of it is stored. So an import that brought `p1` and `P1`, or `EDITOR` where `editor` was
stored, stopped at that save with the rows before it written, and in replace mode after its first deletes. Adapters
gain an optional `idsKeptAsOne`, which the import asks before its first write, and it refuses with
`IAM_ENGINE_PARAM_INVALID`, `reason: 'collides'`, `name` the row and `with` the other row's place or `'stored'`. Drizzle
on MySQL asks the database for both cases, under the column's collation, in two statements a kind. Prisma asks only
for a stored row, one `findUnique` an id, so two ids of one snapshot that fold together still stop the import at the
second save; run such an import in `withTransaction`. Drizzle on Postgres and SQLite, and the other adapters, compare
ids exactly and do not ask. In replace mode a stored row of another spelling is refused even when the import would
delete it first: delete it, then import.

**A batch grant with an unknown role writes nothing.** This is a security weakness that 6.0.0 has. On every adapter
but Drizzle the engine writes `assignRoles` row by row, so a row whose role was not stored threw after the rows
before it had landed. The engine now asks `getRole` once per role of the batch and refuses with `IAM_ROLE_NOT_FOUND`
before it writes. Where the adapter stores no grant windows, a window is refused before any row too.

**A replace import keeps the snapshot's policy order where order decides.** Under `policyCombine: 'first-applicable'`
a save over a stored policy kept its place, so a promotion into a store that held the same policies in another order
allowed what the snapshot denies. Such an import now deletes each policy that stands out of place and saves it again,
which puts it in its place. Between the two the policy is missing, and the policies after it and the roles decide
what it denied. So the move runs only in `withTransaction`; outside one the import throws
`IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION` before any write, naming the first policy it would move. An import that
keeps the stored order runs as before. A new option, `keepOrder: true`, asks for the snapshot's order under any
combine, and refuses outside a transaction a snapshot the safe write order cannot keep, such as a new allow listed
before a new deny. The memory, file, Redis and HTTP adapters have no transaction, so there import into an empty store.

**A JSON number the store would keep as another is refused.** This is a security weakness that 6.0.0 has. MySQL's
JSON columns and Prisma's query engine keep some numbers with 16 or 17 significant digits as a neighbour, so a stored
deny could compare against another number. A save, a grant's `attributes` and `setSubjectAttributes` on Drizzle with
MySQL, and the same on every Prisma provider, now refuse a number with more than 15 significant digits, or one that
needs a power of ten past 10^22 either way, unless it is a whole number below 2^63. `setSubjectAttributes` checks the
bag it writes back too, naming the stored key to correct. Store such a value as a whole number in a smaller unit, such
as a score in basis points, or round it toward the side every deny on it still covers: rounded to the nearest 15
digits, 0.9999999999999999 is 1, which gets past a deny on `score lt 1`. A value such as 1.5e-30 stays refused however
it is rounded. Stored rows still read.

**A row bun:sqlite wrote with half a surrogate pair can be revoked and deleted.** This is a security weakness that
6.0.0 has. bun:sqlite wrote such a half as three bytes that are not UTF-8, which every SQLite driver reads back as
three U+FFFD, so a revoke or a delete by the id the store lists matched nothing and reported success. On SQLite,
`revokeRole`, `revokeRoles`, `deleteRole`, `deletePolicy` and a scope move by that id, or by the half itself, now reach the row, and
`deleteRole` takes the `inherits` edges that name it. Where one id reaches two stored rows, the call is refused with
`IAM_ENGINE_PARAM_INVALID` and `reason: 'collides'` before it writes. Such an id costs one more read. `revokeRoles`
now reports `changed: true` for a grant it removed that the store kept as U+FFFD, so an audit log no longer misses it.
The Drizzle page's SQLite query now finds those rows. On Prisma 6 a revoke, a delete or a move by half a pair throws
before the database sees it; use the U+FFFD form there.

**Docs.** The `withTransaction` examples now say that better-sqlite3 and `bun:sqlite` cannot hold an async
transaction: `bun:sqlite` commits each write at once, and better-sqlite3 throws and runs the writes outside it. The
MySQL upgrade notes say a revoke of a role a deny targets gives access, and rewrite ids of another spelling with a SQL
`UPDATE`, not through `engine.admin`, which could remove the only ban. They also say to stop every 6.0.0 process that
writes to the store before the checks run, since it can write such a row again. The Prisma method table says a
`P2002` counts as success only when the exact grant is stored.

**Check after you upgrade.** On Postgres, check that `DateStyle` is ISO. On MySQL, check that mysql2's `charset` is
unset or utf8mb4. Look for numbers with more than 15 significant digits in your policies and attributes on MySQL and
Prisma, and for a call that sets `assignRole` options on a grant already held. If you import under first-applicable
into a store that may hold the policies in another order, run the import in `withTransaction`.
