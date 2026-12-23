---
'@gentleduck/iam': patch
---

**On MySQL, ids that differ only in case or accents no longer share grants.** The Drizzle schema left every id and scope
column on MySQL's default collation, `utf8mb4_0900_ai_ci`, which ignores case and accents. So `ALICE` held the roles
and read the attributes of `alice`, and so did a spelling with an accented letter. On a database whose default is
`utf8mb4_unicode_ci` or `utf8mb4_general_ci`, as many made before MySQL 8 are, so did `alice ` with a trailing space.
`revokeRole('DAVE', ...)` removed the grant of `dave`, and saving a role as `ADMIN` overwrote `admin`. This affects
apps that keep their grants in MySQL, when two subjects, roles or policies can have ids that differ only that way, such
as ids a user picks. The Drizzle adapter on Postgres and SQLite is not affected. Their shipped `text` columns compare
exactly, and a table of your own there, such as one with a `citext` or an integer id column, keeps comparing ids as its
columns do, for reads and writes alike.

The eight id and scope columns now use `utf8mb4_0900_bin`, so `alice`, `ALICE` and `alice ` with a trailing space are
three different ids. That collation needs MySQL 8.0.17 or later. On MySQL the adapter also checks every row it reads
and keeps only the id it asked for, so a database that is not migrated yet stops sharing grants across spellings as
soon as you upgrade. Where the row of another spelling cannot safely read as no row, the adapter refuses with
`IAM_ENGINE_PARAM_INVALID` and `reason: 'collides'`. Reading attributes stored only under another spelling of the
subject throws, so every check for that subject is denied. Saving a role, a policy or attributes, and deleting a role
or a policy, throw while another spelling of the id is stored.
On Prisma and Drizzle, half of a surrogate pair is not another spelling: the database keeps it as U+FFFD, so a delete
or a scope move by either form reaches that row. Redis has no scope move of its own, and the engine's move compares
the scope as Redis gives it back, so there a move from such a scope moves nothing: move from the U+FFFD form instead.
Moving a grant to another scope throws while a grant of another spelling sits at either scope, and returns `false`
when only another spelling holds the grant. Revokes still reach every spelling, and a grant that collides with another
spelling is skipped, so migrate.

**Migrate MySQL, and look for colliding ids before you upgrade.** Run the three queries under "Upgrading MySQL to exact
ids" on the Drizzle adapter page. Rewrite the rows of one user or role stored under two spellings to the spelling your
app passes, or delete them. Leave the rows of two users whose ids collide until the migration, as that page says.
Rewriting them to one spelling would give one user the grants of the other. Check the spelling your app passes too. As
soon as you upgrade, a spelling other than the stored one reads no grants, and every check for it is denied while its
attributes are stored under the other spelling. After the migration those attributes stop applying, and a missing
`suspended` can widen access. Then `drizzle-kit generate` writes the `ALTER TABLE` lines. Put `SET FOREIGN_KEY_CHECKS`
around them and rebuild `uq_iam_assignments_subject_role_scope`, as that page shows. Without the `SET` lines
`drizzle-kit migrate` prints no error, exits with code 1 and leaves 2 of the 8 columns changed; add them and run it
again. Apply it, then check that every grant still has its role, as the last step on that page shows: with the checks
off, MySQL does not check the foreign key again, so a grant that names its role in another spelling points at no role
after the migration.

**Prisma on MySQL had the same problem.** Prisma creates MySQL tables in `utf8mb4_unicode_ci`, which ignores trailing
spaces as well, and Prisma cannot set a column's collation. The Prisma adapter now checks the ids of the rows it
reads, on every database, as the Drizzle adapter does on MySQL. Grants of another spelling are skipped, and reading
attributes, saving or deleting under another spelling of a stored id throws `IAM_ENGINE_PARAM_INVALID` with
`reason: 'collides'`. A scope move throws it too while a grant of another spelling sits at either scope, and returns
`false` when only another spelling holds the grant, of the subject, the role or the scope. 6.0.0 moved a grant stored
as `EDITOR`, or at `ORG-1`, when asked to move `editor` at `org-1`. Revokes still reach every spelling until the
columns change. The tables `schema.prisma` makes on Postgres and SQLite compare exactly, so nothing changes there. A
column of your own that does not, such as `citext`, or a `uuid` column given an id in capitals, now gets those
refusals. Use one that ignores case only if your app treats two spellings as one person: the lockout below can happen
there too, and only a column that compares exactly ends it. The Prisma adapter page gives the SQL for a new migration,
and the steps for tables that already hold rows: look for colliding ids before you upgrade, and once the migration is
applied, check that every grant still has its role.

**Until the migration runs, someone else can lock a user out.** On a MySQL table not yet migrated, with either adapter,
a subject that has no attributes of its own is denied every check while attributes are stored under an id that differs
from its own only in case or accents. On a table whose collation ignores trailing spaces, such as the ones Prisma makes
or a Drizzle table made under `utf8mb4_unicode_ci`, a trailing space is enough. That includes checks that only test
roles. Its own `setAttributes` throws the same refusal. In an app that lets people choose their ids, another user
can cause this: sign up as `ALICE`, and once the app stores attributes for that id, `alice` is locked out if she has
none stored. 6.0.0 read those attributes as hers, which is what this release fixes, and reading none could let her past
a deny that tests one, so the adapter refuses instead. The migration ends it. If people choose their ids in your app,
run it before the upgrade or in the same deploy. Deleting the other user's attributes is not a safe way around it: the
app may store them again, and until then a deny that tests them no longer applies to that user.

**Under 6.0.0, two users whose ids differ only in case or accents shared one bag of attributes.** On a table that
ignores trailing spaces, so did two ids that differ only in those. 6.0.0 read and wrote the two ids as one subject, so
the bag stored under one spelling may hold what your app set for the other user, such as a `suspended` an admin set.
After the migration it belongs only to the id it is stored under. If an admin suspended `alice` while the bag was
stored as `ALICE`, then after the migration `alice` is no longer suspended, and `ALICE` is. Right after the migration,
set the attributes of both users again from your app's own records, deny attributes such as `suspended` first, and
check their grants against those records too. Step 1 of "Upgrading MySQL to exact ids" on the Drizzle adapter page
says how to find such pairs.

**On MySQL, an id longer than 191 characters is refused instead of cut.** `assignRole` used `INSERT IGNORE`, which
stored the first 191 characters of a longer subject id or scope. The grant went to whoever holds that prefix, and
`revokeRole` with the same long id then removed nothing. Every Drizzle write now refuses an id, a scope or an actor
longer than its column before it writes anything, with `IAM_ENGINE_PARAM_INVALID` and `reason: 'too-long'`. The limit
comes from the column's type, so the Postgres and SQLite schemas, which use `text`, have none. The grant insert is now an
`ON DUPLICATE KEY UPDATE` that changes nothing, so a repeated grant is still a no-op and every other error throws. A
grant that a CHECK or the foreign key refuses, such as one for a subject id of only spaces, now throws where
`INSERT IGNORE` skipped it.

**Look for grants 6.0.0 already cut.** This lists the grants whose subject id or scope is exactly 191 characters, which
may be a longer one cut short:

```sql
SELECT id, subject_id, role_id, scope FROM iam_assignments
  WHERE CHAR_LENGTH(subject_id) = 191 OR CHAR_LENGTH(scope) = 191;
```

Review every row, and revoke the ones your app did not mean, with the id as stored. The Drizzle adapter page has the
same step under "Upgrading MySQL to exact ids".
