---
'@gentleduck/iam': patch
---

**A role saved while `deleteRole` runs on Prisma is no longer written back as it was before.** This is a weakness of
6.0.0. `deleteRole` read every role once, then upserted each role that inherited the deleted one whole, as it had read
it. A `saveRole` that landed meanwhile on such a role was undone in every field. A permission or an inherit it took
away came back, and so did a scope or a condition it took off, so the role's holders got the wider grant back. A role
another admin deleted meanwhile was stored again, with its permissions. The
adapter now writes `inherits` alone, with `accessRole.updateMany`, and only where the row still holds the `inherits` it
read. `updateMany` creates no row, so a role deleted meanwhile stays deleted. A row that changed is read again and
written from what it holds now, five times at most. Then `deleteRole` warns through `console.warn`, as
`[@gentleduck/iam:prisma] unfinished sweep "roles:<id>": <message>`, and rejects. The role and its grants are gone by
then, so call `deleteRole` again to take away the edges that are left.

**How Prisma compares `inherits` depends on the database.** Postgres compares the shipped `String[]` column as arrays,
in order. MySQL compares a `Json` column as a set, so a save meanwhile that only reorders the parents, or names one
twice, is written over, with the same parents. SQLite compares a `Json` column as the text it holds, so a row another
writer stored with other spacing never equals what was read from it. There the adapter compares the row's `updatedAt`
instead. That misses any write that leaves `updatedAt` as it was: a second save within the same millisecond, or a
write in SQL that does not set it. Such a write made meanwhile is undone, with no warning. So on SQLite, after a
`deleteRole` that ran while something else wrote roles, read the roles that inherited the deleted one again, and save
again what is missing. A SQLite table without `updatedAt` cannot be compared that way: `deleteRole` warns and rejects.
Save that role again through the adapter, then call `deleteRole` again.

**A Prisma client of your own needs `accessRole.updateMany`.** `IamPrisma.ILike` gains it as an optional method, so a
client of your own without it still type-checks. Every Prisma client has it. Without it `deleteRole` cannot take the
deleted role out of the roles that inherit it, so it rejects before it deletes the role or its grants, where 6.0.0
upserted those roles. Add `updateMany` to such a client.

**An inherit taken away while `deleteRole` runs on Drizzle no longer comes back.** This is a weakness of 6.0.0.
`deleteRole` read every role once, then set the `inherits` of each role that inherited the deleted one over whatever
the row held by then. An inherit that a `saveRole` took away meanwhile came back, and with it the permissions of that
parent for the role's holders. The rewrite now reads the text each `inherits` column holds with the row, and the
`UPDATE` holds only where the column still holds that text, exactly. That covers every form the adapter reads: a JSON
array, a JSON string holding the list, which `json: 'string'` stores in a `jsonb` or `json` column, and a text column
of your own. The row is read again after each write, and a row that changed is written from what it holds now, five
times at most. Then `deleteRole` reports it through `onPolicyError`, with `rowId: "roles:<id>"`, and rejects, so call
it again. A row read again unchanged after a write that missed it cannot be compared, as with a SQLite text holding a
byte that is not UTF-8. `deleteRole` reports that row at once and rejects: save that role again, then call `deleteRole`
again. A permission saved meanwhile was already kept on 6.0.0, and a role deleted meanwhile already stayed deleted,
since Drizzle wrote `inherits` alone.

**A role row that cannot be read or written no longer stops the rewrite on Prisma and Drizzle.** This is a weakness of
6.0.0. The rewrite stopped at the first role row it could not read or write, and rejected. The roles after that row
kept their edge to the deleted id, so a role saved again under the id reached their holders. The rewrite now goes on
with the other roles, and rejects with the first error once they are written. A row it cannot read is reported, and
`deleteRole` rejects with `IAM_UNREADABLE_ROLE`. Fix or delete that row, then call `deleteRole` again, since the row
may inherit the deleted role too.

**Check after the upgrade.** If anything could write roles while a `deleteRole` ran on 6.0.0, check the roles that
inherited the role it deleted. On Prisma, a save made meanwhile to such a role may be undone in every field, back to
what `deleteRole` read: the permissions with their scopes and conditions, the role's scope, its inherits, name and
metadata. So a save that scoped the role or a permission, or made a permission owner-only, was rolled back, and the
wider grant holds again. A role deleted meanwhile may be back too: delete it again. On Drizzle, look for an inherit
taken away meanwhile that is back.

On either adapter, a 6.0.0 `deleteRole` that rejected partway, for any reason, left the edge on the roles after the
row where it stopped. To find such edges, fix or delete any role row the adapter cannot read, since `listRoles` throws
on one. Then run `validateRoles(await adapter.listRoles())` from `@gentleduck/iam/core/validate` and look for issues
with code `DANGLING_INHERIT`, or run the query below for your database. Call `deleteRole` with the missing id to take
those edges away. If a role has been created under that id since, the edges no longer dangle, so neither check shows
them, and `deleteRole` would delete the new role. Look at each role that inherits that id instead, and save the ones
that should not inherit the new role without it.

```sql
-- Postgres, Drizzle (jsonb)
SELECT r.id, x AS missing FROM iam_roles r
  CROSS JOIN LATERAL jsonb_array_elements_text(
    CASE jsonb_typeof(r.inherits) WHEN 'string' THEN (r.inherits #>> '{}')::jsonb ELSE r.inherits END) AS x
  WHERE NOT EXISTS (SELECT 1 FROM iam_roles p WHERE p.id = x) ORDER BY 1, 2;
-- Postgres, Prisma (String[])
SELECT r.id, x AS missing FROM iam_roles r CROSS JOIN LATERAL unnest(r.inherits) AS x
  WHERE NOT EXISTS (SELECT 1 FROM iam_roles p WHERE p.id = x) ORDER BY 1, 2;
-- MySQL, Drizzle or Prisma
SELECT r.id, j.x AS missing FROM iam_roles r,
  JSON_TABLE(IF(JSON_TYPE(r.inherits) = 'STRING', CAST(JSON_UNQUOTE(r.inherits) AS JSON), r.inherits),
    '$[*]' COLUMNS (x varchar(191) PATH '$')) j
  WHERE NOT EXISTS (SELECT 1 FROM iam_roles p WHERE CAST(p.id AS BINARY) = CAST(j.x AS BINARY)) ORDER BY 1, 2;
-- SQLite, Drizzle or Prisma
SELECT r.id, j.value AS missing FROM iam_roles r,
  json_each(CASE json_type(r.inherits) WHEN 'text' THEN json_extract(r.inherits, '$') ELSE r.inherits END) j
  WHERE NOT EXISTS (SELECT 1 FROM iam_roles p WHERE p.id = j.value) ORDER BY 1, 2;
```
