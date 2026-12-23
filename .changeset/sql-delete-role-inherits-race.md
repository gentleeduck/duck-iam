---
'@gentleduck/iam': patch
---

**A role saved while `deleteRole` runs on Prisma is no longer written back as it was before.** This is a weakness of
6.0.0. `deleteRole` read every role once, then upserted each role that inherited the deleted one whole, as it had read
it. A `saveRole` that landed meanwhile on such a role was undone, a permission or an inherit it took away included, so
the role's holders got them back. A role another admin deleted meanwhile was stored again, with its permissions. The
adapter now writes `inherits` alone, with `accessRole.updateMany`, and only where the row still holds the `inherits` it
read. `updateMany` creates no row, so a role deleted meanwhile stays deleted. A row that changed is read again and
written from what it holds now, five times at most. Then `deleteRole` warns through `console.warn`, as
`[@gentleduck/iam:prisma] unfinished sweep "roles:<id>": <message>`, and rejects. The role and its grants are gone by
then, so call `deleteRole` again to take away the edges that are left.

**How Prisma compares `inherits` depends on the database.** Postgres compares the shipped `String[]` column as arrays,
in order. MySQL compares a `Json` column as a set, so a save meanwhile that only reorders the parents, or names one
twice, is written over, with the same parents. SQLite compares a `Json` column as the text it holds, so a row another
writer stored with other spacing never equals what was read from it. There the adapter compares the row's `updatedAt`
instead, which misses a second save within the same millisecond. A SQLite table without `updatedAt` cannot be compared
that way: `deleteRole` warns and rejects. Save that role again through the adapter, then call `deleteRole` again.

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

**A role row that cannot be read no longer stops the rewrite on Prisma and Drizzle.** This is a weakness of 6.0.0. The
rewrite stopped at the first role row it could not read and rejected with `IAM_UNREADABLE_ROLE`. The roles after that
row kept their edge to the deleted id, so a role saved again under the id reached their holders. The rewrite now
reports that row, goes on with the other roles, and rejects with `IAM_UNREADABLE_ROLE` once they are written. Fix or
delete that row, then call `deleteRole` again, since the row may inherit the deleted role too.

**Check after the upgrade.** If admins could change roles at the same time on 6.0.0, check the roles that inherited a
role deleted then. On Prisma and Drizzle, look for an inherit an admin took away that is back. On Prisma, also look for
a permission taken away that is back, and for a role deleted at the same time that is back, and delete it again. If a
`deleteRole` rejected with `IAM_UNREADABLE_ROLE` on either adapter, fix or delete the row it named, then call
`deleteRole` again: it takes away the edges that 6.0.0 left on the roles after that row.
