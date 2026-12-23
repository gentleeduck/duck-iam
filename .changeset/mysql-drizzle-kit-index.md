---
'@gentleduck/iam': patch
---

**`drizzle-kit generate` now writes a first MySQL migration that MySQL takes.** With drizzle-kit 0.31, the unique index
of the MySQL schema on `iam_assignments` came out with its `coalesce(scope, '')` quoted as column names. MySQL refused
that migration with ERROR 1064, and `drizzle-kit migrate` stopped without a message and made no tables. So the Drizzle
quick start gave a MySQL user no tables. This happened in 6.0.0 too. The schema now declares the expression so that
drizzle-kit writes it right, and the index is the same. If you fixed that line by hand on 6.0.0, there is nothing to
do: a migration generated over your 6.0.0 snapshot leaves the index alone. drizzle-kit still writes the line wrong in
a migration that adds this index to a table that already exists, so write such a line by hand, as the Drizzle page
shows. Use `drizzle-kit generate` and `drizzle-kit migrate` on MySQL, not `drizzle-kit push`: push makes the tables in
an empty database, but once the index exists, every push stops with `Expected string, received null`, since
drizzle-kit 0.31 cannot read the expression back. 6.0.0 had the same problem, and there push made no tables at all.
