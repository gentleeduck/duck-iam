---
'@gentleduck/iam': minor
---

**A Prisma grant that races another connection inside your transaction throws `IAM_ASSIGN_GRANT_RACED`.** This is a
weakness that 6.0.0 has. When another connection committed the same grant while a transaction of yours ran, the create
failed on the unique key and the adapter read again to see whether the grant was there. On MySQL that read sees only
the transaction's snapshot, so the call threw a misleading `IAM_ENGINE_PARAM_INVALID` with `reason: 'collides'`, and on
Postgres it failed with a raw "current transaction is aborted". It now throws the new code `IAM_ASSIGN_GRANT_RACED`
(status 409, `meta: { adapter: 'prisma' }`) with Prisma's `P2002` as `cause`, and writes nothing. An app that runs
`assignRole` inside `engine.withTransaction` should catch the code and run the transaction again.
