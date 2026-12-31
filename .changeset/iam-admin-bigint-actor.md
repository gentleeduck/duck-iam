---
'@gentleduck/iam': patch
---

**An admin router takes an actor whose id is a BigInt.** A bigint column reads as a BigInt in Prisma and in Drizzle's
bigint mode, so an `authorize` that answered the user row, such as `{ id: 42n }`, got 401: the actor's id was read only
as a string or a finite number. A BigInt now names the caller as its text, as a number does, and `0n` is refused as `0`
is.
