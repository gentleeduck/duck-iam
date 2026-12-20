---
'@gentleduck/iam': patch
---

**Under NestJS 12, a refusal answers with its own status again.** Nest 12 reads more from a thrown error than Nest 11
did, and ours did not have it. A request without a user, a refused admin call, a failed CSRF check and a malformed
document were all answered with a 500 instead of 401, 401, 403 and 400. They were refused all the same. If you build the
error yourself in `onUnauthorized`, `onForbidden` or `onError`, return an `HttpException`, or set `status`, `statusCode`
and a boolean `expose` on it.

**A failed admin read in NestJS goes through `onError`.** `listPolicies` and `listRoles` let the engine's error out as it
was thrown. They now answer a fixed 500 with the original as `cause`, as the mutations do and as the other three adapters
do.

**The audit trail calls an `IamError` an `IamError`.** `event.error` said `KitErrorImpl`, an internal class name.

**`createIamVueAccess` takes Vue's own functions in TypeScript.** It asked for `computed` and `h` without using them, and
its type for `h` did not fit Vue's, so the call the docs show did not compile. Both are optional now. `ref`, `inject`,
`provide` and `defineComponent` are enough.

**The server helpers take an engine in development mode in TypeScript.** Nearly all of them asked for one in production
mode, so with `mode: 'development'` a call like `iamGuard(engine, 'read', 'post')` did not compile without a cast. It
worked at runtime.

**A generated `PrismaClient` fits `IamPrismaAdapter` in TypeScript.** It did not, on Prisma 6 or 7, so
`new IamPrismaAdapter(prisma)` needed a cast. `IamPrisma.IRoleRow.inherits` is `unknown` now instead of `string[] | null`,
because a database without arrays keeps it as JSON.

**A role you revoke stays revoked while Redis is migrated.** With `migrateLegacyAssignments: true`, a role revoked
between the adapter's read and its migration script was written back. The script now rewrites only what is still there.

**A production bundle blocks the devtools.** A bundler writes `NODE_ENV` into the code, and the guard did not see it
there. So in a browser, an engine with `mode: 'development'` showed the devtools in production too. They now render
nothing in a production bundle, whatever the engine's mode, as the docs say.

**A broken `onPolicyError` is logged once.** When the hook itself throws, the engine logged that on every check. Now it
does so once per hook.

**Four messages say what happens.** If a log alert looks for the old words, change it.

- A condition on a path that can never resolve: the warning said the rule never fires. With `neq`, `nin`,
  `not_contains` or `not_exists` the condition always holds, so an allow grants everybody.
- A target role that nothing defines: the warning said the policy applies to nobody, also when it targets other roles.
- `UNREACHABLE_TARGET` said the policy denies such a request. It only never allows it.
- Drizzle without `ops.isNull`: the warning said a move falls back to revoke and assign. Nothing is moved without it.
