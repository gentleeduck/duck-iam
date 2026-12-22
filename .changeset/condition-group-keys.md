---
'@gentleduck/iam': patch
---

**A condition group with two keys is refused.** The engine read the first of `all`, `any` and `none` in a group and
passed over the rest. Written as one group, "owners may edit, except drafts" is `{ all: [isOwner], none: [isDraft] }`,
and owners could edit their drafts, because the `none` never ran. No error was reported, in either mode, and `explain()`
gave the same wrong answer. The compiled table read such a group the same way, so `{ all: [], none: [x] }` became an
allow with no condition at all. The save path, `validatePolicy`, `validateRole` and the built-in database adapters
already refused these groups. So this affected rows that reached the engine without them: a memory adapter seed,
`loadPolicies` or `loadRoles`, a custom adapter, or a row written around the library.

Now three shapes throw `IAM_CONDITION_GROUP_INVALID`, the shapes the validators refuse. A group with more than one of
`all`, `any` and `none` has `reason: 'several-keys'`. A group with another key beside its one, such as a typo like
`nnone`, has `reason: 'unknown-keys'`. A condition that also carries one of the three has `reason: 'leaf-and-group'`.
The interpreter, the compiled table, `explain()` and the `iamEvaluate` functions all refuse them. A rule that holds one
is refused like any other rule the engine cannot read: its policy denies when it has a deny rule, and otherwise votes
its default effect. A role permission that holds one grants nothing, and `onPolicyError` reports it.

**Check before you upgrade.** A policy or role that relied on the first key winning in silence is now refused, and must
be rewritten with nested groups, such as `{ all: [isOwner, { none: [isDraft] }] }`. To find such rows, run
`engine.preload({ validator: true })`, or `validatePolicy` and `validateRole` over your store. The type of a group now
rules out a second key as well, so TypeScript flags a group written with two keys when it compiles. Code that narrows a
group with `'all' in group` must test `group.all !== undefined` instead, because `in` no longer narrows it to the list.

**A deeply nested role no longer denies every check in development.** Development mode builds a policy from your roles
and freezes it. The freeze recursed without a bound, so a role nested about 2,500 groups deep, from an adapter that does
not validate on read, overflowed the stack. Every check, for every person, then denied. The freeze now stops at the depth
the evaluator reads, so such a role fails its own grant and nothing else, as it already did in production.

**A refused `matches` pattern costs the guard once.** The engine kept only the patterns it accepted, so a refused one went
through the whole guard again on every check that met it. The slowest take the guard tens of milliseconds each time.
Refused patterns are now kept beside the regex cache, up to 256 of them, and each engine keeps its own.
`iamClearRegexCache()` clears the process-wide ones along with the cache.
