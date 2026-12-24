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
rules out a second key as well, so TypeScript flags a group written with two keys when it compiles. With
`exactOptionalPropertyTypes` off, which is TypeScript's default, code that narrows a group with `'all' in group` must
test `group.all !== undefined` instead, because `in` no longer narrows it to the list. Two shapes the engine refuses
still compile: a second key set to `undefined`, as in `{ all: [x], any: undefined }`, unless that option is on, and a
condition in a list that also carries `all`, `any` or `none`.

**An item in a list that is not an object is refused by its code.** `null`, `undefined`, a string or a number as an
item of `all`, `any` or `none`, such as `{ all: [null] }`, threw a bare `TypeError`. It granted nothing, but
`onPolicyError` got an error without a code. It now throws `IAM_CONDITION_GROUP_INVALID` with `reason: 'unknown-keys'`,
as a group that is not an object does, in the engine, `explain()` and the `iamEvaluate` functions. A hole in a list,
such as `{ none: [ , ] }`, was passed over, so `{ all: [ , ] }` and `{ none: [ , ] }` were true for every request, and
an allow written with one let everyone through. A hole is now refused the same way. Only code makes a hole, JSON never
does, and the validators already refused all of these, so this concerns the same rows as above.

**What the checks cost.** Reading every key of a group costs time when a policy is first indexed: about 10 to 12
microseconds more for a policy of 100 rules, each with `{ all: [] }`. `bun run bench evaluate` shows it as 30 against 18
microseconds. It is paid once each time a policy is loaded, not on a check. A check costs about what it did in 6.0.0,
and one that meets conditions allocates about 40 percent less.

**A deeply nested role no longer denies every check in development.** Development mode builds a policy from your roles
and freezes it. The freeze recursed without a bound, so a role nested about 2,500 groups deep, from an adapter that does
not validate on read, overflowed the stack. Every check, for every person, then denied. The freeze now stops at the depth
the evaluator reads, so such a role fails its own grant and nothing else, as it already did in production. A memory
adapter seed that deep is refused by its constructor instead.

**A refused `matches` pattern costs the guard once.** The engine kept only the patterns it accepted, so a refused one, from
a row that skipped the validator, went through the whole guard again on every check that met it. The slowest take the
guard tens of milliseconds each time. A pattern that does not compile is now refused before the guard runs, in
microseconds, and the slowest known are of that kind. A refused pattern is kept beside the regex cache, and each engine
keeps its own. Each cache keeps the first 256 refused patterns it meets and then takes no more, so one met after that is
still judged on every check that meets it. To find such rows, run `engine.preload({ validator: true })`, or
`validatePolicy` and `validateRole` over your store. `iamClearRegexCache()` clears the process-wide refusals along with
the cache.
