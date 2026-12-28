---
'@gentleduck/iam': patch
---

**An engine config built from a class or from `Object.create(defaults)` keeps every option.** This is a security
weakness that 6.0.0 has inside `withTransaction`. The engine copied its config with a spread, which keeps only own
enumerable keys, so a config class with getters, such as a Nest config service, or one that inherits its defaults lost
`scopeMode`, `scopeCombine`, `hooks`, `invalidator` and `cacheTTL`. Each default left in place could widen access:
`scopeCombine` fell back to `'union'`, which hands a subject every ancestor scope's roles, a `hooks` getter that added a
ban never ran, and with no invalidator a peer kept a revoked grant. In 6.0.0 the engine read its own fields by name,
but each transaction's engine was built from a spread of the config and lost the same options. Now the engine reads
each option once, by name, wherever the config holds it, own, a getter, or inherited, and never from
`Object.prototype`; every transaction's engine is built from that copy. Nothing to change.

**The engine refuses a config key it does not read.** This is a security weakness that 6.0.0 has. A misspelt key, such
as `scopecombine`, `cacheTtl` or `invalidatr`, a hook written at the top level instead of inside `hooks`, or an engine
option written on `createIam`'s input was ignored, and the default it left in place could allow: a misspelt
`scopeCombine` handed a subject every ancestor scope's roles, and with `cacheTtl: 0` a grant revoked in the store by
another process stayed cached for 60 s.
TypeScript catches such a key only in an object literal written at the call. Now `new IamEngine`,
`access.createEngine` and `createIam` throw `IAM_ENGINE_INVALID_CONFIG` with the key as `field` and the option it was
most likely meant as in a new `nearest` field, and `null` for `scopeMode` or `scopeCombine` is refused rather than
read as the default. If your config is a class, a field or getter on it that is no engine option, such as an injected
service kept as a field, is refused too: make it a `#private` field, or pass the engine a plain object of options. A
config spread from a wider object must leave the other keys out, and `createIam` takes only `actions`, `resources`,
`scopes`, `roles` and `context`.

**A misspelt hook, or a hook that is not a function, is refused.** This is a security weakness that 6.0.0 has.
`hooks: { beforeEvaluat }` was accepted and never called, so a deny the hook was meant to feed never fired, and a hook
that is no function failed only when it was called. Now the constructor refuses a hook name the engine does not
call, naming the nearest one, and a hook that is neither a function nor `undefined`, with `IAM_ENGINE_INVALID_CONFIG`
and `field: 'hooks.<name>'`. If your hooks object is a class, every method on it is taken as a hook: move a helper
method off it.

**A list with a hole gets one answer on every path.** A list built by index with a slot never filled, such as
`labels[1] = 'public'`, was read as a list by `can()`, which skipped the hole and allowed, while `explain()`, and the
same engine once it had a `beforeEvaluate` hook, denied. 6.0.0 read such a list as a list on every path. Now no path
does: a hole holds no value, so a condition on the attribute fails as it does on any value of no attribute type. Build
attribute lists without holes.

**The drizzle-orm peer range starts at 0.30.5.** The three shipped Drizzle schemas call `$onUpdate`, which first ships
in drizzle-orm 0.30.5, so on 0.30.0 to 0.30.4, which the range admitted, importing a schema throws and the app never
starts. 6.0.0 has the same range. If you are on one of those releases, upgrade drizzle-orm.

**The fail-open warning is reported once per process.** Under `allowFailOpen`, every `withTransaction` built an engine
that printed the warning again, which 6.0.0 did too, and buried other warnings. It is now printed once, by the first
engine configured with `defaultEffect: 'allow'`, as the development-mode warning is. A log alert that counted those
warnings now sees one.

**The type docs say what the code does.** The `'and'` row of `PolicyCombine` said every policy must allow. A policy
with no rule for the pair does not vote, the roles' policy included, so where no role grants a pair a policy's allow
decides alone, and deleting a role or its last grant of such a pair grants it to every subject the policy matches; the
hover now says so. The permission map type now says a missing key was not checked, so read a key with `=== true` or a
client's `can()`, never `!== false` or `in`. `before` and `after` take a finite number or date text, not any ISO-8601
string, and a rule's `priority` is required.
