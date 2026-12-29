---
'@gentleduck/iam': patch
---

**A deny on a field of an attribute bag holds whatever kind of object the bag is.** This is a security weakness that
6.0.0 has. A bag (`environment`, resource attributes, or subject attributes an adapter answered) that was a Map from
another realm, or a Boolean, Date, URLSearchParams or typed-array object, was read as holding no keys, so a deny on one
of its fields was skipped. `targets` given as an object with no own keys, such as a Map, a class with getters or a
list, passed as readable, so the policy could apply to every request. The public evaluators now refuse such a bag, and
such `targets` make the policy Indeterminate, which denies. A plain object from another realm, as `structuredClone`
makes, is still read. Pass plain objects.

**The fast path builds the rule index again for the same rules under another policy id.** This is a weakness 6.0.0
does not have. The index was cached on the rules list alone, and whether a role grant whose condition throws is skipped
depends on the policy id, so the fast path threw where the interpreter skipped the grant. Nothing to change.

**`iamEvaluate` and `explainEvaluation` refuse an unknown `combine`, and every public evaluator refuses an error hook
that is not a function.** This is a security weakness that 6.0.0 has. A `combine` of `null` or a misspelt one was
taken, though the engine refuses it, and a hook such as a string turned the deny of a policy that threw into a
`TypeError`. Both now throw `IAM_ENGINE_INVALID_CONFIG`; a hook of `null` or none is still taken. Pass `'and'`,
`'allow-overrides'` or `'first-applicable'`, and a function or nothing as a hook. The evaluators' JSDoc now says they
read `subject.roles` as given, so a ban held at a scope or on an inherited role counts only when you pass
`engine.getEffectiveRoles()`.

**A policy that holds a deny keeps its place under the reserved id `__rbac__`.** This is a security weakness that 6.0.0
has. Under `first-applicable`, `iamEvaluate` and `explainEvaluation` ran any policy under that id last, so an allow-all
ahead of a stored deny under it decided. Only the allow-only policy built from the roles goes last now. Nothing to
change.

**A request with no resource, or with a scope or resource id longer than 1,024 characters, is refused.** This is a
weakness that 6.0.0 has. A missing or `null` resource threw a bare `TypeError` inside the engine, and a long scope or id
cost seconds a check. The public evaluators and the engine's checks now throw `IAM_VALIDATION_FAILED` for such a
request. Keep scopes and resource ids to 1,024 characters.

**The interpreter and `explain()` time a decision where the runtime has no `performance` global.** This is a weakness
that 6.0.0 has. On Next 14.0.0 to 14.1.2 middleware they threw, so every check in development mode was denied. Nothing
to change.

**`explain()` traces a policy that does not apply as not applicable, and shows a held value as what it is.** This is a
weakness that 6.0.0 has. A roles policy with no rule for the pair was reported as `'deny'` ("No matching rules.
Defaulted to deny") while the request was allowed, and a field that held a Date, bigint, Decimal or nested record
showed `actual: null`, which reads as "the path does not resolve". Such a trace now carries `applicable: false` and the
reason `Policy "<id>" targets do not match. Not applicable.` or `Policy "<id>" has no rule for this action/resource.
Not applicable.`, and a leaf whose value has no plain form carries `actualKind`. `explainEvaluation` takes the engine's
caches as a seventh argument. An app that matches the old reason text must match the new one, or read `applicable`.

**The `When` builders refuse a wildcard, and an id or key that is not text.** This is a security weakness that 6.0.0
has. `w.scope('*')`, `w.scopes('*')`, `w.role('*')` and `w.resourceType('billing:*')` built conditions that compare
text, so a deny written with them never fired. So did `w.role(null)` and `w.roles(null)`, and `w.attr`, `w.resourceAttr`
and `w.env` wrote a key that is not text, or an empty one, into the path. Each now throws `IAM_BUILDER_ARGUMENT_INVALID`.
Name the scopes, roles and types, and leave a condition out where it should hold for all.

**A rule refuses a second `forScope()`, and a policy takes a rule builder from another copy of the package.** This is a
security weakness that 6.0.0 has. `.forScope('org-1').forScope('org-2')` kept only the second list, so a deny no longer
denied at org-1; a second call now throws `IAM_VALIDATION_FAILED`. Name every scope in one call. `policy.rule()` did not
know a builder from a second copy of the package, as a dual ESM and CommonJS install makes, and built the one it handed
out; it now builds the one the callback returns.

**The policy builder's examples allow what they are meant to.** This is in 6.0.0's JSDoc. An example denied every write
on every resource every day. Each example now pairs its deny with an allow, and the class says a policy of denies alone
allows nothing. `RoleBuilder.scope()` now says the permissions a role inherits keep their own scope.

**The `matches` patterns of a policy, and of every policy one check reads, share one budget.** This is a security
weakness that 6.0.0 has. Each pattern was held to the step limit alone, so one 2 KB stored policy cost about a second of
CPU on every check through its user agent, and the validator screened every pattern on every call, so one policy of
1,300 patterns cost a second a call. Now a policy or role holds at most 256 patterns (`POLICY_LIMITS.matchesPerPolicy`),
whose steps, with what compiling them costs, stay within the limit of one pattern together. A save, an import and
`build()` refuse one past either with `LIMIT_EXCEEDED`. A stored row past either is still read, and every evaluator, the
compiled table included, refuses such a policy alone where it applies, before any of its patterns runs: the deny it
holds, or the default effect. The patterns of every policy one check reads share the same budget, so a policy that
would take the check past it is refused the same way; the policy built from the roles is left out. A policy that holds
a literal pattern is no longer answered from a table cell; it is read in order with the other policies the table cannot
hold. Each distinct pattern is screened once and its verdict kept, so an adapter that parses its rows on every read no
longer screens them all again. A pattern that does not compile is now `ERR_REGEX_INVALID`, also when it holds a misread
modifier group, which is new since 6.0.0. An app with such a policy must drop patterns or write simpler ones; until then
the policy denies where it applies.

**`validatePolicy` warns for a `$` path inside an `in` or `nin` list.** This is a weakness that 6.0.0 has. Such an entry
is compared as the text it is, so a deny written as `in ['$subject.id']` never fired, and nothing said so. The warning,
`UNRESOLVABLE_VALUE`, points at `eq` or `isOwner()`. Nothing to change.

**`validateRoles` reports a value that is not a list.** This is a weakness that 6.0.0 has. It threw a bare `TypeError`;
it now returns `INVALID_TYPE`. Nothing to change.

**`validateRole` and the role builder refuse a role with a blank name.** This is a weakness that 6.0.0 has. Every save
refused it already, so the role was refused only once it was saved. They now report `MISSING_FIELD` at `name`. A stored
row without a name is still read. A role built without `.name()` is still named by its id. A config preloaded through
the validator must give each role a name.

**`validateRole` refuses a key a role or a permission does not have.** This is a security weakness that 6.0.0 has. A
permission with `effect: 'deny'`, a misspelt `conditions` or a misspelt `scope` was saved and granted, so a deny granted
and an owner-only or scoped grant became unconditional or global. A misspelt `scope` or `inherits` on the role did the
same. Such a row is now refused with `UNKNOWN_FIELD` on a save and on a read, so a store that holds one, in a file,
Redis or HTTP store or in a SQL store's permissions column, cannot be read after the upgrade, and every check is denied
until the row is fixed. Run `validateRole` over your stored roles before you upgrade, and drop or fix each key it names.

**The unreachable target check reads rule patterns, and its hints no longer widen access.** This is a security weakness
that 6.0.0 has. A target covered only by a rule pattern, such as `posts:comments` under a rule on `posts:*`, was refused
as `UNREACHABLE_TARGET`, and one such stored row made the store unreadable. The hint "Add a rule that allows it" made the
policy the only vote on a pair no role grants, which let everyone in, a subject with no roles included, and "Narrow the
target to validate it" lifted a change freeze on the pairs dropped. The check now covers a pair as the engine's matchers
do, and the hints say to add an allow only where a role grants the pair, and to validate a narrowed copy. Nothing to
change.

**`validatePolicy` with declared roles reports a condition on a role it does not declare.** This is a security weakness
that 6.0.0 has. A `subject.roles` `contains` or `in` condition, as `w.role('banned ')` writes, on a role nothing declares
never holds, so a deny written with it never fired. It is now `UNREACHABLE_TARGET`, as a role in `targets.roles` is. An
app that validates against its vocabulary must fix such a condition.

**The engine refuses a stored role whose scope is not text.** This is a security weakness that 6.0.0 has. A number or a
list as the scope of a role or of a permission split the compiled table, which in hierarchical mode allowed below it,
from the interpreter, which denied. Such a role now cannot be read, so every check is denied until it is fixed. A scope
left out or `null` is none, as before. Only a memory seed or a custom adapter can hand such a row over.

**A save refuses a row nested more than 100 levels deep, on every runtime.** This is a weakness that 6.0.0 has. On Bun,
whose copy and JSON go about 40,000 levels deep, a role with metadata nested 30,000 deep was saved, and the file store's
indented JSON grew to 1.8 GB. A save now refuses it with `LIMIT_EXCEEDED` at the metadata, before it copies or writes
the row, as MySQL refuses deeper JSON. 6.0.0 saved metadata up to about 2,200 levels deep on Node; such a save is now
refused. A stored row is still read. Keep free-form data such as metadata a few levels deep.

**The JSDoc of `POLICY_JSON_SCHEMA` names every refusal only the validator makes.** It left out the refusal of `before`
and `after` text that is no date, which is new since 6.0.0, so a form built on the schema took what the save refused.
Nothing to change.
