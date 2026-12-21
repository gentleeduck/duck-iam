---
'@gentleduck/iam': major
---

**Five security weaknesses of 5.x are fixed.** Each of them now refuses what it used to let through, so look at what
changes for you. The first one can concern any app with a route that matches a whole path.

**A request that holds something else than text is denied.** A route that matches a whole path, `/files/*id` in Express
5 or `[...id]` in Next, gives its parameter as a list, and the guards passed that list on as the resource id. A list
equals no text, so a deny that names an id was skipped, while an allow on the type still applied. The guards now join
the list with `/`, so the id is the path the route matched, and rules on it apply.

The engine denies such a request wherever it comes from, and `onError` gets `IAM_VALIDATION_FAILED`. The `action`, the
resource `type` and `id`, the `scope` and the `subject.id` must be text, and the subject's roles a list of text.
`explain()`, `explainEvaluation()` and the `iamEvaluate` functions throw. **Look for numbers in your own calls before
you upgrade**: an id from the database needs `String(row.id)`. An id or a scope you leave out, or `null`, is fine. If
you wrote your own adapter, `getSubjectRoles` must return the ids of the roles, not their rows.

**A `matches` pattern that can keep a check busy for long is refused.** The guard knew the usual slow patterns, such as
`(a+)+`, and let others pass. `^(\d+)(\d+)(\d+)x` takes a second on 2,048 digits, and `^(\w\d?)+$` or `^(.*,){11}P` do
not come to an end at all. The whole process waits that long, and whoever sends the value decides when. The guard now
works out how many steps a pattern can take, and refuses one that can need more than a few tenths of a second. It also
no longer gets stuck itself: a pattern such as `a+((|)(|)(|))a+`, with forty of the `(|)`, kept `validatePolicy()` busy
for hours.

`validatePolicy()` reports such a pattern as `ERR_REGEX_CATASTROPHIC`. In a check its policy denies if it holds any deny
rule, and `onPolicyError` names the field. **Run the new `validatePolicy()` over your stored policies before you put
this version into production.** A pattern that starts with `.*` is the one most likely to be refused now, such as
`.*foo.*bar`. `matches` looks anywhere in the value, so `foo.*bar` finds the same.

**An `operator` or an `algorithm` that is not text is refused.** A stored condition can hold the list `["matches"]`
where the text `matches` belongs. The engine ran the operator but skipped the checks on it, so a pattern could come from
the request, and an operand of the wrong type could make an allow apply or a deny go missing. A policy whose `algorithm`
is the list `["deny-overrides"]` allowed in production when the allow had the higher priority. Both now make the policy
fail, as a misspelled name does: it denies if it holds any deny rule, and `onPolicyError` names the value.

**A person whose role inherits another from more than 32 levels up is denied.** The engine follows `inherits` 32 levels
up. It left out the roles past that without a word, so a deny on such a role did not apply, while the roles below it
still granted everything. Now it does not decide from a list that misses a role: every check for that person is denied,
and `onError` gets the new code `IAM_INHERITANCE_TOO_DEEP`, which names both roles. `resolveEffectiveRoles()`,
`getEffectiveRoles()` and `explain()` throw it. Nobody else is affected. `validateRoles()` reports the same roles as
`INHERITANCE_TOO_DEEP`, so you can look for them before you upgrade.

**`validateRoles()` does not hang on roles that share their parents.** It tried every way up through `inherits`, and
when each role inherits both roles of the next level, the ways double with every level: 44 such roles took three
seconds, and 66 would take hours. Such a list now takes a few milliseconds. This matters when you call it on roles from
a form or an import. A circle of more than 33 roles gets its `CIRCULAR_INHERIT` warning too.
