---
'@gentleduck/iam': patch
---

**A `matches` pattern with any modifier group that names `i` is refused.** This is a security weakness that 6.0.0 has.
Runtimes do not agree on such a group. Deno, and Node 25 once it has compiled about 17,000 patterns, read even a group
of one branch, such as `^(?i:admin)$`, with the case told apart, so a deny on it was skipped for `ADMIN` there and not
elsewhere. Past ASCII each runtime folds case by its own Unicode tables: Bun 1.4 lacks five letter pairs of Unicode 16,
so a deny on `(?i:[\u0180-\u024f])` skipped some letters on Bun only. 6.0.1 refused such a group only when it held a
`|`, and told you to write one group per branch, which these runtimes misread too. Now the guard and `validatePolicy`
refuse every `(?i:`, `(?is:` or `(?-i:` group with `ERR_REGEX_CATASTROPHIC`, and the reason says to write both cases
out, as `^[Aa][Dd][Mm][Ii][Nn]$`. A stored row that holds one is still read, and the condition is Indeterminate, so a
deny on it denies every request it targets and an allow on it grants nothing. Search your `matches` patterns for
`(?i`, `(?is` and `(?-i` and write the cases out.

**The reason given for a `^` after a part now names a rewrite that means the same.** This is a weakness that 6.0.0
has. The guard refuses a pattern such as `a?^b`, and its reason said to write the `^` first. That gives `^a?b`, which
also matches `ab`, so an allow pattern rewritten as told let in more than it did: `(?:www\.)?^example\.com$` became one
that matches `www.example.com`. The reason now says the pattern matches only where that part reads nothing, so `a?^b`
means `^b`. If you rewrote a refused pattern this way, check that it matches what you meant.

**A pattern that repeats a group a round of which can read nothing is weighed for Bun.** This is a security weakness
that 6.0.0 has. JavaScriptCore takes about 8 times V8's time for each step of a pattern such as
`(?:a?){6}[a-z]+[a-z]$`, so one such stored pattern cost Bun 1.0 to 1.2 seconds of CPU a check on a value of 2,048
characters, against 0.15 seconds on Node. The guard now counts each step of such a pattern 8 times, and refuses one that
goes past its limit with `ERR_REGEX_CATASTROPHIC` and a reason that says to write `a{0,6}` or spell the rounds out. It
is asked after every check 6.0.0 made, so a stored row that holds one is still read, and the condition is
Indeterminate. Write such a group out as its rounds, as `a?a?a?a?a?a?`.

**A `matches` pattern is judged before the field is read.** This is a security weakness that 6.0.0 has. The operator
checked that the field was text first, so a field that was missing or `null` answered `false` before the pattern was
judged. A stored deny with a pattern the guard refuses, or one that does not compile, was skipped for a subject without
the field, a `none` that held it let that subject in, and the broken row was never reported for them. Now such a rule
is Indeterminate on every request. A pattern the guard accepts still answers `false` for a missing field. Fix any
pattern `validatePolicy` refuses.

**A field that is `NaN` is refused by every operator that compares it.** This is a security weakness that 6.0.0 has.
`NaN` equals nothing, so `eq`, `neq`, `in` and `nin` answered as if it were any other number not in the list, and a
list field that held `NaN` passed `in`, `nin`, `contains`, `not_contains`, `subset_of` and `superset_of` the same way.
A weekday helper gives `NaN` for an Invalid Date, so a deny on `environment.dayOfWeek in [0, 6]` was skipped for it,
though `gt`, `lt`, `before` and `after` already refused such a field. Now each of these throws
`IAM_CONDITION_OPERAND_TYPE`, so the rule is Indeterminate. Make sure the numbers you put on a request are numbers.

**A list the request hands a set operator may not hold text over 16,383 characters.** This is a security weakness
that 6.0.0 has. V8 hashes no more of a text than that, so `in`, `nin`, `subset_of` and `superset_of`, which compare
two long lists through a `Set`, put every longer text of one length in one place. On Node a `superset_of` over 2,048
labels of 16,384 characters, from a 32 MiB body, took 1.7 seconds a check. Now these four throw
`IAM_CONDITION_OPERAND_TYPE` for a list field, or a list a `$` reference brings, that holds such a text. A list written
in the rule is yours and is still compared. If your requests carry such long texts in lists, shorten or hash them.

**A path that finds nothing below a `Map`, a `Set`, a promise or another built-in that keeps its data inside is
refused.** This is a security weakness that 6.0.0 has. A `Map`, `WeakMap`, `Set`, `WeakSet`, promise,
`URLSearchParams`, `Headers`, `FormData` or `Date` holds its data where no key reads it, so a path below one read as
missing, and a deny on `resource.attributes.meta.locked` was skipped for a `meta` handed over as a `Map`. Now such a
path throws `IAM_VALIDATION_FAILED` with `kind: 'request'`, naming what to pass instead, as a path below text already
did. A field the object holds as its own, or a getter of its class, such as `size`, is still read. Pass a plain object,
as `Object.fromEntries()` gives, and await a promise before the check.

**`iamEvalCondition` and `iamEvalConditionGroup` read the request as the engine does.** This is a security weakness
that 6.0.0 has. They read the request as it was handed over, so one with no `environment`, an empty one or
`now: null` made a deny on `environment.now after ...` read nothing and skip, and a pipeline of an app's own built on
them opened an expired share link. A bag the engine refuses, such as a list, read as one with no fields. Now both set
`environment.now` to the current time when the request holds none, as the engine and `iamEvaluate` do, and throw
`IAM_VALIDATION_FAILED` for a request the engine refuses. A pinned `now` is kept.

**The fix the engine names for a role id or a grant that is not well-formed text keeps a ban on.** 6.0.0 does not have
this: it is new in 6.0.1, which refuses such rows. A store deletes a role with its grants. The message said to save the
role under a well-formed id and delete the old one, or to revoke such a grant by its exact text, and done in that order
a ban role was lifted for good on the file store, with nothing left to say who held it. Now the message for a role id
says to save the role under a new id, grant that id to every holder of the old one, point the policies at it, and only
then delete the old one, and the message for a grant says to grant it again with well-formed text first. Follow that
order.

**A `matches` pattern is judged once, however its policy is reloaded or read.** The guard takes up to tens of
milliseconds over a pattern, and judged it again wherever a new object held it. A reload hands the engine new rows, so
with more patterns than one cache holds, each rebuild of the table judged every pattern again, about a second for a
policy of 1,300. And a condition kept its compiled pattern for one cache only, so two engines over the same rows, or
`explain()` between checks, compiled every pattern again on each turn: 88 ms a check for 1,000 patterns, against
0.2 ms. 6.0.0 paid this on every check. Now the guard keeps its verdict by the text of the pattern for the first 4,096
patterns met, and a condition keeps its compiled pattern for up to four caches. `iamClearRegexCache()` clears both.
Nothing to change.
