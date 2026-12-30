---
'@gentleduck/iam': patch
---

**A `$` reference that brings a list holding `null` is refused.** This is a security weakness that 6.0.0 has. A
condition such as `resource.attributes.team in $subject.attributes.teams` compared the field with the list the
reference brought. When that list held a `null`, as Postgres `array_agg` gives `{NULL}` over a join with no rows, `in`
matched every request that lacks the field, so an allow let in people with no team at all. This affected you if a `$`
reference in your policies can bring a list from your own data. Now such a condition throws
`IAM_CONDITION_OPERAND_TYPE`, as a reference that brings nothing already did, and its policy denies if it holds a deny
rule, and otherwise votes its default effect. A literal list in the policy keeps its `null`, which still matches a
request that lacks the field.

**A `$` prefix or suffix that brings empty text is refused.** This is a security weakness that 6.0.0 has. Every text
starts and ends with `''`, so `starts_with $subject.attributes.homePrefix` matched every path for a user whose
`homePrefix` column defaults to `''`. Now `starts_with` and `ends_with` throw `IAM_CONDITION_OPERAND_TYPE` for a
reference that brings `''`. A literal `''` is still yours to write, and `eq` and `in` still compare a `''` a reference
brings as the value it is. The `$` variables page now shows how to guard both sides against `''` with `neq ''`, since
`exists` lets it through.

**`before` and `after` read a date the same way on every server.** This is a security weakness that 6.0.0 has. They read
text through `Date.parse`, which reads a date and time with no offset in the time zone of the server. So a deny on
`embargoUntil after now` fired up to fourteen hours early or late by where it ran. `Date.parse` also reads text that is
no date as one, `'1'` as 2001 and `'2027-02-30'` as 2 March, and a literal it could not read answered `false`, so a deny
written with one never fired. `validatePolicy` took any text there.

Now they read a finite number as epoch milliseconds, `YYYY-MM-DD` as midnight UTC, and a date and time with `Z` or an
offset, such as `2026-07-04T10:00:00Z`, `2026-07-04T10:00:00+02:00` or `2026-07-04 10:00:00+02`, as Postgres writes a
`timestamptz`. The day must be in the calendar and the time a time of day. Anything else throws
`IAM_CONDITION_OPERAND_TYPE` on the field, in a `$` reference and as a literal, and `validatePolicy` and `savePolicy`
refuse such a literal with `OPERAND_TYPE_MISMATCH`.

6.0.0 reads a date and time with a `T` and an offset of hours alone, as `2026-07-04T10:00:00+02`, as no date, so in a
rolling upgrade the same deny fires on a 6.1.0 node and not on a 6.0.0 one. Until every node runs 6.1.0, write such
operands and stored values with `+hh:mm` or `Z`.

**A `matches` pattern with an `(?i:` group that holds a `|` is refused.** This is a security weakness that 6.0.0 has. V8
before 15.0, as on Node 24 and 25 and Cloudflare Workers, reads some branches of such a group with the case told apart.
So a deny on `^(?i:admin|[a-z]+-ops)$` was skipped for `DEV-OPS` there and not on Bun, and `^(?i:x|[^A-Z])$` matched `q`,
so an allow on it let more in. The guard and `validatePolicy` took both. Now they refuse it with
`ERR_REGEX_CATASTROPHIC`, as they refuse every modifier group that names `i`, a group of one branch included; see the
entry on such groups. The reason says to write both cases out, as `^[Aa][Dd][Mm][Ii][Nn]$`. At evaluation the condition
is Indeterminate.

**A condition with a key nothing reads is refused.** A condition was read by its `field`, `operator` and `value` alone,
so a misspelled group beside them, such as `nnone`, was passed over with the restriction written in it. The validators
already refused such a condition, so this concerns rows that skip them: a memory adapter seed, a custom adapter, or
`loadPolicies`. Now it throws `IAM_CONDITION_GROUP_INVALID` with `reason: 'unknown-keys'`, in both modes.

**A path that reads below text is refused.** `resource.attributes.meta.locked` read as missing when `meta` arrived as
JSON text, a number or a boolean. The request chooses how it sends a record, so a deny on a field inside one never
fired for a request that sent the record as text. Now such a path throws `IAM_VALIDATION_FAILED` with
`kind: 'request'`, as a path that reads an inherited value already did, and the exported `resolve` throws the same way.
A missing or `null` parent is still missing. Parse such a record before the check.

**A policy with many `matches` patterns compiles each once.** The cache of compiled patterns holds 256. A check meets a
policy's patterns in the same order every time, so with more distinct patterns than that, each one was pushed out just
before a check met it again, and every check compiled and judged every one. At 1,000 rules a check took 63 ms, or 1.4 s
with patterns built to be slow for the guard, and such a policy passes `validatePolicy`. Now each condition keeps its
compiled pattern, or its refusal, for as long as its policy is loaded, and asks the cache again only when its pattern
changes or `iamClearRegexCache()` runs. Nothing a request sends adds to it.

**`iamGetCachedRegex` hands out a copy.** It returned the compiled `RegExp` that every check through the process-wide
cache runs, so a caller could rewrite it with `compile()` and change what a deny on that pattern tests. It now returns a
new `RegExp` with the same source and flags on each call.

**The report on a path that never resolves tells the whole story.** The engine's report, and the `UNRESOLVABLE_FIELD`
warning, said such a condition is never true with `eq` or `in`. With a `null` in the operand it is true for every
request, so an allow written that way lets everyone in. Both now say so, and the warning names the operator.

**A wrong operand is refused with what is wrong with it.** The message said "expects a number operand, got number" for
`NaN`, and "a array" for a list. It now says "expects a finite number; the operand is NaN", and for a list the item and
its index, as in "holds Infinity at index 1" or "has a hole at index 0". The `OPERAND_TYPE_MISMATCH` message of
`validatePolicy` says the same, after `Operator "<op>" expects`.

**A store written by 6.0.0 still loads.** Every adapter but memory reads a row through `parsePolicyRow` and
`parseRoleRow`, and throws for a row they refuse, which denies every check for everyone. These two now read a row whose
only errors are the two new refusals above: a `before` or `after` literal that is text, and a modifier group that names
`i`. The evaluator refuses that condition on its own, so the policy denies where it would have used it. `savePolicy`,
`saveRole` and `import` still refuse such a row, and so does `engine.preload({ validator: true })`.

**Check before you upgrade.** Look for `before` and `after` operands, fields and `$` references that hold a date and time
with no offset, and add `Z` or the offset they mean. Look for `(?i`, `(?is` and `(?-i` in a `matches` pattern and write
both cases out. Look for a nested path whose parent may arrive as JSON text, and parse it before the check. To find the
rows, run 6.1.0's `validatePolicy` and `validateRole`, as from a scratch install of 6.1.0, over what `listPolicies()`
and `listRoles()` return; 6.0.0's pass every one of them. The validators read only what a policy writes out, so they
miss a date with no offset in subject or resource attributes, in the environment, or brought by a field or a `$`
reference. Search those yourself: the attribute rows, as the `data` column of `iam_subject_attrs` and the attributes of
each grant, and the fields of your own records that rules read. A condition that now throws makes its policy deny if it
holds a deny rule, so a rule that used to let a request through may now refuse it.

**What the checks cost.** A check takes about 6 nanoseconds more for each condition it meets. A refused check of three
conditions in `bun run bench role-count` took 678 against 660 nanoseconds, and an allowed one costs what it did. A
check with no conditions costs what it did. A date in `before` or `after` reads faster than through `Date.parse`. A
policy of 1,000 rules with distinct `matches` patterns took 33 ms a check here, and takes 0.18 ms now.

**The docs no longer say these.** An unreadable date in `before` or `after` answers `false`: it throws. A `Date`, a
`Map` or a class instance resolves to `null`: a condition sees it as there, and every comparison on it throws. An empty
`{}` or `[]` group throws: it means no conditions. The conditions page also says now that `in` and `nin` read a list
that arrives as text as one value, so split it first or write the deny with `contains`.
