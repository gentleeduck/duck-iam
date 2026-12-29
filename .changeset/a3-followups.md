---
'@gentleduck/iam': patch
---

**A stored row that holds a pattern refused only for what it costs on Bun is still read.** 6.0.0 does not have this:
the refusal of a pattern that repeats a group a round of which can read nothing, such as `(?:a?){6}[a-z]+[a-z]$`, is
new in 6.0.1, and the row validator treated it like a refusal 6.0.0 made too. So a policy or role 6.0.0 had stored with
such a pattern made the adapter refuse the row, and every check denied, for everyone. Now `validatePolicy`,
`validateRole` and the writes still refuse it with `ERR_REGEX_CATASTROPHIC`, while an adapter reads the stored row and
only that condition is Indeterminate: a deny on it denies every request it targets, and an allow on it grants nothing.
Nothing to change, but write such a group out as its rounds, as `a?a?a?a?a?a?`.

**A refused attribute bag is named the way a path below the same value is.** 6.0.0 has this. A bag such as
`environment` or resource attributes handed over as a `Map`, `Set`, `WeakMap`, `WeakSet`, promise, `URLSearchParams`,
`Headers`, `FormData` or `Date` is refused with `IAM_VALIDATION_FAILED`, and its issue now says what the value is and
what to pass instead, as `` `environment` is a Map, whose entries no path reads; pass Object.fromEntries() of it ``,
where it said `is a Map, not an object`. Nothing is refused that was not before. Update anything that matches the old
text.

**The Redis adapter's fix for a role id that is not well-formed text keeps a ban on.** 6.0.0 does not have this: it is
new in 6.0.1, which refuses such rows. The message said to save the row again under a well-formed id and delete this
one, and deleting a role takes its grants, so a ban role fixed in that order was lifted for good. Now the message for a
role says to save it under a well-formed id, grant that id to every holder of the old one, point the policies at it,
and only then delete the old one. Follow that order.
