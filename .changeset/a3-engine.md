---
'@gentleduck/iam': patch
---

**The engine reads one plain copy of each request, made at the call, with every key it holds.** This is a security
weakness that 6.0.0 has. The copy a hook was handed, and the one `explain()` and the development interpreter read, left
out a key that is not enumerable, as `Object.defineProperty` makes one, so a deny that read such a key never fired.
With no hook wired, `authorize()` also dropped such a `scope` or environment key when it set the clock, and in
development mode a role permission's condition with such a key was read without it, so the check was denied as a
disagreement between the table and the interpreter. And the engine copied the request only for `beforeEvaluate`.
`authorize()` read the caller's subject, and `can()` and `check()` its resource and environment, after their first
await, and the other hooks were handed the caller's own objects. So a hook that redacted the request in place changed
the caller's objects and the next check that reused them, and a caller that changed a request while its check ran
changed the check. `permissions()` handed the caller's environment and attributes to the hooks when the subject could
not be loaded, read the clock and spread the environment once per check, and handed a `beforeEvaluate` wired during the
batch the cached subject. Now `authorize()`, `can()`, `check()`, `explain()` and `permissions()` copy the request before
their first await, each field read once and every own key kept, and every hook is handed that copy or one of its own.
The copy keeps a field of a list other than its items, as `tags.owner`. A list of a class, as a subclass of `Array`
makes, or one from another realm, is copied into a new list with what its getters answer, so a deny on one applies and
a hook's write to it reaches neither the caller nor the cached subject. Such a list whose class holds a field that is a
value, which a condition cannot read, is refused with `IAM_VALIDATION_FAILED`. A list with holes is copied by the items
it holds, where one of length `2 ** 32 - 1` cost seconds with a hook wired. A batch reads one clock. A request whose
environment or attributes are nested more than 1,024 levels deep, or hold a getter that throws, is now denied also when
no hook is wired. An app that relied on a hook writing to its own request objects must return the changed request from
`beforeEvaluate` instead.
