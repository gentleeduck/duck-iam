---
'@gentleduck/iam': minor
---

**Any number of roles runs at full speed.** The compiled table could hold 32 roles. One more, and every check went to
the interpreter, which is far slower and gets slower with every role you add. The table now holds any number of roles,
and a check looks only at the ones the person holds, so its cost does not grow with the catalog. The exception is a
grant on a wildcard action or resource, which still costs every check a little for each role that has one.
`IAM_ROLE_LIMIT_EXCEEDED` is no longer thrown and `healthCheck().compiledTable` is no longer set.

**The first check for a person costs the same however many roles you define.** Loading a person used to go through the
whole role catalog. The catalog is now indexed once, when it is loaded. `resolveEffectiveRoles` also accepts a map of
roles by id, for code that resolves many people against one catalog.

**`preload({ validator: true })` accepts a large role catalog.** It threw once your roles had more than 1,000
permissions between them, because it also validated the policy the engine generates from them. It now validates what
you stored: every policy and every role.

**A `beforeEvaluate` hook that loses the role list is refused.** If the hook returns a request whose `subject.roles`
is not an array, the check is denied and `onError` gets `IAM_VALIDATION_FAILED`. Some of these used to count as
holding no roles, which skipped every deny that targets a role. `explain()` throws the same error.

**An `undefined` in `subject.roles` no longer hides the other roles.** Production skips it, or an object in its place,
and the rest of the list counts. Wildcard grants, and with more than 32 roles every grant, used to be lost with it.
Development still refuses the check, with `IAM_ENGINE_INTERPRETER_DISAGREEMENT`.

**With more than 32 roles, check your stored rows before you upgrade.** A role or policy with a broken shape, such as a
permission without an `action` or a policy without `rules`, stops the table from being built, and every check is denied
until you fix it. That was already true with up to 32 roles. With more, 5.x could skip the broken part and answer the
rest. The file, HTTP, Redis, Prisma and Drizzle adapters already refuse such a row when they read it, so this is about
`IamMemoryAdapter` and adapters of your own. These lines name every broken row, and they run on 5.x too:

```ts
import { validatePolicy, validateRole } from '@gentleduck/iam/core/validate'

for (const role of await adapter.listRoles()) {
  const { valid, issues } = validateRole(role)
  if (!valid) console.log(role.id, issues)
}
for (const policy of await adapter.listPolicies()) {
  const { valid, issues } = validatePolicy(policy)
  if (!valid) console.log(policy.id, issues)
}
```

A table that cannot be built is also printed now, once, when you set no `onPolicyError`. The line names the policy or the
role. A policy without `rules` used to deny every check without a word.

Two broken shapes now deny less. With more than 32 roles, a role permission with broken `conditions` or a policy whose
`targets.roles` is not a list denied every check. Now the permission is skipped and `onPolicyError` gets the error, and
the policy denies only the actions and resources it has rules for. With up to 32 roles it already worked that way.

**With more than 32 roles, look at how many actions and resources you have too.** The table takes 22 bytes for every
action paired with every resource. 200 actions and 500 resources take 2 MB. Roles that each bring their own action and
their own resource take far more: 90 MB for 2,000 of them, 550 MB for 5,000. If yours do, let them share action names
before you upgrade.

**A stored role means the same thing everywhere.** Development, `explain()`, wildcard grants and production with up to
32 roles did not always agree about a role with an unusual value. Now they do:

- A role's `id` and `scope` are plain text. A scope such as `$subject.attributes.org` is not looked up in the request.
  For a grant that follows the person's own org, use a condition:
  `{ all: [{ field: 'scope', operator: 'eq', value: '$subject.attributes.org' }] }`.
- A `scope` of `null` is no scope, so the grant counts in every scope.
- One condition where `conditions` needs a group is read as that condition.
- `conditions` that cannot be read skip that one permission. They used to make `preload()` throw and `permissions()` deny
  the whole batch. In development they also denied every check for everybody, and `explain()` threw.
  `preload({ validator: true })` still throws and names the role.

**A deny that targets an inherited role applies when that role's `scope` is `'*'`.** Take a person who holds `editor` in
one org, where `editor` inherits `base`. With `scope: '*'` on `base`, 5.x dropped `base` from the person's roles there.
What `base` grants still worked, but a policy with `targets: { roles: ['base'] }` did not apply to them. `'*'` now means
what it means everywhere else: every scope. 5.x also found `base` for a request that sends `'*'` itself as its scope, and
let it through. That person holds no role in a scope called `'*'`, so the request is now denied.

**A request with `scope: null` is a request without a scope.** Under `scopeMode: 'hierarchical'`, 5.x could throw on one
and deny it.

**`onMetrics` reports every fail-open allow.** With `defaultEffect: 'allow'`, production left `failOpen` at `false`
when the answer came from a wildcard policy whose rules did not match and whose conditions use `matches` or a `$` value.
