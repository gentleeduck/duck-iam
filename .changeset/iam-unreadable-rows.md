---
'@gentleduck/iam': major
---

**Check your stored rows before you upgrade.** A role or policy with a broken shape now stops the table from being built,
and every check is denied until you fix it. 5.x refused some of these rows and passed over others, so a deny could go
missing without a word, and production and development could give different answers. These are refused now, with any
number of roles:

- a role without a text `id` or a list of `permissions`, or whose `inherits` is not a list of text
- a permission whose `action` or `resource` is missing or not text
- a policy without a list of `rules`, or a rule without a list of `actions` and `resources`
- `actions`, `resources` or `targets` that hold anything but lists of text
- a row that is not an object at all, such as `null`

`explain()` throws for such a row, and `policyCombine: 'first-applicable'` denies, though neither of them uses the table.
The `iamEvaluate` functions, which run without an engine, throw `IAM_POLICY_COMPILE_FAILED` too, and
`resolveEffectiveRoles()` throws for a role whose `inherits` it cannot read. `validateRoles()` names a role with a broken
permission as well.

The file, HTTP, Redis, Prisma and Drizzle adapters already refuse such a row when they read it, so this is about
`IamMemoryAdapter` and adapters of your own. These lines name every broken row, and they run on 5.x too:

```ts
import { validatePolicy, validateRole } from '@gentleduck/iam/core/validate'

for (const role of await adapter.listRoles()) {
  const { valid, issues } = validateRole(role)
  if (!valid) console.log(role, issues)
}
for (const policy of await adapter.listPolicies()) {
  const { valid, issues } = validatePolicy(policy)
  if (!valid) console.log(policy, issues)
}
```

A table that cannot be built is also printed now, once, when you set no `onPolicyError`. The line names the policy or the
role, or its place in the list when it has no `id`. A policy without `rules` used to deny every check without a word.

**Drizzle refuses a policy whose `targets` it cannot read.** A column holding `''`, `0` or `false` was read as no
targets, so a policy meant for one role applied to everybody. The lines above do not find such a row on 5.x. Store
`null` for no targets.

**Conditions that cannot be read never grant.** On a role permission, `conditions` of `''`, `0` or `false` counted as no
conditions, so everyone with the role got the permission. They now skip it, like any other `conditions` that cannot be
read. Leaving `conditions` out, or `null`, still means there are none.

**The file adapter refuses a store whose `assignments` or `attributes` is not an object.** It read such a field as empty,
so a deny that looks at a role or an attribute stopped applying, and the next write replaced the field in the file.
`policies` and `roles` were refused already. A list is refused too, also an empty one: write `{}`, or leave the field
out.

**A broken rule is not passed over.** In an `allow-overrides` policy with a wildcard, production could allow on one rule
and never look at a deny whose `conditions` it cannot read. Development denied. Both now deny, and `onPolicyError` gets
the error.

**`admin.saveRole()` finishes when another stored role is broken.** It saved the role and then threw, so your other
servers were not told. That save is often the one that repairs the row.
