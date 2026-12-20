---
'@gentleduck/iam': major
---

**`iamEvaluateFast` is gone.** Use `iamEvaluate(...).allowed`, which takes the same arguments and gives the same answer.
The engine stopped calling it when the compiled table took over. Three things to know when you switch:

- `iamEvaluate` also builds the reason for its answer, so it takes longer: about 0.2us instead of 0.04us on one small
  policy. If you have a single policy, `iamEvaluatePolicyFast` is still there. It returns `null` when the policy does
  not apply.
- `iamEvaluateFast` could pass over a deny whose `conditions` it cannot read, and allow. `iamEvaluate` denies.
- With `first-applicable`, `iamEvaluateFast` combined the policies as `and`. `iamEvaluate` takes the first policy that
  applies.

**The rules in what `iamIndexPolicy` returns no longer carry `resources`.** Nothing read that set. Each one still has its
`rule`, so use `rule.resources`.
