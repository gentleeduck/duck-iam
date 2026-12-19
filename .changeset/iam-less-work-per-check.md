---
'@gentleduck/iam': patch
---

**A check does less work.** The compiled table keeps the votes of a check in one number instead of several lists. With
14 or 32 roles a check takes between the same time and 40% less than in 5.13.0, depending on what the roles grant.

**A grant that asks nothing is found first.** When one held role grants something outright and another grants it under a
condition, production no longer runs the condition. If that condition is broken, `onPolicyError` no longer hears about it
on a check that did not need it.
