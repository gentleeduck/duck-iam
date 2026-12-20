---
'@gentleduck/iam': patch
---

**A check does less work.** The compiled table keeps the votes of a check in one number instead of several lists. With
14 or 32 roles a check takes between the same time and 40% less than in 5.13.0, depending on what the roles grant.

**The people who ask most are no longer the slowest to check.** The subject cache moved an entry to the end of a `Map`
on every read, and that gets slower the more often one key moves. With 1,000 people cached, which is the default limit,
a check for one busy person goes from 1.8us to 0.4us. With 10,000 cached it goes from about 30us to 0.4us. The order is
now a linked list, so `IamLRUCache.entries()` yields entries in the order they were stored, not last read.

**A grant that asks nothing is found first.** When one held role grants something outright and another grants it under a
condition, production no longer runs the condition. If that condition is broken, `onPolicyError` no longer hears about it
on a check that did not need it.
