---
'@gentleduck/iam': patch
---

**`explain()` agrees with the engine about a condition that cannot be evaluated.** The engine reads the conditions of a
group in order and stops as soon as the answer is known. `explain()` read on, and when a later condition failed, it called
the whole policy an error. With `any: [<true>, <broken>]` the engine allowed and `explain()` said denied. It now gives the
engine's answer, and leaves out a failing condition that the engine never asked.

**The summary says why a policy voted as it did.** `explain().summary` printed "no matching rules" for a policy that could
not be evaluated. It now prints the `reason` of every policy that applies, and how many of its rules matched.
