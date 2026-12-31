---
'@gentleduck/iam': patch
---

**A rule's conditions that are a leaf behind getters are refused, not read as no conditions.** A custom adapter that
answers a rule's whole `conditions` as an instance of a class whose `field`, `operator` and `value` sit behind getters
gave an object with no key of its own. The interpreter, the compiled table and `explain()` read it as `{}`, no
conditions, so the rule held for every request, where a plain leaf there is refused. Such an object is now refused
with `IAM_CONDITION_GROUP_INVALID` (`reason: 'unknown-keys'`), as a plain leaf is. An object that holds nothing, of a
class or not, is still no conditions.
