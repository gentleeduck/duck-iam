---
'@gentleduck/iam': major
---

**Four security weaknesses are fixed.** All of them are in 5.x, and most need a row that something other than this
library wrote, or a pattern an author chose badly. Each of them now refuses what it used to let through.

**An `operator` or an `algorithm` that is not text is refused.** A stored condition can hold the list `["matches"]` where
the text `matches` belongs. The engine ran the operator but skipped the checks on it, so a pattern could come from the
request, and an operand of the wrong type could make an allow apply or a deny go missing. A policy whose `algorithm` is
the list `["deny-overrides"]` allowed in production when the allow had the higher priority. Both now make the policy
fail, as a misspelled name does: it denies if it holds any deny rule, and `onPolicyError` names the value.
