---
'@gentleduck/iam': patch
---

**The console no longer says a malformed row was dropped.** The file, Redis, HTTP and Drizzle adapters refuse a policy
or role row they cannot read, and the read throws. For roles that is so since 5.11.0. The warning they print when you
set no `onPolicyError` still said `dropped malformed row "<id>"`. It now says `malformed row "<id>"`. If a log alert
looks for the old words, change it.
