---
'@gentleduck/iam': patch
---

**The Subjects panel keeps to one person.** It kept the attributes of the subject you loaded when you typed another id,
so "save" wrote them to the new one. Another id starts empty now. After a save the panel shows what is stored. Saving
merges, so a key you took out of the JSON is still there, and it used to look gone.
