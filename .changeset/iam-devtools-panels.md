---
'@gentleduck/iam': patch
---

**The Subjects panel keeps to one person.** It kept the attributes of the subject you loaded when you typed another id,
so "save" wrote them to the new one. Another id starts empty now. After a save the panel shows what is stored. Saving
merges, so a key you took out of the JSON is still there, and it used to look gone.

**The Decision panel names the request it evaluated.** Its header took the action, the resource and the subject from the
form, so after you typed the next request it showed the old verdict beside the new one.

**Roles and traces show every row once.** Two permissions on the same action and resource, or two conditions on the same
field, were told apart by neither panel. After you picked another role, one of them could stay on screen as if that role
had it.

**A blocked panel reads nothing.** Outside development `<IamPoliciesPanel>` and `<IamRolesPanel>` rendered nothing, but
on their own they still loaded every policy and role. The metrics panel kept polling.
