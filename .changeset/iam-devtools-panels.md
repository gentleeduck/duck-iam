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

**Smaller things in the devtools.**

- The arrow keys move the resize edge the way they point. They moved it the other way in both versions.
- In v2 the left and right arrows open the next panel. They only moved the focus.
- "copy entry" does nothing where the browser has no clipboard, as over plain http. It threw an error into your page.
- A panel you made large on a big screen fits a smaller one. Its header, with the close button, was out of sight.
- Closing v2 puts the focus back on the launcher.
- In v1 a permission that only has a scope can no longer be opened. There was nothing inside.
