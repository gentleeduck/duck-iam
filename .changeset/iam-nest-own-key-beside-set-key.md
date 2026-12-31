---
'@gentleduck/iam': patch
---

**`@IamAuthorize` keeps a key of your own that is one letter from a key it reads, when that key is set.** 6.1.0
refused `{ action: 'read', resource: 'post', actsOn: 'owner' }` with `IAM_SERVER_OPTION_INVALID`
(`reason: 'unknown-option'`), because `actsOn` is one letter from `action`, so an app with such a key did not start.
The check is there for a misspelt `action`, `resource`, `scope` or `infer`, which leaves that key missing so its default
applies, and beside a key that is set such a slip changes nothing the guard reads. A near miss is now refused only when
the guard reads the key it is near as `undefined`, as `{ action: undefined, actsOn: 'approve' }` still is. Under
`infer: true` the guard reads neither `action` nor `resource`, so `{ infer: true, actsOn: 'owner' }` is kept too.
