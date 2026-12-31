---
'@gentleduck/iam': patch
---

**A condition key that holds `undefined` counts as no key.** 6.1.0 refused `{ all: [isOwner], any: opts.any }` when
`opts.any` was not set, with `IAM_CONDITION_GROUP_INVALID` (`reason: 'several-keys'`), and refused a condition tree built
from one DTO class that declares every field of a node, such as a class-transformer class, since each group also
carried `field: undefined`. The rule then failed and its policy denied, while `{ all: [isOwner], note: undefined }`
passed. A key that holds `undefined` holds no restriction, so the engine, the compiled table, `explain()` and the
validators now read `all`, `any`, `none` and `field` only when they hold a value. A group whose keys all hold
`undefined`, such as `{ all: undefined }`, is still refused, and a second key that holds a list, even an empty one, is
still `several-keys`. A node that names `field` and defines no group key is still a leaf, whatever its `field` holds,
and is refused.
