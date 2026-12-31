---
'@gentleduck/iam': patch
---

**The Express guard reads a route parameter named beyond ASCII.** Express 5 names a parameter as JavaScript names an
identifier, so `/informes/:año/:id` sets `params.año`. The guard read names in ASCII alone and looked for `params.a`,
took the route for one an earlier route left behind and refused every request on it with `IAM_VALIDATION_FAILED`. A
name such as `:年` was skipped instead. Names are now read as Express 5 and a RegExp group name read them, by Unicode
identifier rules, and a route still needs every parameter it names. On a route Express 4 built, which the guard tells
by its layers, a parameter is looked for under the name Express 4 sets, `a` for `:año`, and `:年` is text there.
