---
'@gentleduck/iam': patch
---

**A policy's `targets` may be an instance of a class with fields alone.** A custom adapter over an ORM, or a DTO from
class-transformer, gives `targets` that way. `validatePolicy` took it, but the evaluators refused it as not plain, so
every check the policy took part in was denied with `IAM_EVALUATE_POLICY_TARGETS_UNREADABLE`. It is now read when its
prototypes hold only their constructors. A `Map`, `Object.create` of an object, and a class with a getter or a method
are still refused, as they could keep a list where no check sees it, such as a private `#roles` behind `getRoles()`.
Map such a class to a plain object in the adapter.
