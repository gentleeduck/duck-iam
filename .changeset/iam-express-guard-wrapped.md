---
'@gentleduck/iam': patch
---

**The Express `iamGuard` works under `express-async-errors` and `express-promise-router`.** 6.1.0 refused
every request on such an app with `IAM_VALIDATION_FAILED` ("the guard runs on no route of its own"). The guard proves
the route it reads the id from is the one running it by finding itself in that route's stack, and both libraries put a
wrapper there in its place. Each guard now has a name of its own, which both libraries keep on the wrapper and Express
copies onto the layer, and a layer under that name counts as the guard. A function of your own that calls the guard is
still refused, as is a route that holds another guard.
