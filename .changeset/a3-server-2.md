---
'@gentleduck/iam': patch
---

**The Nest guard checks a handler that a decorator above `@IamAuthorize` wrapped.** This is a security weakness that
6.0.0 has. A decorator listed above `@IamAuthorize` that wraps the method in a new function and copies none of its
metadata, as a hand-written timing or retry decorator does, left a handler the guard read as undecorated, so the
route ran unchecked. `@IamAuthorize` now also records its metadata by the class and the method, and the guard reads
that when the handler carries none. An override declared with no decorator of its own is still undecorated. The guard
denies, and reports to `onError`, a handler it cannot tie to one requirement: one that two decorated methods share,
and one whose own metadata differs from the one recorded for its method, as a wrapper that sets a requirement of its
own does. A second `@IamAuthorize` above such a wrapper, and metadata that is not an object the guard can read, such
as `null` or an array, are refused when the class is defined, with `IAM_SERVER_OPTION_INVALID`. No app change is
needed; an app with such a wrapper above a decorator gets its routes checked.

**The Nest guard denies what it refuses on its own reading, whatever `onError` answers.** This is a security weakness
that 6.0.0 has. The guard sent `@IamAuthorize` metadata it could not read, and an id the default reader or
`iamResourceIdOf` refused, to `onError`, so an `onError` that answered `true`, to let requests through while a store is
down, let those through too, signed-out requests included. Such a refusal is now denied whatever `onError` answers;
`onError` still hears of it. An `IAM_VALIDATION_FAILED` for the request is refused the same way wherever it is thrown,
by the app's own `getResourceId` or `getScope` as well. `onError` still decides any other failure. An app whose
`onError` answers `true` should check that it meant it only for failures.

**The Nest guard refuses access metadata it does not read.** This is a security weakness that 6.0.0 has.
`IAM_ACCESS_METADATA_KEY` set on a controller class, through `@SetMetadata`, was ignored, so the requirement meant for
every route of the controller applied to none. Set above `@IamAuthorize` on a method, it was dropped. The guard now
denies a decorated route of a controller that carries the key, and a handler whose two entries differ, and reports it
to `onError`. Put `@IamAuthorize` on each method instead.

**A Nest meta key with two letters swapped is refused.** 6.0.0 refuses no misspelt key at all. The near-miss check
caught a key one letter away from a known one, but not one with two letters swapped, so `{ actoin: 'approve' }` kept in
a constant fell back to the action the method implies, and a clerk approved. Such a key is now refused when the
class is defined. Correct the key.

**The Nest guard refuses a decorated handler outside HTTP.** This is a security weakness that 6.0.0 has. The guard
read every context as HTTP. On a microservice message, the request it read was the message's own data, so the sender
picked its subject; on a gateway it was the socket, and on a GraphQL field resolver the parent row, whose `user` field
was taken for the caller. A decorated handler on any context whose `getType()` is not `http` is now denied, whatever
`onError` answers, and `onError` hears of it with the type named. Check such a handler with `engine.can` inside it.

**Nest no longer logs each signed-out request as an unhandled error.** 6.0.0 has this. The guard's default 401 and the
admin operations' 401, 403 and 400 answers were plain errors, which Nest's exception filter logs as an unhandled ERROR
with a stack trace, so anyone signed out could fill the logs. They are now Nest's own `HttpException`, with the same
status and body, where `@nestjs/common` can be loaded from the package. A 500 is still logged. No app change is needed.

**The Nest guard can be registered with `useClass`.** 6.0.0 needed a cast to pass the guard to `@UseGuards`. Nest
builds a function handed to `@UseGuards` or to `useClass` as a class when the app starts, and the guard was an arrow
function, so such an app did not start. The guard is now a function Nest can build, whose instance checks each request
the same way, and its type says so, so `@UseGuards(guard)` and `{ provide: APP_GUARD, useClass: guard }` take it with
no cast. No app change is needed.

**A route id a file system folds further is refused before any extractor runs.** The refusal of such an id, as the
long-s spelling of `secret.txt`, ran after the app's `getScope` and `getResourceAttributes`, so a loader that failed on
it, as one that cannot find it does, turned the refusal into a failure, and on Nest an `onError` that answers `true`
let the request through. The Express, Hono, Nest and Next guards now refuse it right after the default read. 6.0.0
refuses no such id at all. No app change is needed.

**A Next middleware rule is read by name, and a sticky pattern stays anchored.** This is a security weakness that 6.0.0
has. A rule whose pattern has the `g` or `y` flag was copied with a spread, which sees only its own keys, so a rule
built from a class with getters or from `Object.create(defaults)` lost its action and scope: a reader passed a
`manage` rule, and a user banned at the rule's scope passed. The copy also dropped `y`, which anchors the pattern where
the path starts, so a lax sticky rule listed first matched a path a stricter rule after it was meant to check. Each
rule is now read once, by name, at setup, and a `y` pattern matches only where the path starts. A change to a rule
after setup no longer reaches the middleware.

**The Express and Hono access middleware can load the row, and keep their case checks.** This is a security weakness
that 6.0.0 has in part. A rule on the row's attributes needed a `getResource` of the app's own, as the pages showed,
and on Express such a `getResource` lost both case checks: an upper-case type was read as sent, so a viewer read
`/api/ADMIN/1` past a deny on `admin`, which 6.0.0 has, and an upper-case id was checked only as sent, so
`/users/EXPORT` got past a deny on `export`. Both middlewares now take `getResourceAttributes`, async allowed, which
loads the row by the type and id read from the path and keeps both checks; an id checked in lower case as well gets
the row loaded for that id. Beside a `getResource` of the app's own it is refused at setup. An app with a
`getResource` that only adds attributes should move them to `getResourceAttributes`, and take owner, status and org
from the row, never from the body, the query or a header.

**Attributes answered where no rule reads them are reported.** 6.0.0 has this. A guard's `getResourceAttributes`
answers the attributes themselves, while a middleware's `getResource` answers a resource that holds them, so code
copied between them nested the bag under `attributes`, or put an attribute beside `type`, and a deny on it, such as a
locked post, never fired. Each guard and middleware now says so once, on the console. Answer the attributes where
the message says.
