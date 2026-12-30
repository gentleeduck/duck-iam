---
'@gentleduck/iam': patch
---

**A failing Express hook no longer stops the process.** The Express gates and admin router called `onDenied`, `onError`
and `onUnauthorized` without awaiting them or catching what they threw. Express 4 ignores the promise a middleware
returns, so a hook that threw stopped the process under Node's default rule for an unhandled rejection. On Express 5 an
async hook that rejected did the same, as an audit write to a sink that is down does. Every hook is now awaited and
caught. A failing `onDenied` or `onUnauthorized` hands its error to `onError`, so the request gets a 500 by default, as
on Hono and Next, and the default `onError` logs the hook's error with `console.error` first. A failing `onError` gets
the default 500, and its error goes to `console.error` too. A hook that fails after it has answered keeps its answer.
One that fails halfway through its answer has the response cut off, so the client is not left waiting. A hook or an
extractor that throws a value with no text, such as an object with no prototype, no longer stops it either: turning that
value into an error threw again inside the gate's catch. On every framework, `onError` now gets an `Error` that reads
`a value that cannot be turned into text`.

**An Express hook that sends nothing gets the default answer.** A hook that only logs, or only sets a status, left the
request open until the client gave up. A hook may still answer after it returns, as `res.render` always does on
Express 5 and as code that answers from a callback does, so the gate now gives it a second. If it has sent nothing by
then, the gate sends 403, 401 or 500 for its outcome, as Hono and Next do. An answer that comes later than that is
dropped and logged with `console.warn`, instead of throwing and stopping the process. A late `res.sendFile`,
`res.download` or `res.render` is dropped too, and a callback given to it is called without an error, since Express
would refuse the file, or hand a view it cannot find to its error handler, and close the connection. A file the hook
started to send, or a view it started to render, within the second gets one more second. If one of your hooks answers
more than a second after it returns, as one that waits on a slow callback can, it now loses its answer to the default:
make the hook `async` and await that work, since the gate waits for an async hook. A stream keeps its answer only if its
headers go out within the second, which they do with its first chunk. One whose first chunk comes later gets the
default, and its `stream.pipeline` ends with `ERR_STREAM_PREMATURE_CLOSE`. The `stream/promises` form rejects with it,
and left unawaited and uncaught, that rejection stops the process. A hook that streams must send its headers within the
second, for example with `res.flushHeaders()` before it pipes, or await the pipeline in an `async` hook. A
`stream.pipeline` to the response after the default went out throws `ERR_STREAM_UNABLE_TO_PIPE` inside the hook's own
timer, where the gate cannot catch it, and that stops the process. Before a stream it starts that late, a hook must
check `res.writableEnded`.

**An admin `authorize` must return `true` or an actor to let a caller in.** The admin routers of all four frameworks
took any truthy answer as a yes. In development mode `engine.check()` answers a decision object, which is truthy even
when it denies, so `authorize: (req) => engine.check(...)` let every caller into the admin API. So did a Hono or Next
`authorize` that answered a 403 `Response`, and a Nest one that returned `new UnauthorizedException()`. Now only
`true`, or an object that names the caller, such as `{ id }`, admits. A bare string, a subject id included, admits only
with `allowStringActor: true` on the router; see the entry "An admin `authorize` must say who acts". Anything else is refused with 401: a number,
an array, a blank string, an `Error`, a boxed primitive such as `new Boolean(false)`, an object with an `allowed`, `ok`,
`success` or `decision` field (a decision, a `Response`, a result object, an `explain()` result), and a plain object
that is empty or holds only booleans (a `permissions()` map). The first such answer logs one `console.warn` that says
what to return instead. If your `authorize` returns `engine.check(...)`, return `engine.can(...)`, which is a boolean in
both modes, or `{ id }` when it allows. If it returns a number such as a database's `1`, compare it, as in
`row.is_admin === 1`. If it returns your own user object and that object has one of those fields, or holds only
booleans, it is now refused: return `{ id: user.id }` instead.

**The Express, Hono, Next and Nest gates await an async extractor.** `getAction`, `getResource`, `getEnvironment`,
`getScope` and `getResourceId` are typed as synchronous, but one that is `async` in plain JavaScript or through a cast
handed the engine its promise, so the check was denied or ran without the value, and a promise that rejected stopped the
process. Each is now awaited when it answers a promise, and a rejection reaches `onError`. One that answers
synchronously still does not wait a turn. Checking the answers costs a few bytes per allowed check with a real engine,
at most 21, on Next's `createIamNextMiddleware`, measured with each gate alone in its process; the server reference
gives the numbers for every gate.

**Nest awaits an async error builder before it throws.** The guard's `onUnauthorized` and the admin operations'
`onUnauthorized`, `onForbidden` and `onError` return the error to throw. One that is `async` in plain JavaScript or
through a cast threw its promise, which Nest answers with a 500, and a promise that rejected stopped the process. The
error it resolves to is now thrown, and a builder that fails throws its own error.

**The Nest guard awaits an async `getUserId`.** It read the promise as no subject, so every request got a 401, and a
promise that rejected went unhandled. It now reaches `onError`, as on the other frameworks.

**An async `getMutationActor` is awaited.** The admin routers read its promise as no actor, so every write was
recorded as nobody's, and a promise that rejected stopped the process. It is now awaited, and one that rejects refuses
the write, as one that throws already did.

**An async `redactPath` is awaited before the audit hook runs.** The hook got its promise for `event.path`, and a
promise that rejected stopped the process. The hook now sees the path it resolves to, and one that rejects is treated
as a redactor that throws: the hook is skipped and the error goes to `onAuditHookError`.

**An async `onAuditHookError` that rejects is caught.** Its rejection went unhandled and stopped the process. It now
gets the same last-resort `console.error` as a sink that throws.
