---
'@gentleduck/iam': patch
---

**`IamAccessClient.fromServer` refuses a redirect and a body that is no permission map.** 6.0.0 has this. fetch
followed a redirect, so a signed-out session sent to the sign-in page got that page: its HTML threw a bare
`SyntaxError`, and a JSON body that is no map, such as `{ user: null }`, gave a client that denied everything without
a word. fromServer now asks fetch not to follow a redirect, unless the caller sets `redirect` itself, and answers a
3xx, a browser's `opaqueredirect`, a body that does not parse and one that is not a JSON object of `true` and `false`
values with `IAM_CLIENT_PERMISSIONS_FETCH_FAILED`, as it answers a non-2xx status. An app whose endpoint redirects on
purpose must pass `redirect: 'follow'`.

**The devtools Subjects panel saves only the attributes you changed.** This is a security weakness that 6.0.0 has. A
save sent every key of the JSON box, which holds every key it loaded, so it wrote those back over what another writer
stored since: a ban set after the load was lifted by a save meant to change the team, and with an HTTP adapter in
development that is the real store. A save now sends only the keys whose value differs from what was loaded, and
writes nothing when no key changed. No app change is needed.

**Vue's `usePermissions` loading map is frozen.** 6.0.0 has this. One map was shown while each load ran and after a
failed one, and a key written into it read as granted during every later load, the next user's included. It is frozen
now, as React's is. No app change is needed; an app that wrote into it gets a `TypeError`.

**A late Vue `update()` can be held to the subject it was fetched for.** Under a source `provideAccess` follows, an
`update()` that landed after the source moved to another subject applied in full to that subject until the source ran
again. 6.0.0 does not follow a source. The state now has `revision()`: read it when a fetch starts and hand it to
`update(map, revision)`. A map from an earlier revision only narrows what the source grants, so its revokes hold and it
grants nothing. An app that calls `update()` under a followed source should pass the revision.

**The devtools flow log and trace tree render nothing under `NODE_ENV=production`.** This is a security weakness that
6.0.0 has. They take a recorder or a result, and no engine, so they carried no devtools guard: server-rendered in
production, the flow panel wrote every recorded subject id, action and resource id into the HTML. `IamFlowPanel`,
`IamTraceTree` and their v2 forms now render nothing there. No app change is needed.

**React's map outside an `AccessProvider` is frozen.** 6.0.0 has this. Every render outside a provider, each server
request's included, reads the context's one default value, and its map was a plain object, so a key written into it
in one request read as granted in every later one, by whatever reads the map itself, as `createIamPermissionChecker`
does. It is the frozen empty map now. No app change is needed.

**A scope shared by a batch of permission keys is escaped once.** 6.0.0 has this cost. `permissions()` builds a key for
each check, and a scope holding a `:` or a `\` was escaped again for every one, a copy as long as the scope each time.
The key builder now keeps the last scope it had to escape. No app change is needed.
