---
'@gentleduck/iam': patch
---

**React's `usePermissions` no longer shows one account's map to the next.** This is a security weakness that 6.0.0
has. When `deps` changed, the first render for the new account still returned the old account's map with `loading`
false, and a `refetch()` from a render that was never committed, such as a pending transition, loaded the other
account's map onto the screen in use. Now a render whose `deps` differ from the ones the map was loaded for gets the
empty map, `loading` true and no error, so every check denies until the new map arrives. `refetch()` runs the
`fetchFn` of the latest committed render, stored before any layout effect or child effect runs. `ReactLike` takes
`useInsertionEffect` and `useLayoutEffect` when present; a hand-built shim without them keeps working. If you call
`refetch()` from a render you expect to be thrown away, it now loads for the committed render instead.

**A client check on a map that never arrived, or on a segment that is not text, denies instead of throwing.**
`createIamPermissionChecker(null)` threw, and a numeric record id or scope threw out of the render in React, Vue
and the vanilla client. They now deny on every client: `can()` is false, `allowedActions()` is empty and
`hasAnyOn()` is false. A UI that passes integer ids should pass them as strings. `iamBuildPermissionKey` still
throws a `TypeError` for a segment that is not a string, as before.

**Vue's `provideAccess` follows a ref, a getter or a reactive map.** This is a security weakness that 6.0.0 has.
`provideAccess(props.permissions)`, the form the docs showed, copied the map once, so a component Vue reused for
another subject kept answering from the first subject's map until it remounted. `provideAccess` now takes
`() => props.permissions`, a ref or a reactive object and follows it, and the docs pass a getter. A plain map is
still read once. Following a source needs `computed` in the object passed to `createIamVueAccess`; without it
`provideAccess` throws the new `IAM_CLIENT_VUE_COMPUTED_MISSING`. On a followed source `update()` answers in full
only until the source runs again. After that a key is granted only when both the update and the source grant it,
until the next `update()`, so a grant made for one subject never reaches the next and a revoke holds through a
server render. To grant on a followed source, change the source. The new type `IamVuePermissionSource` is what
`provideAccess` takes.

**The client docs say what a stale map does.** They said a stale map hides UI. It does not: a stale map keeps the
values it was built with, so a revoked grant still shows its control until the map is refreshed. Only a missing key
denies. The docs now say so and that the server decides every request. The Web Components gate sample showed its
button until the element was defined, and for good if the module failed to load, and it read its attributes once.
It now hides the element until it is defined and checks again when `action` or `resource` changes. Check any gate
you copied from it.

**`check()` no longer offers a `resourceAttributes.*` path.** This is a security weakness that 6.0.0 has. With a
`resourceAttributes` map in a closed context, `check()`, `eq()` and the other context-wide helpers offered
`resourceAttributes.post.status`, which no request carries, so a deny written on it never fired, and they refused
`resource.attributes.status`. They now offer the map's keys under `resource.attributes`, merged with any declared
`resource`. Code that wrote a `resourceAttributes.*` path or a `$resourceAttributes.*` reference no longer compiles.
Write `resourceAttr('status', ...)` or `check('resource.attributes.status', ...)` instead.

**The built types no longer pass an engine of either mode as a production engine.** This is a security weakness
that 6.0.0 has. The published declaration files dropped the type of the engine's private config, so an engine whose
mode follows `NODE_ENV` passed where an `IamEngine<A, R, Ro, S>` was expected, and a helper typed that way read
`check()` as a boolean and got a decision object, which is always truthy, in development. `IamEngine` now declares
its mode type parameter covariant, so that call fails to compile. Type such a helper with `AccessControl.Mode` as
the fifth argument, as the server adapters do, or call `can()`, which is a boolean in both modes. `explain()` takes
any engine not typed production, so a `NODE_ENV` engine may still call it, and it still throws in production mode.
The built types now also accept an engine typed with fewer actions, resources or scopes where one with more is
expected in the same mode, as the sources did. That changes only what compiles, not what the engine answers.

**`attr()`, `resourceAttr()` and `env()` work with an interface attribute bag.** A subject, resource or environment
bag declared as an `interface` typed every key of these helpers as `never`, so no call compiled. Interfaces now give
the same keys and value types as type literals.

**The `IamEngineTypes.IConfig` JSDoc example compiles.** It set `mode: 'development'` on a config typed with the
default production mode. It now names `'development'`.
