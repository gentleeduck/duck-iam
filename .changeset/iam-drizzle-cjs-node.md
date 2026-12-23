---
'@gentleduck/iam': patch
---

**The Drizzle schemas load with `require()` on Node 18, 19 and 21, on Node 20 before 20.19 and on Node 22 before
22.12.** 6.0.0 made the id of an assignment row with `uuid` 14, which ships ES modules alone. `require()` cannot load
an ES module on those versions, so there `require('@gentleduck/iam/adapters/drizzle/pg')`, `mysql` and `sqlite` threw
`ERR_REQUIRE_ESM`, though `engines` allows them. That hit a CommonJS app, and a TypeScript one compiled to CommonJS,
the moment it loaded a schema. The package no longer depends on `uuid`. Each schema makes its UUIDv7 ids itself, as
RFC 9562 lays them out, and the ids one copy of the module makes still sort in the order it made them. An app that
loads both the CommonJS and the ESM build holds two copies. Their ids stay unique, but two that the two copies make in
the same millisecond can sort out of order. Ids already stored stay as they are.

**An app that imports `uuid` must now depend on it.** The package no longer installs `uuid`. An app that imported it
without listing it in its own dependencies, because it came with `@gentleduck/iam`, may not resolve it after the
upgrade. Add `uuid` to the app's `package.json`.

**On Node 18 an `import` of a schema needs one flag to make an id.** Node 18 has no `globalThis.crypto` unless it starts
with `--experimental-global-webcrypto`. Under `require()` the schemas take the random bytes from Node's `crypto` module
instead. Under `import` they throw an error that names the flag when they make an id. 6.0.0 threw a
`ReferenceError` there. Ids never fall back to `Math.random`.

If you bundle the CommonJS build of a schema for a browser with webpack, it now warns that it cannot resolve `crypto`.
The warning is harmless: a browser has `globalThis.crypto`, so that code never runs there.
