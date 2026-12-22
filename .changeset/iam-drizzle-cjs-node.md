---
'@gentleduck/iam': patch
---

**The Drizzle schemas load with `require()` on Node 18 and on Node 20 before 20.19.** 6.0.0 made the id of an
assignment row with `uuid` 14, which ships ES modules alone. `require()` cannot load those before Node 20.19, so on the
Node versions that `engines` still allows, `require('@gentleduck/iam/adapters/drizzle/pg')`, `mysql` and `sqlite` threw
`ERR_REQUIRE_ESM`. That hit a CommonJS app, and a TypeScript one compiled to CommonJS, the moment it loaded a schema.
The package no longer depends on `uuid`. Each schema makes its UUIDv7 ids itself, as RFC 9562 lays them out, and the
ids one process makes still sort in the order it made them. Ids already stored stay as they are.

**On Node 18 an `import` of a schema needs one flag to make an id.** Node 18 has no Web Crypto unless it starts with
`--experimental-global-webcrypto`. Under `require()` the schemas take the random bytes from Node's `crypto` module
instead. Under `import` they throw an error that names the flag when they make an id. 6.0.0 threw a
`ReferenceError` there. Ids never fall back to `Math.random`.

If you bundle the CommonJS build of a schema for a browser with webpack, it now warns that it cannot resolve `crypto`.
The warning is harmless: a browser has Web Crypto, so that code never runs there.
