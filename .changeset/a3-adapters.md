---
'@gentleduck/iam': patch
---

**The memory, file, HTTP and Redis adapters refuse an option they do not know.** This is a security weakness that 6.0.0
has. A misspelt option was dropped without a word: a memory seed under `polices` or `attribute` never stored the deny
policies or the bans, and a Redis tenant adapter given `prefix` for `keyPrefix` read and wrote the root's keys. Each
option is now read by name, a getter of a class included, and an unknown one throws `IAM_ENGINE_INVALID_CONFIG` with
the option as `field` and the nearest known one as `nearest`. A seed of `null` is refused too. An app must fix a
misspelt option and drop any extra key it passes.

**The memory adapter's seed refuses a record or a bag it would drop.** This is a security weakness that 6.0.0 has. An
`assignments` or `attributes` record, or a bag inside it, that was a `Map`, a class or built with `Object.create` lost
its entries with no error, so a seeded ban was gone, while `setSubjectAttributes` refused the same bag. The two records
must now be plain objects, and each bag gets the check `setSubjectAttributes` runs, so a nested value or a function in a
seeded bag throws `IAM_ATTRIBUTES_INVALID`. A test that seeds such a bag must seed a flat one, or stub
`getSubjectAttributes`.

**The HTTP adapter refuses headers it would drop or leak.** This is a security weakness that 6.0.0 has. It spread its
`headers`, so a token in a `Headers` object, a `Map`, a getter or an inherited field was never sent and every check
denied with nothing pointing at the headers. A value with a line break inside, such as a wrapped Basic value, was quoted
whole by Node's fetch into the error, which reached `healthCheck().lastError` and `onError`. `headers`, and what a
`headers` function returns, must now be a plain object of text whose names are HTTP tokens and whose values hold no line
break, control character or character above U+00FF, or the adapter throws `IAM_HTTP_OPTION_INVALID` with `field`
`headers` and sends nothing. Space and line breaks at either end are still taken off, as fetch does. A fetch error that
quotes a header value is refused the same way, with the value taken out, and one the adapter cannot read all the way
through is reported as a cleaned copy. An app that builds headers in a `Headers` object or a `Map` must pass a plain
object.

**An HTTP write has one deadline across all its tries.** This is a security weakness that 6.0.0 has. Each retry got a
fresh `timeoutMs`, and a `headers` function that hung was not timed, so a grant the engine had already reported as timed
out could reach the store after the caller's revoke, and the revoked grant stayed. A write now ends at `timeoutMs` from
its start, the clock is checked again after `headers` returns and before each try, and the backoff ends when the caller
stops waiting. With `timeoutMs: 0` a write is tried once; reads are retried as before. An app that relied on write
retries must set a `timeoutMs` above zero.

**The HTTP circuit breaker runs on a steady clock and a hung probe no longer holds it.** This is a weakness that 6.0.0
has. The cooldown ran on the wall clock, so a clock stepped back kept the breaker open and every check denied. With
`timeoutMs: 0` a half-open probe that never answered held the breaker, and every check was refused as half-open busy. A
probe still running after one cooldown now counts as failed, and its late answer is ignored. Nothing to change.

**The HTTP adapter takes an answer of exactly 4 MiB and an `allowedHosts` entry with the default port.** This is a
weakness that 6.0.0 has. An answer of exactly 4 MiB was refused, though the docs say only one over 4 MiB is, and an entry
such as `host:443` never matched, so construction refused its own host. Nothing to change.

**The HTTP adapter measures a revoke URL as fetch sends it and echoes no dotted id.** This is a weakness that 6.0.0 does
not have. The 8 KiB guard counted an apostrophe or a CJK character in a scope by its length before encoding, so a grant
it accepted could need a revoke URL of about 10 KiB that a default nginx refuses. An all-dots id is now refused with its
`length` in the error, not the id itself; this part 6.0.0 has. A grant over the limit is refused when it is made.

**A file store saved with a byte-order mark is read.** This is a weakness that 6.0.0 has. A store saved by an editor
that adds a BOM was refused as `IAM_FILE_STORE_CORRUPT`, so every check denied, with a message about an invisible
character. One leading BOM is now taken off, and a store that is still no JSON says a BOM or UTF-16 can be the cause.
Nothing to change.

**A stored row that gives a key twice is refused.** This is a security weakness that 6.0.0 has. In a hand-edited file
store a second `"alice"` under `assignments` replaced the first without a report, so a grant appended below an old
suspension lifted it, and the next write erased the lost entry from disk. A file store with a key given twice now throws
`IAM_FILE_STORE_CORRUPT` (`reason: 'parse-failed'`, `got: 'duplicate key'`), and a Redis policy, role or attribute
blob that does is read as unreadable. An app must remove the duplicate by hand.

**A file store key the adapter does not keep is refused.** This is a security weakness that 6.0.0 has. An assignment
entry with another key, such as `expiresAt` or a misspelt `Scope`, loaded as a grant at no scope that never ends, and the
next write erased the key. Such an entry is now a corrupt row, and a top-level key the store does not hold throws
`IAM_FILE_STORE_CORRUPT` (`got: 'unknown key'`). A store with a `$schema` key or notes of its own must drop them.

**A partial attribute write onto a bag that does not read is refused.** This is a security weakness that 6.0.0 has. In
the file and Redis adapters a write of any key onto a corrupt bag, such as a nested value 6.0.0 stored or a hand edit,
merged onto `{}`, so keys such as `suspended` were dropped and a suspended user was let in. Such a write now throws,
unless it names every key that does not read, which repairs the bag. A bag that is no object, gives a key twice or does
not parse must be repaired by hand.

**Redis merges attributes in one compare-and-set script.** This is a security weakness that 6.0.0 has.
`setSubjectAttributes` read, merged and wrote in separate commands, so a suspension written meanwhile, even by a Lua
script as redis.mdx advised, was overwritten. With `eval`, the merge now writes only if the blob is still the one it
read, and tries again up to five times. Without `eval`, or when the server refuses it, the adapter reads again just
before its write and warns once that the race is open until restart. Give the client `eval` and its Redis user `+eval`.

**A Redis `keyPrefix` with `assignments:` in it is refused.** This is a security weakness that 6.0.0 has. An adapter at
`iam:` sweeps `iam:assignments:*` when it deletes a role, so a tenant adapter at `iam:assignments:` lost its grants of a
role with the same id to the root's `deleteRole`. Such a prefix now throws `IAM_ENGINE_INVALID_CONFIG` with `field`
`keyPrefix`. A tenant named `assignments` needs another id or another prefix.

**A file store that is gone after it was read is refused.** This is a security weakness that 6.0.0 does not have. A
store replaced by `rm` then `cp` read as empty in the gap, so a policy list cached then held no deny policies beside the
cached roles, and a suspended user was let in for a `cacheTTL`. Once the adapter has read the file, a missing file throws
`IAM_FILE_READ_FAILED` with `code` `ENOENT` until it is back. A deploy must replace the store by a rename, never by
removing it first.

**The file adapter keeps its store's folder and links in place.** This is a security weakness that 6.0.0 has. The
folder its first write made was 0777 under umask 0, so another local user could replace the store; it is now made 0700.
A store path that was a link to a file became a plain file at the first write, so the next deploy of the linked file
brought back every revoked grant; a write now goes through the link to its target. A `rootDir` not made yet under a
linked folder, such as `/var` on macOS, refused every write until restart; it now resolves the nearest folder that is
there. An app that needs the store's folder open to others must set its mode itself.

**Two file adapters over one store spelled two ways share one state.** This is a security weakness that 6.0.0 does not
have. Adapters in one process share a store's state, but by the path as written, so a link, a case-insensitive volume or
`//` gave two states and two queues, and one's write could put back a grant the other revoked. They are now matched by
the file's resolved path, found again until the file is there and at each write. A file store must still have one
writing process.

**The file store is indented only near its top.** This is a weakness that 6.0.0 has. On Bun a role or policy whose
metadata was nested 30,000 levels deep was saved, and the indented JSON made the file 1.8 GB. Indentation now stops at
depth 12; an ordinary store is written byte for byte as before. Nothing to change.

**Copy and JSON errors from another realm are refused as rows, not thrown.** This is a weakness that 6.0.0 has in
another form: it answered 500 for a too-deep row on every runtime. On the edge runtime the error came from another realm,
so `instanceof RangeError` failed and the admin handlers answered 500, not the coded 400 of a refused row. Nothing to
change.

**SQL saves refuse whole numbers from 2^63 up to 1e21.** This is a weakness that 6.0.0 does not have. Such a number
whose digits end in zeros, such as `1e20`, passed the check that MySQL's JSON column and Prisma's query engine keep a
number as written, though they keep it as no 64-bit integer. A policy or role holding one is now refused. An app must
store such a number as text.

**An adapter `onPolicyError` whose promise rejects is logged.** This is a weakness that 6.0.0 has. A handler that
returned a rejected promise, as an arrow that returns a pager client's promise does, left a rejection nobody handled,
which ends the process on Node and Deno. The rejection is now logged with `console.error`. Nothing to change.
