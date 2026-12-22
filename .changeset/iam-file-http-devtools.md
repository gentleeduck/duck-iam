---
'@gentleduck/iam': patch
---

**The file adapter keeps the store's file mode.** A write renames a temp file over the store, and the temp file got the
process default mode. Under the usual umask of 022, a store kept at `0600` became `0644` after the first admin write, so
every local user could read its policies, roles and subject attributes. A write now gives the temp file the store's
mode, and a new store is created `0600`. This needs a driver with `stat` and `chmod`, which `node:fs/promises` has. A
driver without them works as before. Check the mode of your store file after you upgrade: if an earlier write widened
it, set it back with `chmod 600`, and the adapter keeps it from then on.

**The file adapter refuses a row whose id is not its key.** It reads policies and roles back by their key, and never
compared the key with the `id` inside the row. A role copied under a new key that kept the old `id` replaced the
original, so everyone who held that role got the copy's permissions. Such a row is now refused like a row that does
not parse. `onPolicyError` names its key, the read throws `IAM_UNREADABLE_POLICY` or `IAM_UNREADABLE_ROLE`, and every
check denies until the file is fixed. The adapter always writes a row under its own id, so only a hand edit can be
affected. Before you upgrade, check that each key under `policies` and `roles` in your store file equals the `id`
inside it.

**The HTTP adapter's `timeoutMs` covers the body.** It used to stop at the headers. A server that sent its headers and
then stalled held the check until the engine's `adapterTimeoutMs`, 5 seconds by default, and the read was not retried.
The timeout now runs until the body is read, so such a read is aborted at `timeoutMs`, retried like a request that got
no answer, and counted as a failure by the circuit breaker. A 4xx, or a body that is not JSON, is still an answer and is
not retried. If your `timeoutMs` is close to the time a large `listPolicies` takes to download, raise it.

**A blocked `IamMetricsPanel` reads nothing.** Without a development signal it rendered nothing, but it still called
`engine.stats.get()` and `metrics.snapshot()` once to fill its first render. It now checks first, as the other panels
do.
