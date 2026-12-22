---
'@gentleduck/iam': patch
---

**Deleting a role on Redis takes it from every holder, behind an ioredis `keyPrefix` and on a Redis Cluster too.**
`deleteRole` found the role's grants with `KEYS` through the client. ioredis does not add its own `keyPrefix` to a `KEYS`
pattern, so with `new Redis(url, { keyPrefix })` the sweep found no grant at all. On a `Cluster`, ioredis sends `KEYS` to
one master, so only the grants stored there went. Nothing was reported. Every holder it missed kept the role id: a policy
that targets the id kept allowing them, and a role saved again under the id gave them its permissions. An app on one
Redis server without a client `keyPrefix` was not affected.

The sweep now lists the sets with `SCAN`, which does not hold the server the way `KEYS` does. It puts the client's
`keyPrefix` in the pattern and takes it off the keys it finds, and on a `Cluster` it scans every master. When it cannot be
sure it saw every set, for example when some slot belongs to a master the client has lost, it sweeps what it can reach
and reports through `onPolicyError`. If one master's `SCAN` fails, the others are still swept, and `deleteRole` then
rejects with that error. The stored keys are the same as in 6.0.0. A wrapper of your own is still asked through its
`keys`, which must answer every matching key on every node, named as its other methods take them. node-redis's cluster
client is not supported, and the docs now say so.

**Check after the upgrade.** If you deleted a role on 6.0.0 with an ioredis `keyPrefix` or on a Cluster, and no role has
been saved under its id since, call `deleteRole` again: it removes the grants the first call missed. If one has been
saved since, its former holders hold the new role too, so revoke the grants they should not have.
