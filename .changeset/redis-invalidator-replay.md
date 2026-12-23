---
'@gentleduck/iam': patch
---

**A second invalidation in the same millisecond is no longer dropped as a replay.** With `secret` set, the Redis
invalidator signs every envelope, and each node applies a signature once. The signed payload had no nonce, so one event
published twice in the same millisecond was signed alike, and every peer dropped the second publish as a replayed
envelope. Ordinary admin writes do that, such as revoking two roles of one person in a row, or assigning a new role and
revoking the old one. A peer that had read the person between the two writes kept the state after the first one, a
revoked role included, until its `cacheTTL` ran out. The publisher also logged its own echo as a replay.

Every signed envelope now carries a `nonce` of 16 random bytes in its payload, so no two publishes share a signature.
Receivers never read it and verify the payload as it arrives. Nodes on 5.13 and 6.0.0 accept the new envelopes and this
release accepts theirs, so a rolling upgrade needs no flag. Until every node is upgraded, an old node's two identical
publishes in one millisecond still count as one. A `replayed envelope (this signature was already applied)` drop while
old nodes remain can be that case.

**Two invalidators on one channel each report their own drops.** The 60-second window that coalesces drop reports was
kept for the whole process, per channel. With two invalidators on one channel, such as one per engine, the first to drop
a message used up the window, and the other's `onMessageDropped` heard nothing for 60 seconds. Each invalidator now keeps
its own windows, one for inbound drops and one for publish failures, on the same schedule. Without the hook, such a
process now logs one warning per invalidator instead of one per channel.

**A captured envelope with its signature spelled another way is no longer applied again.** This is a weakness of 6.0.0.
The replay check remembered each signature as it arrived, but one signature can be spelled in many ways that all verify.
Hex reads `A-F` as `a-f`, and `Buffer.from(sig, 'hex')` reads a character above U+00FF by its low byte, so U+0161 reads
as `a`, and about 248 characters read as each digit. Each spelling counted as a new signature, and there are far more of
them than anyone could send, so anyone who can publish on the channel could apply one captured envelope again as often
as they could send it inside the 30-second window, without the secret. The cap of 5,000 signatures per node bounded the
memory this took, not the number of copies. It affected every app that sets `secret`. An envelope only clears caches, so
the cost was load on the store, never a wrong allow. A `sig` that is not 64 hex digits is now dropped as
`signature mismatch` before the HMAC is computed, and the check remembers the signature as the node computes it, so a
copy with its `sig` in another letter case is dropped as `replayed envelope (this signature was already applied)`. Nodes
on 6.0.0 and this release send lower-case hex and keep accepting each other's envelopes, so nothing changes in a rolling
upgrade. If such drops come in volume, someone is repeating captured envelopes on your channel: tighten the Redis ACL.

**A copy of an envelope from a node whose clock runs ahead is no longer applied again.** This is a weakness of 6.0.0. A
node remembered each signature for 30 seconds after it arrived, but it checks the window against the envelope's `ts`. An
envelope from a node whose clock ran 10 seconds ahead still passed the window for 40 seconds after it arrived, so a copy
sent in the last 10 of them was applied again, without the secret. The further ahead the clock, up to the 30 seconds the
window allows, the longer that gap. A node now keeps each signature until its envelope can no longer pass the window: 30
seconds after its `ts` or after it arrived, whichever is later. As above, the cost was load on the store, never a wrong
allow. Kept longer, the signatures of envelopes from a clock running ahead fill the cap of 5,000 a little sooner. Past
the cap the oldest signature goes, as in 6.0.0, and a copy of it still inside its window is applied again: one more
cache clear. Refusing new envelopes instead would leave caches stale.
