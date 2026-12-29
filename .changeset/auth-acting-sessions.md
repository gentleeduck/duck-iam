---
'@gentleduck/auth': patch
---

**An impersonation ends when its operator is signed out or gone.** An impersonation's session belongs to the person
acted as, so signing the operator out everywhere never reached it, and an operator who was deleted or banned that way
kept acting as the customer until the window closed. Now `sessions.revokeAllForIdentity`, `revokeAllForIdentities`,
`revokeAllExcept` and a change of the operator's credentials end every impersonation the operator holds, with
`session.revoked` and `identity.impersonation.ended` (`endedBy: 'revoke'`). `resolveSession` refuses an impersonation
whose operator is soft-deleted or erased and deletes its row, on every transport, and `flows.impersonate` refuses an
operator who is gone.

The session store contract gains `listActingBy(realIdentityId, ctx?)`, the sessions an identity acts in as someone
else, held to the tenant as `listByIdentity` is. The memory, Redis, Valkey and Drizzle stores have it. A session store
of your own must add it before you upgrade: without it, `flows.impersonate` throws `AUTH_MISCONFIGURED`, and nothing
else changes. The Drizzle stores read it with a scan of the sessions that carry `actingAs`, which only a sign-out asks
for. The Redis store keeps an index for it, which an impersonation opened before the upgrade joins on its next write.

**An impersonation cannot change the account's factors or step itself up.** An operator acting as a customer could
enroll a TOTP or another factor on the customer's account, then complete a step-up with it: the session reached AAL 2,
passed every gate that asks for one, and the customer was locked out by a factor only the operator held. Now every call
that takes a `session` to gate a factor or credential change (MFA enrollment and removal, backup codes, passkeys,
passwords, API keys, provider links, remembered devices) refuses an acting session with `AUTH_IMPERSONATE_FORBIDDEN`,
even on an account with no second factor. `flows.completeStepUp` refuses it before it reads the code, a `step-up`
rotation refuses it, and `flows.checkStepUp` answers `satisfied: false` with no methods. Releasing an impersonation
also ends every other row of it, such as one an earlier step-up kept.

A support tool that changed a customer's credentials from inside an impersonation now gets
`AUTH_IMPERSONATE_FORBIDDEN`. Move that change to an admin path outside the impersonation.
