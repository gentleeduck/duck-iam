import { type Answer, answer, orNull } from '~/core/answer'
import type { Events } from '~/core/events/events.types'
import { randomToken, sha256 } from '../crypto'
import { AuthError } from '../errors'
import type { Identities } from '../identities/identities.types'
import { isFiniteNumber } from '../predicates/predicates'
import { ALL_TENANTS } from '../tenant/tenant'
import type { TenantContext } from '../tenant/tenant.types'
import { DEFAULT_SESSION_CONFIG, SESSION_COLUMN_CAPS } from './sessions.constants'
import { isFactorMethod, type Sessions } from './sessions.types'

/** Which rotations carry an open impersonation window across. Keyed by purpose, so a new one is a build
 *  error until someone decides. `step-up` is refused for an impersonation before this is read; it stays `true` so
 *  that, were the refusal lost, the window would carry over rather than drop and hand the operator the customer's
 *  own session. */
const ACTING_AS_SURVIVES_ROTATION: Record<Sessions.RotateInput['purpose'], boolean> = {
  'credential-change': true,
  drift: true,
  'guest-promotion': false,
  'impersonate-release': false,
  'impersonate-start': false,
  're-auth': false,
  'sign-up': false,
  signin: false,
  'step-down': true,
  'step-up': true,
}

/** Every privilege-changing transition routes through {@link SessionsImpl.rotateOrCreate}, so the
 *  fixation discipline lives in one place. */
export class SessionsImpl {
  private readonly _cfg: Sessions.Cfg

  constructor(
    private readonly _store: Sessions.Store,
    private readonly _events: Events.IBus,
    private readonly cfg?: Partial<Sessions.Cfg>,
  ) {
    this._cfg = {
      ttlMs: this.cfg?.ttlMs ?? DEFAULT_SESSION_CONFIG.ttlMs,
      absoluteTtlMs: this.cfg?.absoluteTtlMs ?? DEFAULT_SESSION_CONFIG.absoluteTtlMs,
      freshnessMs: this.cfg?.freshnessMs ?? DEFAULT_SESSION_CONFIG.freshnessMs,
      // Spread rather than defaulted: unset has to stay unset, because the field's absence is what means
      // "no cap" and any number here would be a cap nobody asked for.
      ...(this.cfg?.maxSessionsPerIdentity !== undefined && {
        maxSessionsPerIdentity: this.cfg.maxSessionsPerIdentity,
      }),
    }
    // NaN, which `Number()` makes of an unset variable, dates every session unreadably, so each one is
    // expired on arrival, and lifts the cap.
    for (const key of ['ttlMs', 'absoluteTtlMs', 'freshnessMs'] as const) {
      if (!Number.isFinite(this._cfg[key]) || this._cfg[key] <= 0) {
        throw new AuthError('AUTH_MISCONFIGURED', {
          detail: `sessions: ${key} must be a finite positive number (got ${this._cfg[key]})`,
        })
      }
    }
    const cap = this._cfg.maxSessionsPerIdentity
    if (cap !== undefined && !(Number.isInteger(cap) && cap > 0)) {
      throw new AuthError('AUTH_MISCONFIGURED', {
        detail: `sessions: maxSessionsPerIdentity must be a whole number above 0 (got ${cap})`,
      })
    }
  }

  /** `session.id` is the hashed row key, `sid` the plaintext for `Transport.issue()`; only the sha-256
   *  of it is ever stored, and the same holds for `csrfToken`.
   *  On the memory and redis stores, raises `AUTH_STALE_WRITE` when the identity's sessions were revoked
   *  wholesale while this one was being minted; the Drizzle stores let it through. Not retried here: the
   *  point of the refusal is that a revoke stops a session minted before it, and re-stamping the clock to
   *  get past it would undo exactly that. Whether to attempt the sign-in again is the caller's. `createdAt`
   *  is read from the clock below, so the re-mint `rotateOrCreate` does straight after its own sweep is
   *  never the one refused. */
  async create(input: Sessions.MintInput): Promise<{ session: Sessions.Me; sid: string; csrfToken: string }> {
    const minted = await this._mint(input)
    await this._enforceCap(minted.session)
    return minted
  }

  private async _mint(input: Sessions.MintInput): Promise<{ session: Sessions.Me; sid: string; csrfToken: string }> {
    // Real flows mint 1 to 3; the cap is so a buggy caller cannot bloat the JSON column.
    if (!Array.isArray(input.factors) || input.factors.length > 16) {
      throw new AuthError('AUTH_MISCONFIGURED', {
        detail: 'sessions.create: factors must be an array <=16',
      })
    }
    // Contents, not just the shape: the Redis reader drops an unlisted method and replaces an unreadable
    // `completedAt`, so an unchecked row would not read back intact.
    for (const f of input.factors) {
      if (
        typeof f !== 'object' ||
        f === null ||
        !('method' in f && isFactorMethod(f.method)) ||
        !('completedAt' in f && f.completedAt instanceof Date && Number.isFinite(f.completedAt.getTime()))
      ) {
        throw new AuthError('AUTH_MISCONFIGURED', {
          detail: 'sessions.create: each factor must be { method: FactorMethod, completedAt: Date }',
        })
      }
    }
    // Refused here, where it can be named, rather than by every later read of it.
    if (input.actingAs) {
      const startedAt = input.actingAs.startedAt?.getTime() ?? Number.NaN
      const expiresAt = input.actingAs.expiresAt?.getTime() ?? Number.NaN
      if (!(expiresAt > Date.now()) || !(expiresAt > startedAt)) {
        throw new AuthError('AUTH_INVALID_PARAMETERS', {
          detail: 'sessions.create: actingAs must open before it closes, and close in the future',
        })
      }
      // SECURITY: the row belongs to the person acted as, so only `listActingBy` finds it under the operator. On a
      // store without it, signing the operator out everywhere would leave the impersonation live.
      if (typeof this._store.listActingBy !== 'function') {
        throw new AuthError('AUTH_MISCONFIGURED', {
          detail:
            'sessions.create: the session store has no listActingBy, so signing an operator out could not end ' +
            'an impersonation; add it to the store',
        })
      }
    }
    // Both only ever shorten, so one that cannot be read is refused rather than dropped for the full TTL.
    if (input.ttlMs !== undefined && !(isFiniteNumber(input.ttlMs) && input.ttlMs > 0)) {
      throw new AuthError('AUTH_INVALID_PARAMETERS', { detail: 'sessions.create: ttlMs must be a positive number' })
    }
    if (
      input.maxExpiresAt !== undefined &&
      !(input.maxExpiresAt instanceof Date && Number.isFinite(input.maxExpiresAt.getTime()))
    ) {
      throw new AuthError('AUTH_INVALID_PARAMETERS', { detail: 'sessions.create: maxExpiresAt must be a valid Date' })
    }
    const sid = randomToken(32)
    const csrfToken = randomToken(32)
    const now = Date.now()
    const nowDate = new Date(now)
    const capMs = input.ttlMs === undefined ? Number.POSITIVE_INFINITY : now + input.ttlMs
    const maxExpiresAtMs = input.maxExpiresAt === undefined ? Number.POSITIVE_INFINITY : input.maxExpiresAt.getTime()
    const session: Sessions.Me = {
      id: sha256(sid),
      identityId: input.identityId,
      kind: input.kind,
      aal: input.aal,
      factors: input.factors,
      tenantId: input.tenantId ?? null,
      // Truncated, so a hostile header cannot bloat the row.
      ip: typeof input.ip === 'string' && input.ip.length > 0 ? input.ip.slice(0, SESSION_COLUMN_CAPS.ip) : null,
      userAgent:
        typeof input.userAgent === 'string' && input.userAgent.length > 0
          ? input.userAgent.slice(0, SESSION_COLUMN_CAPS.userAgent)
          : null,
      fingerprint:
        typeof input.fingerprint === 'string' && input.fingerprint.length > 0
          ? input.fingerprint.slice(0, SESSION_COLUMN_CAPS.fingerprint)
          : null,
      actingAs: input.actingAs ?? null,
      csrfHash: sha256(csrfToken),
      createdAt: nowDate,
      updatedAt: nowDate,
      rotatedAt: nowDate,
      expiresAt: new Date(Math.min(now + this._cfg.ttlMs, maxExpiresAtMs, capMs)),
      absoluteExpiresAt: new Date(Math.min(now + this._cfg.absoluteTtlMs, maxExpiresAtMs, capMs)),
      fresh: input.fresh !== false,
    }

    await this._store.create(session)
    await this._events.emit('session.created', { session, identity: input.identity ?? null })
    return { session, sid, csrfToken }
  }

  /** Revokes the oldest live sessions of `fresh`'s kind over `maxSessionsPerIdentity`. Runs after the write, never
   *  before it: evicting first would drop a live session and then, if the mint failed, leave no replacement. An
   *  expired row signs nothing in, so it neither counts nor saves a live device from eviction, and `fresh` is never
   *  its own victim. */
  private async _enforceCap(fresh: Sessions.Me): Promise<void> {
    const cap = this._cfg.maxSessionsPerIdentity
    if (cap === undefined || !fresh.identityId) return
    const now = Date.now()
    const others = (await this._store.listByIdentity(fresh.identityId, ALL_TENANTS)).filter(
      // One kind at a time: an m2m exchange's row, whose JWT resolves without it, evicted its owner's browser sessions.
      (s) => s.id !== fresh.id && s.kind === fresh.kind && !isSessionExpired(s, now),
    )
    const excess = others.length + 1 - cap
    if (excess <= 0) return
    const doomed = others.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime()).slice(0, excess)
    await this.revokeByHashes(doomed.map((s) => s.id))
  }

  /** One code path for every transition that changes a session's identity, AAL or privilege, so
   *  fixation is structurally impossible to forget. */
  async rotateOrCreate(input: Sessions.RotateInput): Promise<{ session: Sessions.Me; sid: string; csrfToken: string }> {
    // Read before any branch sweeps it: `credential-change` deletes the row below and its marker is the
    // only copy of the window. Inheriting never extends, since the window's own `expiresAt` comes with it.
    const previousSid = input.previousSid
    const prevHash =
      typeof previousSid === 'string' && previousSid.length > 0 && previousSid.length <= 4096
        ? sha256(previousSid)
        : null
    const prev = prevHash === null ? null : await orNull(this._store.getByHash(prevHash))
    // SECURITY: an impersonation starts from a live session of the operator's. One the caller names that is gone was
    // signed out, and listing what the operator acts in has already run or is about to find nothing.
    if (input.purpose === 'impersonate-start' && input.previousSid !== undefined && !prev) {
      throw new AuthError('AUTH_UNAUTHENTICATED')
    }
    // SECURITY: an impersonation stays at the level it opened with. A step-up raised it on a factor the operator
    // enrolled on the customer's account, and kept the row it replaced live beside it.
    if (input.purpose === 'step-up' && (prev?.actingAs || input.actingAs)) {
      throw new AuthError('AUTH_IMPERSONATE_FORBIDDEN', { reason: 'an impersonation cannot be stepped up' })
    }
    // A promotion hands the row's device baseline to a new identity, which is only a guest's to hand over.
    if (input.purpose === 'guest-promotion' && prev && prev.kind !== 'guest') {
      throw new AuthError('AUTH_INVALID_PARAMETERS', { detail: 'guestSid names a session that is not a guest' })
    }
    // A fresh row on every drift let a stolen session pass a freshness gate, and outlive its absolute cap,
    // by changing address.
    let drifted: Pick<Sessions.MintInput, 'fresh' | 'ttlMs'> = {}
    if (input.purpose === 'drift') {
      const now = Date.now()
      if (!prev) throw new AuthError('AUTH_SESSION_REVOKED', { reason: 'no session for that sid' })
      if (isSessionExpired(prev, now)) {
        throw new AuthError('AUTH_SESSION_EXPIRED', { expiredAt: expiredAtMs(prev, now) })
      }
      const remainingMs = deadlineMs(prev.absoluteExpiresAt) - now
      drifted = { fresh: false, ttlMs: Math.min(input.ttlMs ?? remainingMs, remainingMs) }
    }
    const minted = {
      ...input,
      ...drifted,
      // The client holding the previous sid is the one re-issued, so its baseline carries over unless the
      // caller brings the request's own; `||`, since `create` stores an empty one as none. Without a
      // baseline the hijack policy softens every drift.
      ip: input.ip || prev?.ip,
      userAgent: input.userAgent || prev?.userAgent,
      fingerprint: input.fingerprint || prev?.fingerprint,
      ...(input.actingAs === undefined &&
        prev?.actingAs &&
        ACTING_AS_SURVIVES_ROTATION[input.purpose] && { actingAs: prev.actingAs }),
    }
    if (input.purpose === 'credential-change') {
      if (input.identityId) {
        const identityId = input.identityId
        const doomed = await this._store.listByIdentity(identityId, ALL_TENANTS)
        await this._store.deleteAllForIdentity(identityId, ALL_TENANTS)
        await Promise.all(doomed.map((s) => this._events.emit('session.revoked', { sessionId: s.id, identityId })))
        // What the old credential opened includes the impersonations started from it, listed only now, as
        // `revokeAllForIdentity` explains.
        await this._endActingBy(identityId, ALL_TENANTS)
      }
      // A guest has no identity to sweep; it still mints and rotates.
      const fresh = await this.create(minted)
      await this._events.emit('session.rotated', {
        session: fresh.session,
        ...(input.previousSid !== undefined && { previousSessionId: sha256(input.previousSid) }),
      })
      return fresh
    }

    // The cap is enforced once `prev` is settled: counted while it still stood, the row being replaced cost
    // the person another device, and a step-up whose `prev` it evicted failed with no session left.
    const fresh = await this._mint(minted)
    if (input.purpose === 'impersonate-start' && prev) await this._refuseIfSignedOut(prev, fresh.session)
    // Only a row that exists: a stale cookie names none, and its revoke would be an audit event for nothing.
    if (prev) {
      switch (input.purpose) {
        case 'signin':
        case 're-auth':
        case 'drift':
        case 'guest-promotion':
        case 'sign-up':
        case 'step-down':
        case 'impersonate-start':
        case 'impersonate-release':
          await this._store.delete(prev.id)
          await this._events.emit('session.revoked', { sessionId: prev.id, identityId: prev.identityId })
          break
        case 'step-up': {
          // Downgraded, not deleted, so long-lived tabs keep working at the prior AAL with
          // `fresh: false`. A privileged op has to step up again. Reuses the row read above.
          await this._store.update(prev.id, { aal: prev.aal, fresh: false })
          break
        }
        default: {
          // A new purpose without a revocation decision is a build error, not a silent no-op.
          const _exhaustive: never = input.purpose
          throw new AuthError('AUTH_MISCONFIGURED', {
            detail: `sessions.rotateOrCreate: unhandled purpose '${String(_exhaustive)}'`,
          })
        }
      }
      await this._events.emit('session.rotated', { session: fresh.session, previousSessionId: prev.id })
      await this._enforceCap(fresh.session)
      return fresh
    }
    await this._events.emit('session.rotated', { session: fresh.session })
    await this._enforceCap(fresh.session)
    return fresh
  }

  /** Deletes `started` and throws `AUTH_UNAUTHENTICATED` when the operator session it started from is gone.
   *  SECURITY: a sign-out of the operator that ran between this start reading `prev` and writing `started` listed
   *  what the operator acts in before `started` was there, and a SQL store keeps no revoke mark to refuse the write.
   *  Looked at once `started` is written, either the sign-out deletes `prev` after this and then finds `started`,
   *  or this finds `prev` gone. */
  private async _refuseIfSignedOut(prev: Sessions.Me, started: Sessions.Me): Promise<void> {
    if (await orNull(this._store.getByHash(prev.id))) return
    await this._store.delete(started.id)
    throw new AuthError('AUTH_UNAUTHENTICATED')
  }

  /** Answers the row that went, so a caller can name the device. A session already gone throws, so
   *  `orNull()` is how a caller asks for a repeat revoke to read as the no-op it is. */
  revoke(sid: string): Answer.Me<Sessions.Me> {
    return answer(() => {
      assertSid(sid)

      return this._revoke(sha256(sid))
    })
  }

  /** {@link SessionsImpl.revoke} for a caller holding the stored hash rather than the plaintext SID. */
  revokeByHash(sessionId: string): Answer.Me<Sessions.Me> {
    return answer(this._revoke(sessionId))
  }

  private async _revoke(hash: string): Promise<Sessions.Me> {
    const s = await this._store.getByHash(hash)
    await this._store.delete(s.id)
    await this._events.emit('session.revoked', { sessionId: s.id, identityId: s.identityId })
    if (s.actingAs) {
      await this._events.emit('identity.impersonation.ended', {
        endedBy: 'revoke',
        realIdentityId: s.actingAs.realIdentityId,
        sessionId: s.id,
        targetIdentityId: s.identityId,
      })
    }

    return s
  }

  /** Removes every row `ctx` reaches, as {@link Sessions.Store.listByIdentity} does, and every row the identity acts
   *  in as someone else there, and answers the ones that were live, so "signed out of 4 devices" needs no second
   *  query.
   *  SECURITY: an impersonation's row belongs to the person acted as, so an operator signed out everywhere, banned
   *  or deleted that way kept acting as the customer until the window closed. */
  async revokeAllForIdentity(identityId: string, ctx?: TenantContext): Promise<Sessions.Me[]> {
    const all = await this._store.listByIdentity(identityId, ctx)
    // SECURITY: the identity's own sessions go first and its impersonations are listed after. Listed first, one
    // started from a session that was still live between the list and the delete outlived the sign-out. Started
    // after the delete it has no session to start from, and `rotateOrCreate` looks again once it is written. A
    // store that cannot list the impersonations still signs the identity out before the failure is thrown.
    await this._store.deleteAllForIdentity(identityId, ctx)
    await Promise.all(all.map((s) => this._events.emit('session.revoked', { sessionId: s.id, identityId })))
    const acting = await this._endActingBy(identityId, ctx)
    const now = Date.now()
    return [...all, ...acting].filter((s) => !isSessionExpired(s, now))
  }

  /** Ends every row `identityId` acts in as someone else, held to `ctx`, and answers the ones the store removed.
   *  None on a store without {@link Sessions.Store.listActingBy}, which `create` refuses to open an impersonation
   *  on. Called only once the identity's own sessions are gone, as `revokeAllForIdentity` explains. */
  private async _endActingBy(
    identityId: string,
    ctx: TenantContext | undefined,
    keep?: string,
  ): Promise<Sessions.Me[]> {
    const rows = ((await this._store.listActingBy?.(identityId, ctx)) ?? []).filter((s) => s.id !== keep)
    return this._endActing(rows)
  }

  /** Ends the impersonations behind `rows` as a revoke does, and answers the rows the store removed. */
  private async _endActing(rows: Sessions.Me[]): Promise<Sessions.Me[]> {
    if (rows.length === 0) return []
    const gone = new Set((await this._store.deleteMany(rows.map((s) => s.id))).map((s) => s.id))
    const ended = rows.filter((s) => gone.has(s.id))
    for (const s of ended) {
      await this._events.emit('session.revoked', { identityId: s.identityId, sessionId: s.id })
      if (s.actingAs) {
        await this._events.emit('identity.impersonation.ended', {
          endedBy: 'revoke',
          realIdentityId: s.actingAs.realIdentityId,
          sessionId: s.id,
          targetIdentityId: s.identityId,
        })
      }
    }
    return ended
  }

  /**
   * SECURITY: the deadline gate is here rather than in the store, which only knows "the row under this key". Two
   * callers hand the answer straight to `rotateOrCreate`, so without it an expired sid is resurrected.
   * `fresh` is recomputed from `rotatedAt` for the same reason.
   */
  getBySid(sid: string): Answer.Me<Sessions.Me> {
    return answer(async () => {
      assertSid(sid)
      const session = await this._store.getByHash(sha256(sid))
      const now = Date.now()
      if (isSessionExpired(session, now)) {
        // A row nobody can use should not wait for `gc` to come round to it, as in `resolveBySid`.
        // Cleanup, not the gate: the refusal below is already decided and `gc` sweeps the row either way.
        // Awaited bare, a failed delete threw AUTH_ADAPTER_FAILED in its place — and that code is not in
        // `ABSENT`, so `resolveSession().orNull()` rethrew it and an expired session read as a 500.
        await this._store.delete(session.id).catch(() => {})
        await this._events.emit('session.expired', {
          identityId: session.identityId,
          reason: expiredReason(session, now),
          sessionId: session.id,
        })
        throw new AuthError('AUTH_SESSION_EXPIRED', { expiredAt: expiredAtMs(session, now) })
      }
      // Every caller of this is a privilege gate, and the window was enforced only in `resolveBySid`.
      if (session.actingAs && isImpersonationWindowClosed(session.actingAs, now)) {
        await this._store.delete(session.id).catch(() => {})
        await this._events.emit('session.expired', {
          identityId: session.identityId,
          reason: 'impersonation',
          sessionId: session.id,
        })
        await this._events.emit('identity.impersonation.ended', {
          endedBy: 'expiry',
          realIdentityId: session.actingAs.realIdentityId,
          sessionId: session.id,
          targetIdentityId: session.identityId,
        })
        throw new AuthError('AUTH_IMPERSONATE_WINDOW_CLOSED', { closedAt: windowClosedAtMs(session.actingAs, now) })
      }

      return { ...session, fresh: isSessionFresh(session, now, this._cfg.freshnessMs) }
    })
  }

  /** Extends `expiresAt` without rotating the SID; `fresh` still decays from `rotatedAt`.
   *  `resolveSession` calls it once less than half the TTL is left.
   *  SECURITY: guarded, because a host may issue one on every authenticated request and `fresh` is the
   *  flag a sensitive operation re-authenticates on. Unguarded, a `touch` reading just before a
   *  credential-change wrote `fresh: false` put `true` back on top of it, so the password change that was
   *  meant to force a re-auth was undone by the next request the browser made. Retried once; a second
   *  conflict is genuine contention and is the caller's to see. */
  touch(sid: string): Answer.Me<Sessions.Me> {
    return answer(async () => {
      assertSid(sid)
      for (let attempt = 0; ; attempt++) {
        const s = await this._store.getByHash(sha256(sid))
        const now = Date.now()
        // Fail closed on either deadline, so `touch` cannot revive what `resolveBySid` would reject.
        if (isSessionExpired(s, now)) {
          // Cleanup, not the gate, as in `getBySid`.
          await this._store.delete(s.id).catch(() => {})
          await this._events.emit('session.expired', {
            identityId: s.identityId,
            reason: expiredReason(s, now),
            sessionId: s.id,
          })
          throw new AuthError('AUTH_SESSION_EXPIRED', { expiredAt: expiredAtMs(s, now) })
        }
        if (s.actingAs && isImpersonationWindowClosed(s.actingAs, now)) {
          await this._store.delete(s.id).catch(() => {})
          await this._events.emit('session.expired', {
            identityId: s.identityId,
            reason: 'impersonation',
            sessionId: s.id,
          })
          await this._events.emit('identity.impersonation.ended', {
            endedBy: 'expiry',
            realIdentityId: s.actingAs.realIdentityId,
            sessionId: s.id,
            targetIdentityId: s.identityId,
          })
          throw new AuthError('AUTH_IMPERSONATE_WINDOW_CLOSED', { closedAt: windowClosedAtMs(s.actingAs, now) })
        }
        // The guard above rejected everything else, so the cap below is a real number and never `NaN`.
        const absoluteExpiresAtMs = deadlineMs(s.absoluteExpiresAt)
        // Not redundant given the mint-time cap: `create` is public and takes `actingAs` with no `ttlMs`.
        const windowMs = s.actingAs ? deadlineMs(s.actingAs.expiresAt) : Number.POSITIVE_INFINITY
        const newExpiresAt = new Date(Math.min(absoluteExpiresAtMs, now + this._cfg.ttlMs, windowMs))

        try {
          return await this._store.update(
            s.id,
            { expiresAt: newExpiresAt, fresh: isSessionFresh(s, now, this._cfg.freshnessMs) },
            s.updatedAt,
          )
        } catch (err) {
          if (attempt > 0 || !(err instanceof AuthError) || err.code !== 'AUTH_STALE_WRITE') throw err
        }
      }
    })
  }

  /** Every live session for an identity, for an "active devices" view. An expired row, which the store keeps
   *  until `gc` sweeps it, is left out.
   *  `csrfHash` is stripped, as it is at every `/session` endpoint and in the GDPR export: this row is
   *  built to be handed to the person it belongs to, and the browser holds the plaintext in its cookie
   *  and never needs the hash. The store's `listByIdentity` still answers whole rows, which is what the
   *  revoke and concurrency paths read.
   *  WARN: identities are global, so `ALL_TENANTS` shows tenant A the same person's tenant B sessions, IP and
   *  user-agent included. */
  async listForIdentity(identityId: string, ctx?: TenantContext): Promise<Sessions.Public[]> {
    const rows = await this._store.listByIdentity(identityId, ctx)
    const now = Date.now()
    return rows.filter((row) => !isSessionExpired(row, now)).map(({ csrfHash: _csrfHash, ...view }) => view)
  }

  /** The caller schedules it, under a leader lock in a distributed deployment. */
  async gc(): Promise<{ deleted: number }> {
    const result = await this._store.gc(Date.now())
    // One aggregate emit: the store answers a count, not the rows, so there are no ids to name. Silent
    // when it took nothing, or a gauge keyed on this would see a stream of zero-sized sweeps.
    if (result.deleted > 0) await this._events.emit('session.expired', { count: result.deleted, reason: 'gc' })
    return result
  }

  /** Mints a session carrying no identity, for a caller who has not signed in yet. */
  async createGuest(
    opts: { tenantId?: string; ip?: string; userAgent?: string } = {},
  ): Promise<{ session: Sessions.Me; sid: string; csrfToken: string }> {
    return this.create({
      identityId: null,
      kind: 'guest',
      aal: 1,
      factors: [],
      tenantId: opts.tenantId ?? null,
      ip: opts.ip ?? null,
      userAgent: opts.userAgent ?? null,
    })
  }

  /** The SID rotates, so anything the guest owned has to move by identity. */
  async promoteGuest(input: {
    guestSid: string
    identityId: string
    factors: Sessions.Factor[]
    aal: Sessions.AAL
    tenantId?: string
    ip?: string
    userAgent?: string
    /** Passthrough for a caller that already holds the row. */
    identity?: Identities.Me | null
    /** Carried over, so guest device-binding survives promotion. */
    fingerprint?: string | null
    actingAs?: Sessions.ActingAs | null
  }): Promise<{ session: Sessions.Me; sid: string; csrfToken: string }> {
    return this.rotateOrCreate({
      purpose: 'guest-promotion',
      previousSid: input.guestSid,
      identityId: input.identityId,
      identity: input.identity ?? null,
      kind: 'user',
      aal: input.aal,
      factors: input.factors,
      tenantId: input.tenantId ?? null,
      ip: input.ip ?? null,
      userAgent: input.userAgent ?? null,
      fingerprint: input.fingerprint ?? null,
      actingAs: input.actingAs ?? null,
    })
  }

  /** One statement for the set, and the impersonations the set holds, as {@link SessionsImpl.revokeAllForIdentity}
   *  ends them. An identity that had none is simply absent from the answer. */
  async revokeAllForIdentities(identityIds: string[]): Promise<Sessions.Revoked[]> {
    if (identityIds.length === 0) return []
    // Their own sessions first, then what they act in, as `revokeAllForIdentity` explains.
    const gone = await this._store.deleteAllForIdentities(identityIds)

    for (const s of gone) await this._events.emit('session.revoked', { identityId: s.identityId, sessionId: s.id })

    const ended: Sessions.Me[] = []
    for (const id of identityIds) ended.push(...(await this._endActingBy(id, ALL_TENANTS)))
    return [...gone, ...ended.map(({ id, identityId }) => ({ id, identityId }))]
  }

  /**
   * Every session for the identity except the one `keepSid` names - "log out all other devices" - and every
   * impersonation it holds but that one, as {@link SessionsImpl.revokeAllForIdentity} ends them.
   *
   * SECURITY: an unrecognised `keepSid` revokes everything. Failing closed, because the alternative is
   * silently keeping a session the caller did not mean to keep, and a typo would then read as success.
   * Held to `ctx` as {@link Sessions.Store.listByIdentity} is, so naming no tenant leaves a tenant's sessions.
   */
  async revokeAllExcept(identityId: string, keepSid: string, ctx?: TenantContext): Promise<{ revoked: number }> {
    // Not `assertSid`: a malformed sid here is a caller mistake, and throwing would leave every other
    // device signed in, which is the wrong way to be wrong for this particular button.
    const keepHash =
      typeof keepSid === 'string' && keepSid.length > 0 && keepSid.length <= 4096 ? sha256(keepSid) : null
    const all = await this._store.listByIdentity(identityId, ctx)
    const now = Date.now()
    // The live devices only: an expired row signs nothing in, and sweeping it stays `gc`'s job.
    const others = all.filter((s) => s.id !== keepHash && !isSessionExpired(s, now))
    const gone = await this.revokeByHashes(others.map((s) => s.id))
    // An impersonation the identity holds is another of its devices, as `revokeAllForIdentity` reads it, and is
    // listed only once the others are gone, for the reason given there.
    const ended = await this._endActingBy(identityId, ctx, keepHash ?? undefined)
    // What the store actually removed, not what was asked for: a row swept in between was not
    // revoked by this call and should not be counted as though it were.
    return { revoked: gone.length + ended.length }
  }

  /** {@link SessionsImpl.revokeAllForIdentities} keyed by session id rather than identity. */
  async revokeByHashes(ids: string[]): Promise<Sessions.Revoked[]> {
    if (ids.length === 0) return []
    const gone = await this._store.deleteMany(ids)

    for (const s of gone) await this._events.emit('session.revoked', { identityId: s.identityId, sessionId: s.id })

    return gone
  }
}

/** `sha256` throws on a non-string, and a multi-MB one would bloat the hash. */
function assertSid(sid: string): void {
  if (typeof sid !== 'string' || sid.length === 0 || sid.length > 4096) {
    throw new AuthError('AUTH_INVALID_PARAMETERS', { detail: 'sid is empty or longer than 4096 characters' })
  }
}

/** Epoch ms, or `NaN` when the value is not a readable date. */
function deadlineMs(v: unknown): number {
  if (v instanceof Date) return v.getTime()
  return isFiniteNumber(v) ? v : Number.NaN
}

/** Past, or unreadable at all.
 *  WARN: not `isExpiredAt`, which reads a missing value as "never expires": right for an optional
 *  impersonation window, backwards here, and `NaN < now` is false. */
function isDeadlinePast(v: unknown, now: number): boolean {
  const ms = deadlineMs(v)
  return !Number.isFinite(ms) || ms < now
}

/** Either deadline: the sliding idle timeout, or the hard absolute cap. */
export function isSessionExpired(session: Pick<Sessions.Me, 'expiresAt' | 'absoluteExpiresAt'>, now: number): boolean {
  return isDeadlinePast(session.expiresAt, now) || isDeadlinePast(session.absoluteExpiresAt, now)
}

/** A window that has closed, or that carries a date nothing can read. */
function isImpersonationWindowClosed(actingAs: Sessions.ActingAs, now: number): boolean {
  return isDeadlinePast(actingAs.expiresAt, now)
}

/** The instant the window closed. `now` stands in for a date nothing can read. */
function windowClosedAtMs(actingAs: Sessions.ActingAs, now: number): number {
  const ms = deadlineMs(actingAs.expiresAt)
  return Number.isFinite(ms) ? ms : now
}

/** The deadline the session fell past, for `AUTH_SESSION_EXPIRED` to name. `now` is the floor, so a
 *  deadline nothing can read — which {@link isSessionExpired} counts as past — still answers an instant. */
function expiredAtMs(session: Pick<Sessions.Me, 'expiresAt' | 'absoluteExpiresAt'>, now: number): number {
  return Math.min(...[session.expiresAt, session.absoluteExpiresAt].map(deadlineMs).filter(Number.isFinite), now)
}

/** Which of the two deadlines it fell past, for `session.expired` to name. The absolute cap wins a tie,
 *  because it is the one a renewal cannot move. */
function expiredReason(
  session: Pick<Sessions.Me, 'expiresAt' | 'absoluteExpiresAt'>,
  now: number,
): 'sliding' | 'absolute' {
  return isDeadlinePast(session.absoluteExpiresAt, now) ? 'absolute' : 'sliding'
}

/**
 * Fresh is the clock AND the column, never either alone: the clock decays, and a stored `false` revokes
 * early, since `rotateOrCreate({ purpose: 'step-up' })` demotes a session whose `rotatedAt` is seconds
 * old. Storage can revoke freshness but never grant it.
 *
 * SECURITY: fails closed on a `rotatedAt` nothing can read, and on one dated ahead of the clock, because
 * this gates password changes. `now - ms` alone is negative for a future stamp and so under any window,
 * which made a session dated a day out permanently fresh - measured, a century out read fresh too. Nothing
 * bounds the column from above: `chk_auth_sessions_rotated_after_created` is a floor, and the stamp is
 * written by whichever node rotated the session, so one machine with a skewed clock hands the whole fleet
 * sessions that never go stale. `JwtTransport.verify` and `checkStepUp` already weigh the same distance
 * with `Math.abs`; this is the predicate they were meant to agree with.
 */
export function isSessionFresh(
  session: Pick<Sessions.Me, 'rotatedAt' | 'fresh'>,
  now: number,
  freshnessMs: number,
): boolean {
  if (session.fresh !== true) return false
  const ms = deadlineMs(session.rotatedAt)
  return Number.isFinite(ms) && Math.abs(now - ms) < freshnessMs
}

/**
 * Resolve a plaintext SID to (session, identity) for `AuthEngine.resolveSession`. An unknown SID, a foreign
 * tenant reject `AUTH_SESSION_REVOKED`, each with its own `reason`; either deadline rejects
 * `AUTH_SESSION_EXPIRED` and an elapsed impersonation window `AUTH_IMPERSONATE_WINDOW_CLOSED`, which name
 * the instant instead. All three are in the absent set, so the facet's `orNull()` reads every one of them
 * back as null. An expired row is deleted on the way past.
 *
 * @throws {AuthError} `AUTH_SESSION_IDENTITY_ERASED` when the row is live but its `identityId` no longer
 * resolves. SECURITY: that code is deliberately outside the absent set, so a caller reading this through
 * `orNull()` still sees a data-integrity violation rather than a plain sign-out.
 */
export async function resolveBySid<Profile extends Identities.ProfileMetadataBase>(
  sid: string,
  sessions: Sessions.Store,
  identities: Identities.Store<Profile>,
  opts: {
    /** The tenant the session must belong to; naming none accepts only a session with no tenant. */
    expectedTenantId?: string
    /** Accepts the session in whatever tenant it is, over `expectedTenantId`. */
    allTenants?: true
    freshnessMs?: number
    /** Called when a row is refused for age, so the caller can emit `session.expired` from a bus this
     *  function has no business holding. It must not throw: it runs between the delete and the refusal,
     *  and anything it raises replaces `AUTH_SESSION_EXPIRED` with itself. */
    onExpired?: (info: {
      sessionId: string
      identityId: string | null
      reason: 'sliding' | 'absolute' | 'impersonation'
    }) => void
  } = {},
): Promise<{ session: Sessions.Me; identity: Identities.Me<Profile> | null }> {
  const hash = sha256(sid)
  const session = await orNull(sessions.getByHash(hash))
  if (!session) throw new AuthError('AUTH_SESSION_REVOKED', { reason: 'no session for that sid' })
  // A foreign tenant's token must look absent, not fail, and the throw below never hands it over.
  if (!opts.allTenants && session.tenantId !== (opts.expectedTenantId ?? null)) {
    throw new AuthError('AUTH_SESSION_REVOKED', { reason: 'the session belongs to another tenant' })
  }
  const now = Date.now()
  if (isSessionExpired(session, now)) {
    // Cleanup, not the gate, as in `getBySid`.
    await sessions.delete(session.id).catch(() => {})
    opts.onExpired?.({
      identityId: session.identityId,
      reason: expiredReason(session, now),
      sessionId: session.id,
    })
    throw new AuthError('AUTH_SESSION_EXPIRED', { expiredAt: expiredAtMs(session, now) })
  }
  if (session.actingAs && isImpersonationWindowClosed(session.actingAs, now)) {
    // Cleanup, not the gate, as in `getBySid`.
    await sessions.delete(session.id).catch(() => {})
    opts.onExpired?.({ identityId: session.identityId, reason: 'impersonation', sessionId: session.id })
    throw new AuthError('AUTH_IMPERSONATE_WINDOW_CLOSED', { closedAt: windowClosedAtMs(session.actingAs, now) })
  }
  const identity = session.identityId ? await orNull(identities.find({ id: session.identityId })) : null
  if (session.identityId && !identity) {
    // Erased while the session was live: surface it as missing rather than as a misleading "expired".
    throw new AuthError('AUTH_SESSION_IDENTITY_ERASED')
  }
  await refuseActingWithoutOperator(session, sessions, identities)
  // SECURITY: recomputed, never read off the row, as in `getBySid`. Callers gate re-auth on this, so a
  // stale `true` is a hole and a stale `false` a spurious prompt.
  const freshnessMs = isFiniteNumber(opts.freshnessMs) ? opts.freshnessMs : DEFAULT_SESSION_CONFIG.freshnessMs
  return { identity, session: { ...session, fresh: isSessionFresh(session, now, freshnessMs) } }
}

/**
 * Throws `AUTH_SESSION_REVOKED` for an impersonation whose operator is gone, soft-deleted or erased, and deletes its
 * row on the way, so an operator restored later does not get it back. A session acted in by nobody passes.
 * SECURITY: the row belongs to the person acted as, who is still there, so the identity check above it passes. An
 * operator deleted while acting kept the customer's session until the window closed.
 */
export async function refuseActingWithoutOperator<Profile extends Identities.ProfileMetadataBase>(
  session: Pick<Sessions.Me, 'id' | 'actingAs'>,
  sessions: Pick<Sessions.Store, 'delete'>,
  identities: Pick<Identities.Store<Profile>, 'find'>,
): Promise<void> {
  if (!session.actingAs) return
  if (await orNull(identities.find({ id: session.actingAs.realIdentityId }))) return
  // Cleanup, not the gate, as in `getBySid`.
  await sessions.delete(session.id).catch(() => {})
  throw new AuthError('AUTH_SESSION_REVOKED', { reason: 'the operator acting in this session is gone' })
}

export function sessions(store: Sessions.Store, events: Events.IBus, cfg?: Partial<Sessions.Cfg>): SessionsImpl {
  return new SessionsImpl(store, events, cfg)
}
