/** An acting session opens at AAL 1 with no factors, because its subject, the customer, proved nothing. The operator
 *  behind it must not raise it: enrolling a factor on the customer's account let the operator step the session up to
 *  AAL 2 and pass every gate that asks for one, lock the customer out with a factor only the operator held, and read
 *  the customer's backup codes. */
import { describe, expect, it } from 'vitest'
import { MemoryAdapter } from '~/adapters/memory'
import { orNull } from '~/core/answer'
import { missingStepUp } from '~/core/credentials/credentials'
import { sha256 } from '~/core/crypto'
import type { Sessions } from '~/core/sessions/sessions.types'
import { ALL_TENANTS } from '~/core/tenant'
import { totpAt } from '~/providers/mfa'
import { createTest } from '~/test'

const PASSWORD = 'correct horse battery staple'
const step = (): number => Math.floor(Date.now() / 1000 / 30)
const forbidden = { code: 'AUTH_IMPERSONATE_FORBIDDEN' }

async function world() {
  const adapter = new MemoryAdapter()
  const auth = createTest({ adapter })
  const operator = await auth.identities.create({ profile: { email: 'sam@x.test', username: 'sam' } })
  const customer = await auth.identities.create({ profile: { email: 'tina@x.test', username: 'tina' } })
  await auth.passwords.set(customer.id, PASSWORD, adapter.credentials, null)
  const w = {
    adapter,
    auth,
    customerId: customer.id,
    operatorId: operator.id,
    /** Starts acting as the customer, as support does. */
    async actAsCustomer(): Promise<{ sid: string; session: Sessions.Me }> {
      const real = await auth.sessions.create({
        aal: 2,
        factors: [{ completedAt: new Date(), method: 'password' }],
        identityId: operator.id,
        kind: 'user',
      })
      const out = await auth.flows.impersonate({
        authorize: async () => true,
        realSid: real.sid,
        reason: 'ticket 4412',
        targetIdentityId: customer.id,
      })
      return { session: out.session, sid: out.sid }
    },
    /** A session of the customer's own. */
    async customerSession(): Promise<{ sid: string; session: Sessions.Me }> {
      return auth.sessions.create({
        aal: 1,
        factors: [{ completedAt: new Date(), method: 'password' }],
        identityId: customer.id,
        kind: 'user',
      })
    },
    /** Enrolls a TOTP from the customer's own session, and answers its secret. */
    async customerEnrollsTotp(): Promise<string> {
      const { session } = await w.customerSession()
      const { secret } = await auth.mfa.beginTotpEnrollment(customer.id, 'tina@x.test', session)
      const confirmed = await auth.mfa.confirmTotpEnrollment(customer.id, totpAt(secret, step() - 1), session)
      if (!confirmed.ok) throw new Error('enrollment did not confirm')
      return secret
    },
    /** Every credential the customer holds, as stored. */
    credentials: () => adapter.credentials.listByIdentity(customer.id, null, ALL_TENANTS),
  }
  return w
}

describe('an acting session cannot change the factors of the account it acts as', () => {
  it.each([
    ['begin a TOTP enrollment', (w: World, s: Sessions.Me) => w.auth.mfa.beginTotpEnrollment(w.customerId, 'x', s)],
    ['confirm a TOTP enrollment', (w: World, s: Sessions.Me) => w.auth.mfa.confirmTotpEnrollment(w.customerId, '1', s)],
    ['mint backup codes', (w: World, s: Sessions.Me) => w.auth.mfa.regenerateBackupCodes(w.customerId, s)],
    ['remove the TOTP', (w: World, s: Sessions.Me) => w.auth.mfa.removeTotp(w.customerId, s)],
    ['remove the backup codes', (w: World, s: Sessions.Me) => w.auth.mfa.removeBackupCodes(w.customerId, s)],
    [
      'set a password',
      (w: World, s: Sessions.Me) =>
        w.auth.passwords.set(w.customerId, 'another long password', w.adapter.credentials, s),
    ],
    [
      'create an API key',
      (w: World, s: Sessions.Me) => w.auth.apiKeys.create(w.customerId, { name: 'k', scopes: [], session: s }),
    ],
  ])('refuses to %s, though the account holds only a password', async (_what, change) => {
    const w = await world()
    const acting = await w.actAsCustomer()
    const before = await w.credentials()

    await expect(change(w, acting.session)).rejects.toMatchObject(forbidden)

    expect(await w.credentials()).toEqual(before)
  })

  it('CONTROL: the customer in a session of her own still enrolls one', async () => {
    const w = await world()
    await w.customerEnrollsTotp()

    expect(await w.auth.mfa.hasTotp(w.customerId)).toBe(true)
  })
})

describe('an acting session cannot be stepped up', () => {
  it('completeStepUp refuses it before it reads the code, which the customer can still spend', async () => {
    const w = await world()
    const secret = await w.customerEnrollsTotp()
    const acting = await w.actAsCustomer()
    const code = totpAt(secret, step())

    await expect(w.auth.flows.completeStepUp({ code, currentSid: acting.sid, method: 'totp' })).rejects.toMatchObject(
      forbidden,
    )

    expect(await w.auth.sessions.getBySid(acting.sid)).toMatchObject({
      aal: 1,
      actingAs: { realIdentityId: w.operatorId },
    })
    const own = await w.customerSession()
    const stepped = await w.auth.flows.completeStepUp({ code, currentSid: own.sid, method: 'totp' })
    expect(stepped.session).toMatchObject({ aal: 2, actingAs: null, identityId: w.customerId })
  })

  it('a step-up rotation refuses an acting session, and a step-up that names an impersonation', async () => {
    const w = await world()
    const acting = await w.actAsCustomer()
    const stepUp: Sessions.RotateInput = {
      aal: 2,
      factors: [{ completedAt: new Date(), method: 'totp' }],
      identityId: w.customerId,
      kind: 'user',
      purpose: 'step-up',
    }

    await expect(w.auth.sessions.rotateOrCreate({ ...stepUp, previousSid: acting.sid })).rejects.toMatchObject(
      forbidden,
    )
    await expect(
      w.auth.sessions.rotateOrCreate({ ...stepUp, actingAs: acting.session.actingAs }),
    ).rejects.toMatchObject(forbidden)

    expect(await w.auth.sessions.getBySid(acting.sid)).toMatchObject({ aal: 1 })
    expect((await w.adapter.sessions.listByIdentity(w.customerId, ALL_TENANTS)).map((s) => s.id)).toEqual([
      acting.session.id,
    ])
  })

  it('checkStepUp is not met by an acting session, whatever level it records', async () => {
    const w = await world()
    const acting = await w.actAsCustomer()
    // As a session a step-up made before this release would have left, or a host minted.
    const { session } = await w.auth.sessions.create({
      aal: 2,
      actingAs: acting.session.actingAs,
      factors: [{ completedAt: new Date(), method: 'totp' }],
      identityId: w.customerId,
      kind: 'user',
    })

    expect(await w.auth.flows.checkStepUp(session, { aal: 2 })).toMatchObject({ satisfied: false })
    expect(await w.auth.flows.checkStepUp(session, { aal: 1 })).toMatchObject({ satisfied: false })
  })

  it('missingStepUp does not count an acting session as the account owner stepped up', async () => {
    const w = await world()
    await w.customerEnrollsTotp()
    const acting = await w.actAsCustomer()
    const stepped = { ...acting.session, aal: 2 as const, fresh: true }

    expect(await missingStepUp(w.adapter.credentials, w.customerId, stepped, {})).toEqual(['totp', 'backup-code'])
    // CONTROL: the customer's own session at the same level does count.
    const own = { ...stepped, actingAs: null }
    expect(await missingStepUp(w.adapter.credentials, w.customerId, own, {})).toEqual([])
  })
})

describe('releasing an impersonation', () => {
  it('ends every row of it, and leaves another impersonation and the customer her own', async () => {
    const w = await world()
    const acting = await w.actAsCustomer()
    const actingAs = acting.session.actingAs
    if (!actingAs) throw new Error('expected actingAs')
    // A row of the same impersonation left behind, as the step-up of an earlier release kept the one it replaced.
    const kept = await w.auth.sessions.create({ aal: 2, actingAs, factors: [], identityId: w.customerId, kind: 'user' })
    const another = await w.auth.sessions.create({
      aal: 1,
      actingAs: { ...actingAs, startedAt: new Date(actingAs.startedAt.getTime() - 1000) },
      factors: [],
      identityId: w.customerId,
      kind: 'user',
    })
    const own = await w.customerSession()

    const released = await w.auth.flows.releaseImpersonation(acting.sid)

    expect(released.session).toMatchObject({ actingAs: null, identityId: w.operatorId })
    const left = (await w.adapter.sessions.listByIdentity(w.customerId, ALL_TENANTS)).map((s) => s.id).sort()
    expect(left).toEqual([another.session.id, own.session.id].sort())
    expect(await orNull(w.adapter.sessions.getByHash(sha256(kept.sid)))).toBeNull()
  })

  it('ends every row of it when the operator is gone too', async () => {
    const w = await world()
    const acting = await w.actAsCustomer()
    const actingAs = acting.session.actingAs
    if (!actingAs) throw new Error('expected actingAs')
    const kept = await w.auth.sessions.create({ aal: 2, actingAs, factors: [], identityId: w.customerId, kind: 'user' })
    await w.auth.identities.softDelete(w.operatorId)

    const released = await w.auth.flows.releaseImpersonation(acting.sid)

    expect(released.session).toBeNull()
    expect(await w.adapter.sessions.listByIdentity(w.customerId, ALL_TENANTS)).toEqual([])
    expect(await orNull(w.adapter.sessions.getByHash(sha256(kept.sid)))).toBeNull()
  })
})

type World = Awaited<ReturnType<typeof world>>
