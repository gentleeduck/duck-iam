/** A reset completed from a session counts that session as the account owner's. An impersonation is the customer's
 *  session too, so the operator could reset the customer's password through a link the customer was mailed, and
 *  the refusal at the password write came after the link was spent and every session signed out. */
import { describe, expect, it } from 'vitest'
import { MemoryAdapter } from '~/adapters/memory'
import { orNull } from '~/core/answer'
import { sha256 } from '~/core/crypto'
import { AuthEngine } from '~/core/engine'
import type { Deliver } from '~/core/flows/flows.delivery'
import type { Identities } from '~/core/identities/identities.types'
import { BearerTransport } from '~/core/transport/bearer.transport'
import { MemoryLimiter } from '~/limiters/memory'
import { mfaProvider, totpAt } from '~/providers/mfa'
import { passwords, ScryptHasher } from '~/providers/passwords'
import { authTestDataAtRest } from '~/test'

interface Profile extends Identities.ProfileMetadataBase {
  email: string
}

const OLD = 'the old long password'
const NEW = 'a brand new long password'

async function world(opts: { totp?: boolean } = {}) {
  const adapter = new MemoryAdapter<Profile>()
  const urls: string[] = []
  const deliver: Deliver = async (m) => {
    urls.push(String(m.vars.url))
  }
  const auth = new AuthEngine<Profile>({
    baseUrl: 'https://app.example.com',
    deliver,
    limiter: new MemoryLimiter({ max: 50, windowMs: 60_000 }),
    providers: [
      passwords({ hasher: new ScryptHasher({ N: 1 << 10, keylen: 32 }) }),
      mfaProvider({ dataAtRest: authTestDataAtRest() }),
    ],
    stores: adapter,
    transport: new BearerTransport(),
  })
  const operator = await auth.identities.create({ profile: { email: 'sam@x.test', username: 'sam' } })
  const customer = await auth.identities.create({
    emailVerified: true,
    profile: { email: 'tina@x.test', username: 'tina' },
  })
  await auth.passwords.set(customer.id, OLD, adapter.credentials, null)
  if (opts.totp) {
    const { secret } = await auth.mfa.beginTotpEnrollment(customer.id, 'tina@x.test', null)
    await auth.mfa.confirmTotpEnrollment(customer.id, totpAt(secret, Math.floor(Date.now() / 30_000)), null)
  }
  const own = await auth.sessions.create({ aal: 1, factors: [], identityId: customer.id, kind: 'user' })
  const real = await auth.sessions.create({ aal: 2, factors: [], identityId: operator.id, kind: 'user' })
  const acting = await auth.flows.impersonate({
    authorize: async () => true,
    realSid: real.sid,
    reason: 'ticket 4412',
    targetIdentityId: customer.id,
  })
  await auth.flows.requestPasswordReset({
    findIdentityByEmail: async (email) => (email === 'tina@x.test' ? { id: customer.id } : null),
    input: { email: 'tina@x.test' },
  })
  const token = decodeURIComponent(new URL(urls.at(-1) ?? '').searchParams.get('token') ?? '')
  const signsIn = (password: string) =>
    auth.flows
      .signIn({ input: { email: 'tina@x.test', password }, providerId: 'password' })
      .then(() => true)
      .catch(() => false)
  return { acting, adapter, auth, customerId: customer.id, own, signsIn, token }
}

describe('completing a password reset from an acting session', () => {
  it.each([
    ['an account with only a password', { totp: false }],
    ['an account with a second factor', { totp: true }],
  ])('is refused on %s, before the link is spent or anyone is signed out', async (_what, opts) => {
    const w = await world(opts)

    await expect(
      w.auth.flows.completePasswordReset({ currentSid: w.acting.sid, newPassword: NEW, token: w.token }),
    ).rejects.toMatchObject({ code: 'AUTH_IMPERSONATE_FORBIDDEN' })

    // Every session stands, the acting one included, and the old password still signs in.
    expect(await orNull(w.adapter.sessions.getByHash(sha256(w.own.sid)))).not.toBeNull()
    expect(await orNull(w.adapter.sessions.getByHash(sha256(w.acting.sid)))).not.toBeNull()
    expect(await w.signsIn(OLD)).toBe(true)
    expect(await w.signsIn(NEW)).toBe(false)
    // The link is unspent: the customer can still use it herself, past her second factor when she holds one.
    const own = w.auth.flows.completePasswordReset({ newPassword: NEW, token: w.token })
    if (opts.totp) {
      await expect(own).rejects.toMatchObject({ code: 'AUTH_RECOVERY_REQUIRES_MFA' })
    } else {
      await own
      expect(await w.signsIn(NEW)).toBe(true)
    }
  })

  it('CONTROL: the customer completes it from a session of her own', async () => {
    const w = await world()

    await w.auth.flows.completePasswordReset({ currentSid: w.own.sid, newPassword: NEW, token: w.token })

    expect(await w.signsIn(NEW)).toBe(true)
  })
})
