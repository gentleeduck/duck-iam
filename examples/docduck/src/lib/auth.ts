import { betterAuth } from 'better-auth'
import { drizzleAdapter } from 'better-auth/adapters/drizzle'
import { db } from './db'
import * as schema from './db/schema'

export const auth = betterAuth({
  database: drizzleAdapter(db, {
    provider: 'pg',
    schema: {
      user: schema.users,
      session: schema.sessions,
      account: schema.accounts,
      verification: schema.verifications,
    },
  }),
  emailAndPassword: {
    enabled: true,
  },
  // An invite adds only a user whose address is verified (`inviteMember`), so a stranger who signs up with a
  // colleague's address gets nothing. This example has no mail server, so the verification link goes to the server
  // log, which only whoever runs the server reads. A real deployment sends it to the address instead.
  emailVerification: {
    sendOnSignUp: true,
    autoSignInAfterVerification: true,
    sendVerificationEmail: async ({ user, url }) => {
      console.info(`[docduck] to verify ${user.email}, open ${url}`)
    },
  },
  session: {
    expiresIn: 60 * 60 * 24 * 7, // 7 days
  },
})

export type Session = typeof auth.$Infer.Session
