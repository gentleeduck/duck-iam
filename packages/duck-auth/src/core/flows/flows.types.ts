import type { Events } from '~/core/events'
import type { Provider, Providers } from '~/core/provider'
import type { Mfa, MfaFacet } from '~/providers/mfa'
import type { Passkey } from '~/providers/passkey/passkey.types'
import type { PasswordsImpl } from '~/providers/passwords'
import type { Identities, IdentitiesImpl } from '../identities'
import type { Sessions, SessionsImpl } from '../sessions'
import type { Transport } from '../transport'
import type { Deliver } from './flows.delivery'

/** Inputs and results for the sign-in, sign-up, link, step-up and recovery flows. */
export namespace Flows {
  /** Internal dependency bag passed to flow sub-functions. Not part of the public API. */
  export interface Deps<Profile extends Identities.ProfileMetadataBase> {
    sessions: SessionsImpl
    identities: IdentitiesImpl<Profile>
    providers: Providers<Profile>
    transport: Transport.ITransport
    events: Events.IBus
    ctxFactory: (tenantId?: string) => Provider.Context<Profile>
    /** Resolves the password facet at call time, throwing when the provider is absent. */
    requirePasswords: () => PasswordsImpl
    /** Resolves the mfa facet at call time, throwing when the provider is absent. */
    requireMfa: () => MfaFacet
    /** How the host sends an outbound token. Absent means the library mints tokens it cannot deliver. */
    deliver?: Deliver
    cfg: Flows.Cfg
  }

  /** The flows facet's settings. */
  export interface Cfg {
    /** What `signIn` calls `SessionsImpl.rotateOrCreate` with by default. */
    signInPurpose: 'signin' | 're-auth'
  }

  /** What `flows.signIn` takes: the provider, its input, and the caller. */
  export interface SignInOptions {
    /** The registered provider to sign in with. */
    providerId: string
    /** What that provider's `complete` takes. */
    input: unknown
    /** The active SID, from the cookie or the bearer; `rotateOrCreate` revokes it. */
    previousSid?: string
    /** The caller's address and user agent, stamped on the session and read by the hijack check. */
    ip?: string
    userAgent?: string
    tenantId?: string
    /** A `RememberMeFacet.issue` token from the device. Its own identity's sign-in skips the challenge, at the AAL
     *  the first factor reached, so a step-up still asks for the second. */
    rememberedDevice?: string
  }

  /** What `flows.signIn` answers: the new session and the intents to apply to the response, or the challenge a
   *  second factor has to answer before there is one. */
  export type SignInOutcome =
    | {
        /** Persisted session row, keyed by the hashed sid. Null when the provider issued no `startSession`
         *  intent and wants the caller to answer with something else - a redirect or a json body it put in
         *  `intents`; `sid` is then empty too. A `requireMfa` intent the account has no second factor for
         *  does not land here: it throws `AUTH_STEP_UP_REQUIRED`. */
        session: Sessions.Me | null
        /** Plaintext SID the client uses to authenticate; empty when `session` is null. */
        sid: string
        /** Intents the framework adapter must execute on the response. */
        intents: Provider.Intent[]
        challenge: null
      }
    | {
        session: null
        sid: ''
        /** The provider's own intents, which still apply to the response. */
        intents: Provider.Intent[]
        challenge: SignInChallenge
      }

  /** A sign-in stopped at its second factor: no session is open until `completeStepUp` takes the token. */
  export type SignInChallenge = {
    /** Single-use and stored hashed. A newer challenge for the identity retires it, and so does a password reset. */
    token: string
    /** Whose sign-in it is, for beginning a security-key or passkey assertion. */
    identityId: string
    /** The factors that can finish it. */
    methods: Sessions.FactorMethod[]
    expiresAt: Date
  }

  /** The factor `completeStepUp` verifies. */
  export type StepUpFactor =
    | { method: 'totp' | 'backup-code'; code: string }
    | { method: 'webauthn'; webauthn: Mfa.WebauthnMfaVerifyOpts }
    /** An assertion by one of the identity's passkeys that verified the user, begun with
     *  `beginProvider('passkey', { sessionId })`. */
    | { method: 'passkey'; passkey: Passkey.StepUpInput }

  /** What a privileged operation demands of the session before it runs. */
  export type StepUpRequirement = {
    /** Required AAL on the post-step-up session. Default 2. */
    aal?: Sessions.AAL
    /** Methods that satisfy the requirement (any-of). Default ['totp']. */
    methods?: Sessions.FactorMethod[]
    /** Recency window in ms; a last factor older than this needs re-auth. */
    freshness?: number
  }

  /** Whether the session meets a `StepUpRequirement`, and what is missing when it does not. */
  export type StepUpOutcome =
    | { satisfied: true; session: Sessions.Me; sid: string; intents: Provider.Intent[] }
    | { satisfied: false; reason: 'mfa-required' | 'fresh-required'; methods: Sessions.FactorMethod[] }

  /** Where a reset link goes and how long it lives. */
  export type PasswordResetRequestInput = {
    email: string
    /** Path on the app that handles the reset; the library sets its `token` query parameter. */
    callbackPath?: string
    /** Default 30 minutes. */
    ttlMs?: number
  }

  /** The reset token and the password it sets. */
  export type PasswordResetCompleteInput = {
    token: string
    newPassword: string
  }

  /** A multi-stage sign-up in progress. */
  export type SignUpFlowState<Profile extends Identities.ProfileMetadataBase = Identities.ProfileMetadataBase> = {
    /** Opaque flow id; surfaced to the framework adapter to put on a __Host-duck-signup cookie. */
    id: string
    /** Created at the email-collected stage, with `emailVerified` false until `completeEmailVerification`. */
    identityId: string
    /** Ordered, and configured per signup type: passkey-only, B2B and the rest. */
    required: Flows.SignUpStage[]
    /** Appends are idempotent. */
    completed: Flows.SignUpStage[]
    /** Accumulated across stages, merged into `Identity.profile` at `complete()`. */
    data: Partial<Profile>
    /** Sliding TTL (default 30 min). */
    expiresAt: number
    /** Hard cap (default 24 h); cannot be slid past. */
    absoluteExpiresAt: number
    /** Wall-clock created time, ms. */
    createdAt: number
  }

  /** Who starts an impersonation, of whom, and why. */
  export type ImpersonateOptions = {
    /** Caller's session id (the real subject). */
    realSid: string
    /** Identity being impersonated. */
    targetIdentityId: string
    /** Audit-logged on the `identity.impersonated` event. */
    reason: string
    /** Which IAM decision authorised this, audit-logged beside `reason`. The event has always declared
     *  the field and nothing could supply it, so every impersonation was untraceable to an authorization. */
    iamDecisionId?: string
    /** One hour, and an override cannot raise it. */
    ttlMs?: number
    /** The operator session's tenant, which the impersonation is in; naming none accepts only an operator session with no tenant. */
    tenantId?: string
  }

  /** The impersonating session and the intents that hand it to the operator. */
  export type ImpersonateOutcome = {
    session: Sessions.Me
    /** For the new `actingAs` session, separate from the real one. */
    sid: string
    /** The answer to send back. WARN: the CSRF token reaches the client only in these. */
    intents: Provider.Intent[]
  }

  /** A step of a multi-stage sign-up. */
  export type SignUpStage =
    | 'email-collected'
    | 'email-verified'
    | 'profile-completed'
    | 'mfa-enrolled'
    | 'terms-accepted'
    | 'completed'

  /** Attach a provider login to an identity, behind the host's own authorization. */
  export type LinkProviderInput<Profile extends Identities.ProfileMetadataBase = Identities.ProfileMetadataBase> = {
    /** Identity to attach the provider link to. */
    identityId: string
    /** The id the provider signs in under, such as `'oauth:google'`; sign-in finds no link under any other. */
    providerId: string
    /** Verified by the oauth dance the caller just completed. */
    providerSub: string
    /**
     * SECURITY: mandatory, and the only thing standing between this call and an account takeover. `providerSub`
     * is whatever the host passed and a link is a permanent authentication factor, so wiring this to a route
     * that trusts a request body lets an attacker link their own Google account to a victim and sign in as them.
     * Answer `false` unless the `providerSub` came from a token exchange your own code performed, and never
     * `async () => true`.
     */
    authorize: (input: {
      identity: Identities.Me<Profile>
      providerId: string
      providerSub: string
    }) => Promise<boolean>
    /** The caller's session, `null` without one. Beside any factor but the password, this is refused with
     *  `AUTH_MFA_REQUIRED` unless it is the identity's own, stepped up to AAL 2. An acting session is refused with
     *  `AUTH_IMPERSONATE_FORBIDDEN`. */
    session: Sessions.Me | null
    /** The tenant the link signs in to; omitted is no tenant. */
    tenantId?: string
  }

  /** Detach a provider login from an identity. */
  export type UnlinkProviderInput = {
    identityId: string
    providerId: string
    /** The caller's session, `null` without one. Beside any factor but the password, this is refused with
     *  `AUTH_MFA_REQUIRED` unless it is the identity's own, stepped up to AAL 2. An acting session is refused with
     *  `AUTH_IMPERSONATE_FORBIDDEN`. */
    session: Sessions.Me | null
    /** The tenant whose link is dropped; omitted is no tenant. */
    tenantId?: string
    /** Bypasses the "would lock out the user" guard, never `session`'s. For account deletion and admin
     *  overrides only. */
    allowLockout?: boolean
  }

  /** Who to send a verification link to, and where it lands. */
  export type EmailVerificationRequestInput = {
    /** Identity to verify. */
    identityId: string
    /** Default 30 minutes. */
    ttlMs?: number
    /** The library sets its `token` query parameter. Default `/auth/verify-email`. */
    callbackPath?: string
    tenantId?: string
  }

  /** The token from a verification link. */
  export type EmailVerificationCompleteInput = {
    /** Token plaintext as received from the verify link. */
    token: string
    tenantId?: string
  }

  /** Who asked to delete their account, and where the confirmation link lands. */
  export type AccountDeletionRequestInput = {
    identityId: string
    /** Default 30 minutes. */
    ttlMs?: number
    /** Path on the app that handles the confirmation. Default `/auth/delete-account`. */
    callbackPath?: string
    /** Persisted in metadata and surfaced in the audit log. */
    reason?: string
    tenantId?: string
  }

  /** The confirmation token, and whether to send the undo link. */
  export type AccountDeletionCompleteInput = {
    /** Token from the confirmation link. */
    token: string
    /** Whether the library sends the undo link itself. Leave it false and `cancellationToken` comes back
     *  in the result for the host to deliver, or to drop, which is how undo is turned off. */
    sendUndoLink?: boolean
    /** Path on the app that handles the undo. Default `/auth/cancel-deletion`. */
    callbackPath?: string
    tenantId?: string
  }

  /** Cancel by presenting the undo token `completeAccountDeletion` minted. The token names its own subject,
   *  so holding it is the authorization and no callback is consulted: this is the branch a user clicking
   *  "undo" in their mail takes, with no admin rights at all. */
  export type AccountDeletionCancelByToken = {
    /** Single-use, expires when the grace window does. */
    token: string
    tenantId?: string
    identityId?: never
    authorize?: never
  }

  /** Cancel on someone else's behalf with no token in hand, the way an operator restores an account from
   *  a support queue. */
  export type AccountDeletionCancelByAuthorize = {
    /** Identity to restore. */
    identityId: string
    /** SECURITY: mandatory, and the only gate on this branch, where a cancel restores an account from an id
     *  alone. The identity is soft-deleted here so it cannot be loaded and handed over; resolve the caller
     *  from your own request context and answer for that. */
    authorize: (identityId: string) => Promise<boolean>
    tenantId?: string
    token?: never
  }

  /** One of the two, never both and never neither. Supplying both is refused rather than resolved, because which
   *  gate applied would then turn on a precedence rule nobody reading the call site can see. */
  export type AccountDeletionCancelInput = AccountDeletionCancelByToken | AccountDeletionCancelByAuthorize
}
