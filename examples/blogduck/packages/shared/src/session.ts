import { createHmac, timingSafeEqual } from 'node:crypto'

// A minimal signed session. The web app signs one when someone picks a user, and the API checks it on every request,
// so the API takes the user from something it can verify, never from a header the caller writes.

/** The cookie the web app keeps the session in. */
export const SESSION_COOKIE = 'blogduck-session'

/** How long a session lasts: eight hours. */
export const SESSION_TTL_SECONDS = 8 * 60 * 60

/**
 * The key the web app signs sessions with and the API checks them with, from BLOGDUCK_SESSION_SECRET.
 * SECURITY: there is no default. A key written here would be the same in every copy of this example, so anyone could
 * sign a session with it. A process without the variable throws instead.
 */
export function sessionSecret(env: Record<string, string | undefined> = process.env): string {
  const secret = env.BLOGDUCK_SESSION_SECRET
  if (secret === undefined || secret.length < 32) {
    throw new Error('BLOGDUCK_SESSION_SECRET must hold at least 32 characters; run.sh makes one for each run.')
  }
  return secret
}

/** A session for `userId`: `<payload>.<signature>`, the payload `{ sub, exp }` as base64url JSON, signed with HMAC-SHA256. */
export function signSession(userId: string, secret: string, now: number = Date.now()): string {
  const payload = Buffer.from(JSON.stringify({ exp: Math.floor(now / 1000) + SESSION_TTL_SECONDS, sub: userId }))
  const encoded = payload.toString('base64url')
  return `${encoded}.${signatureOf(encoded, secret)}`
}

/** The user a session names, or `null` when it is missing, malformed, signed with another key or expired. */
export function verifySession(token: string | undefined, secret: string, now: number = Date.now()): string | null {
  if (token === undefined) return null
  const parts = token.split('.')
  if (parts.length !== 2) return null
  const [encoded = '', signature = ''] = parts
  // SECURITY: compares the text, not the bytes it decodes to, so a second spelling of a signature does not pass.
  const given = Buffer.from(signature)
  const expected = Buffer.from(signatureOf(encoded, secret))
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null

  let claims: unknown
  try {
    claims = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'))
  } catch {
    return null
  }
  if (typeof claims !== 'object' || claims === null) return null
  const { exp, sub } = claims as { exp?: unknown; sub?: unknown }
  if (typeof sub !== 'string' || sub.length === 0) return null
  if (typeof exp !== 'number' || exp * 1000 <= now) return null
  return sub
}

function signatureOf(encoded: string, secret: string): string {
  return createHmac('sha256', secret).update(encoded).digest('base64url')
}
