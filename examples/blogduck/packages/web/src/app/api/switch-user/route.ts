import { SESSION_COOKIE, SESSION_TTL_SECONDS, sessionSecret, signSession } from '@blogduck/shared/session'
import { cookies } from 'next/headers'
import { redirect } from 'next/navigation'
import type { NextRequest } from 'next/server'
import { DEMO_USERS } from '@/lib/users'

// The demo's sign-in: it signs a session for whichever seeded user you pick, with no password. A real app checks a
// password or a provider here, and nothing behind it changes: the API only trusts the session this signs.
export async function POST(req: NextRequest) {
  const form = await req.formData()
  const user = DEMO_USERS.find((u) => u.id === form.get('userId'))
  if (user === undefined) return new Response('unknown user', { status: 400 })

  const cookieStore = await cookies()
  cookieStore.set(SESSION_COOKIE, signSession(user.id, sessionSecret()), {
    httpOnly: true,
    maxAge: SESSION_TTL_SECONDS,
    path: '/',
    sameSite: 'lax',
  })

  redirect('/')
}
