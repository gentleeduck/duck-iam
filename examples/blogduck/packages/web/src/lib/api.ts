const API_URL = process.env.API_URL ?? process.env.NEXT_PUBLIC_API_URL ?? 'http://localhost:3001'

export const CLIENT_API_URL = process.env.NEXT_PUBLIC_API_URL ?? 'http://localhost:3001'

/** The session as the API reads it, or nothing when signed out. */
export function sessionHeaders(session: string | undefined): Record<string, string> {
  return session === undefined ? {} : { authorization: `Bearer ${session}` }
}

export async function apiFetch(path: string, session: string | undefined) {
  const res = await fetch(`${API_URL}${path}`, {
    headers: sessionHeaders(session),
    cache: 'no-store',
  })
  if (!res.ok) throw new Error(`API error: ${res.status}`)
  return res.json()
}
