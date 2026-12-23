import { SESSION_COOKIE, sessionSecret, verifySession } from '@blogduck/shared/session'
import type { IamClient } from '@gentleduck/iam'
import { cookies } from 'next/headers'
import { PostList } from '@/components/post-list'
import { UserSwitcher } from '@/components/user-switcher'
import { AccessProvider } from '@/lib/access-client'
import { apiFetch } from '@/lib/api'

interface Post {
  id: number
  title: string
  body: string
  authorId: string
}

export default async function Home() {
  const cookieStore = await cookies()
  const cookie = cookieStore.get(SESSION_COOKIE)?.value
  // Only to name the user on the page. The API checks the session again on every call.
  const userId = verifySession(cookie, sessionSecret())
  const session = userId === null ? undefined : cookie

  let posts: Post[] = []
  let permissions: IamClient.PermissionMap = {}

  try {
    posts = await apiFetch('/posts', session)
    if (session !== undefined) permissions = await apiFetch('/permissions', session)
  } catch {
    // API not running
  }

  return (
    <AccessProvider permissions={permissions}>
      <h1 style={{ marginBottom: 4 }}>BlogDuck</h1>
      <p style={{ color: '#666', marginTop: 0 }}>
        Role-based access control powered by <code>@gentleduck/iam</code>
      </p>

      <UserSwitcher currentUser={userId} />

      <hr style={{ margin: '20px 0' }} />

      <PostList posts={posts} session={session} />
    </AccessProvider>
  )
}
