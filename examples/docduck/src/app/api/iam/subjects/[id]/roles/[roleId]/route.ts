/**
 * `DELETE /api/iam/subjects/:id/roles/:roleId[?scope=]` - revoke one grant.
 *
 * Written out rather than delegated to `iamAdminHandlers.revokeRole`, which
 * drops the `?scope=` query parameter that `IamHttpAdapter.revokeRole` sends
 * and revokes with no scope. With no scope the engine removes the role in
 * every scope, and docduck assigns every role with a workspace scope. So
 * taking a member's editor role away in one workspace through the shipped
 * handler would take it away in every workspace they belong to.
 *
 * This route passes the scope on, so it removes the role in that workspace
 * only. A request with no `?scope=` still means every scope, as it does for
 * the engine, and an empty one is refused.
 */
import { engine } from '@/lib/access'
import { iamAdminRoute } from '@/lib/iam-admin'

export async function DELETE(request: Request, ctx: { params: Promise<{ id: string; roleId: string }> }) {
  const { id, roleId } = await ctx.params
  const scope = new URL(request.url).searchParams.get('scope')
  return iamAdminRoute(request, async () => {
    await engine.admin.revokeRole(id, roleId, scope ?? undefined)
    return { ok: true }
  })
}
