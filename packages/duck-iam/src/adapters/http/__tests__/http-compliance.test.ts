import { describe, expect, it } from 'vitest'
import type { AccessControl, IamPrimitives } from '../../../core/types'
import { iamRoleWithoutInherit } from '../../../shared/rows'
import { runAdapterCompliance, type StoreWrite } from '../../__compliance__/compliance'
import { runEngineCapabilityCompliance } from '../../__compliance__/engine-capability'
import { OPTIONAL_SUPPORT } from '../../__compliance__/optional-support'
import { IamHttpAdapter } from '../index'

/** The adapter write a request to the reference server sends, or `undefined` for a read. */
function writeOf(method: string, segments: readonly string[]): StoreWrite | undefined {
  const [collection, , part, roleId] = segments
  if (collection === 'policies')
    return method === 'PUT' ? 'savePolicy' : method === 'DELETE' ? 'deletePolicy' : undefined
  if (collection === 'roles') return method === 'PUT' ? 'saveRole' : method === 'DELETE' ? 'deleteRole' : undefined
  if (collection !== 'subjects') return undefined
  if (part === 'attributes') return method === 'PATCH' ? 'setSubjectAttributes' : undefined
  if (part !== 'roles') return undefined
  if (roleId === undefined) return method === 'POST' ? 'assignRole' : undefined
  return method === 'DELETE' ? 'revokeRole' : method === 'PATCH' ? 'updateAssignmentScope' : undefined
}

/** A grant the reference server holds: its terms are set by the server's own store, as no adapter write sends them. */
interface IHeldGrant {
  role: string
  scope?: string
  attributes?: IamPrimitives.Attributes
  startsAt?: string
  expiresAt?: string
}

/**
 * Reference server for the REST contract `IamHttpAdapter` speaks, so compliance holds it to the shared semantics.
 * Notably, `GET /subjects/:id/roles` returns unscoped roles only. With `fails`, it answers that write with a 503, as a
 * server whose database is down does, and writes nothing. `held` seeds the grants of each subject.
 */
function makeReferenceServer(fails?: StoreWrite, held: Record<string, IHeldGrant[]> = {}): typeof globalThis.fetch {
  const policies = new Map<string, AccessControl.IPolicy>()
  const roles = new Map<string, AccessControl.IRole>()
  const assignments = new Map<string, IHeldGrant[]>(Object.entries(held))
  const attributes = new Map<string, IamPrimitives.Attributes>()

  const json = (body: unknown, status = 200): Response =>
    ({
      json: async () => body,
      ok: status >= 200 && status < 300,
      status,
      text: async () => JSON.stringify(body),
    }) as unknown as Response

  return (async (input: string, init?: RequestInit) => {
    const url = new URL(input)
    const method = init?.method ?? 'GET'
    // baseUrl carries an `/access` mount prefix; strip it before routing.
    const segments = url.pathname.split('/').filter((s) => s.length > 0)
    if (segments[0] === 'access') segments.shift()
    const body: unknown = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined
    if (fails !== undefined && writeOf(method, segments) === fails) return json({ error: 'database unavailable' }, 503)

    // /policies and /policies/:id
    if (segments[0] === 'policies') {
      const id = segments[1] === undefined ? undefined : decodeURIComponent(segments[1])
      if (method === 'GET' && id === undefined) return json([...policies.values()])
      if (method === 'GET' && id !== undefined) {
        const hit = policies.get(id)
        return hit ? json(hit) : json({ error: 'not found' }, 404)
      }
      if (method === 'PUT') {
        const policy = body as AccessControl.IPolicy
        policies.set(policy.id, policy)
        return json({})
      }
      if (method === 'DELETE' && id !== undefined) {
        policies.delete(id)
        return json({})
      }
    }

    // /roles and /roles/:id
    if (segments[0] === 'roles') {
      const id = segments[1] === undefined ? undefined : decodeURIComponent(segments[1])
      if (method === 'GET' && id === undefined) return json([...roles.values()])
      if (method === 'GET' && id !== undefined) {
        const hit = roles.get(id)
        return hit ? json(hit) : json({ error: 'not found' }, 404)
      }
      if (method === 'PUT') {
        const role = body as AccessControl.IRole
        roles.set(role.id, role)
        return json({})
      }
      if (method === 'DELETE' && id !== undefined) {
        roles.delete(id)
        // Deleting a role takes its grants, as `ON DELETE CASCADE` does; the adapter delegates this to the server.
        for (const [subjectId, entries] of assignments) {
          assignments.set(
            subjectId,
            entries.filter((e) => e.role !== id),
          )
        }
        // And its `inherits` edges, for the same reason: both name the id a recreated role would take back.
        for (const [roleId, role] of roles) {
          const stripped = iamRoleWithoutInherit(role, id)
          if (stripped !== null) roles.set(roleId, stripped)
        }
        return json({})
      }
    }

    // /subjects/:id/...
    if (segments[0] === 'subjects' && segments[1] !== undefined) {
      const subjectId = decodeURIComponent(segments[1])
      const entries = assignments.get(subjectId) ?? []

      if (segments[2] === 'roles' && segments[3] === undefined) {
        // Contract: unscoped roles only. Scoped ones go to /scoped-roles.
        if (method === 'GET') return json([...new Set(entries.filter((e) => e.scope == null).map((e) => e.role))])
        if (method === 'POST') {
          const roleId = String((body as { roleId: string }).roleId)
          const scope = (body as { scope?: string }).scope
          // The server refuses a grant to an unknown role (422), which the adapter surfaces as a throw.
          if (!roles.has(roleId)) return json({ error: `no role "${roleId}"` }, 422)
          if (!entries.some((e) => e.role === roleId && e.scope === scope)) entries.push({ role: roleId, scope })
          assignments.set(subjectId, entries)
          return json({})
        }
      }
      // The scope move: exactly the grant at `fromScope` goes to `toScope`, in one step, or nothing is written.
      if (segments[2] === 'roles' && segments[3] !== undefined && method === 'PATCH') {
        const roleId = decodeURIComponent(segments[3])
        const move = body as { fromScope: string | null; toScope: string | null }
        const from = move.fromScope ?? undefined
        const to = move.toScope ?? undefined
        const at = entries.findIndex((e) => e.role === roleId && e.scope === from)
        if (at === -1) return json({ moved: false })
        const [moved] = entries.splice(at, 1)
        // The grant itself moves, keeping its window and attributes.
        if (moved && !entries.some((e) => e.role === roleId && e.scope === to)) entries.push({ ...moved, scope: to })
        assignments.set(subjectId, entries)
        return json({ moved: true })
      }
      if (segments[2] === 'roles' && segments[3] !== undefined && method === 'DELETE') {
        const roleId = decodeURIComponent(segments[3])
        const scope = url.searchParams.get('scope')
        assignments.set(
          subjectId,
          scope === null
            ? entries.filter((e) => e.role !== roleId)
            : entries.filter((e) => !(e.role === roleId && e.scope === scope)),
        )
        return json({})
      }
      if (segments[2] === 'scoped-roles' && method === 'GET') {
        // Each grant with its window and attributes, which the adapter judges and hands to the engine.
        return json(entries.filter((e) => e.scope != null))
      }
      if (segments[2] === 'attributes') {
        if (method === 'GET') return json(attributes.get(subjectId) ?? {})
        if (method === 'PATCH') {
          attributes.set(subjectId, { ...(attributes.get(subjectId) ?? {}), ...(body as IamPrimitives.Attributes) })
          return json({})
        }
      }
    }

    return json({ error: `unhandled ${method} ${url.pathname}` }, 404)
  }) as unknown as typeof globalThis.fetch
}

runAdapterCompliance(
  'IamHttpAdapter',
  () =>
    new IamHttpAdapter({
      allowedHosts: ['iam.example.com'],
      baseUrl: 'https://iam.example.com/access',
      fetch: makeReferenceServer(),
      timeoutMs: 0,
    }),
  // The server owns the role catalog, so the unknown-role refusal clause still applies but its wording is waived. It
  // removes the grant too, so the refusal of a revoke under another spelling is its own.
  {
    delegatesRevoke: true,
    delegatesRoleExistence: true,
    failingStore: (write) =>
      new IamHttpAdapter({
        allowedHosts: ['iam.example.com'],
        baseUrl: 'https://iam.example.com/access',
        fetch: makeReferenceServer(write),
        timeoutMs: 0,
      }),
    supports: OPTIONAL_SUPPORT.IamHttpAdapter,
  },
)

// The adapter moves a grant in one PATCH, so the engine never revokes and assigns here, an unscoped grant included.
runEngineCapabilityCompliance(
  'IamHttpAdapter',
  () =>
    new IamHttpAdapter({
      allowedHosts: ['iam.example.com'],
      baseUrl: 'https://iam.example.com/access',
      fetch: makeReferenceServer(),
      timeoutMs: 0,
    }),
)

describe('the reference server sends a scoped grant with its window and attributes', () => {
  const FUTURE = '2999-01-01T00:00:00.000Z'
  const PAST = '2000-01-01T00:00:00.000Z'
  const adapterOver = (held: Record<string, IHeldGrant[]>) =>
    new IamHttpAdapter({
      allowedHosts: ['iam.example.com'],
      baseUrl: 'https://iam.example.com/access',
      fetch: makeReferenceServer(undefined, held),
      timeoutMs: 0,
    })

  it('answers the live grants with their attributes, and a move keeps them', async () => {
    const adapter = adapterOver({
      alice: [
        { attributes: { suspended: true }, expiresAt: FUTURE, role: 'member', scope: 'org-1' },
        { expiresAt: PAST, role: 'member', scope: 'org-2' },
        { role: 'member', scope: 'org-3', startsAt: FUTURE },
      ],
    })
    expect(await adapter.getSubjectScopedRoles('alice')).toEqual([
      { attributes: { suspended: true }, role: 'member', scope: 'org-1' },
    ])
    expect(await adapter.updateAssignmentScope('alice', 'member', 'org-1', 'org-4')).toBe(true)
    expect(await adapter.getSubjectScopedRoles('alice')).toEqual([
      { attributes: { suspended: true }, role: 'member', scope: 'org-4' },
    ])
  })
})
