import { beforeEach, describe, expect, it, vi } from 'vitest'
import { IamEngine } from '../../../core/engine'
import { hasIamErrorCode } from '../../../core/errors'
import type { AccessControl, IamAdapter } from '../../../core/types'
import { runAdapterCompliance } from '../../__compliance__/compliance'
import { runEngineCapabilityCompliance } from '../../__compliance__/engine-capability'
import { OPTIONAL_SUPPORT } from '../../__compliance__/optional-support'
import { IamPrismaAdapter, iamPrismaAdapter } from '../index'

type A = 'read' | 'write'
type R = 'post' | 'comment'
type Ro = 'viewer' | 'editor'
type S = 'org-1' | 'org-2'

/** The shape the adapter really sends to `upsert`, including the `update` half. */
interface IamUpsertArgs {
  where: { id: string }
  create: Record<string, unknown>
  update: Record<string, unknown>
}
interface PolicyRow {
  id: string
  name: string
  description: string | null
  version: number
  algorithm: string
  rules: unknown
  targets: unknown | null
}
interface RoleRow {
  id: string
  name: string
  description: string | null
  permissions: unknown
  inherits: string[] | null
  scope: string | null
  metadata: unknown | null
}
interface AssignmentRow {
  subjectId: string
  roleId: string
  scope: string | null
}
interface AttrRow {
  subjectId: string
  data: unknown
}

/** A Prisma-shaped error: the real client rejects with an `Error` carrying a `code`. */
function prismaError(code: string, message: string): Error & { code: string } {
  return Object.assign(new Error(message), { code })
}

/** Whether two column values are equal, as the database compares them. */
type Same = (stored: unknown, asked: unknown) => boolean

/** Equality `where` matcher that also understands a `NOT` block. */
function matchesWhere(row: AssignmentRow, where: Record<string, unknown>, same: Same): boolean {
  const fields: Record<string, unknown> = { roleId: row.roleId, scope: row.scope, subjectId: row.subjectId }
  for (const [key, value] of Object.entries(where)) {
    if (key === 'NOT') {
      if (typeof value !== 'object' || value === null) continue
      if (Object.entries(value).every(([k, v]) => same(fields[k], v))) return false
      continue
    }
    if (!same(fields[key], value)) return false
  }
  return true
}

/**
 * The key a column that ignores case, accents and trailing spaces compares by, as the `utf8mb4_unicode_ci` columns
 * Prisma makes on MySQL do.
 */
function foldId(value: string): string {
  return value.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase().trimEnd()
}

/**
 * `foreignKeys: false` is a database that holds no key on `AccessAssignment.roleId`. Prisma's `relationMode = "prisma"`
 * checks none on a create, and a schema can leave out `onDelete: Cascade`. `folds: true` is a database whose id columns
 * compare without case, accents or trailing spaces: it answers `ALICE` with the row of `alice`, and holds one of them.
 * `uniqueKey: false` is a table without `@@unique([subjectId, roleId, scope])`, as a schema of your own can be.
 * `jsonAsText: true` is SQLite, where `inherits` is a `Json` column that Prisma compares as the text it holds, so a row
 * whose text is spelled otherwise than Prisma writes it never equals what was read from it. `updatedAt: true` gives each
 * role row the `updatedAt` Prisma sets on every write, as the shipped schema has it.
 */
function makePrismaMock({
  foreignKeys = true,
  folds = false,
  jsonAsText = false,
  uniqueKey = true,
  updatedAt = false,
} = {}) {
  const policies = new Map<string, PolicyRow>()
  const roles = new Map<string, RoleRow>()
  const assignments: AssignmentRow[] = []
  const attrs = new Map<string, AttrRow>()
  const keyOf = (id: string): string => (folds ? foldId(id) : id)
  const same: Same = (stored, asked) =>
    typeof stored === 'string' && typeof asked === 'string' ? keyOf(stored) === keyOf(asked) : stored === asked
  /** With `jsonAsText`, the text each role's `inherits` is stored as. */
  const inheritsText = new Map<string, string>()
  let writes = 0
  /** Stores a role row as a write does: with `jsonAsText` its text, with `updatedAt` a later one than the last write's. */
  const storeRole = (key: string, row: RoleRow): RoleRow => {
    const next = updatedAt ? { ...row, updatedAt: new Date(Date.UTC(2026, 0, 1) + ++writes) } : row
    if (jsonAsText) inheritsText.set(key, JSON.stringify(row.inherits ?? []))
    roles.set(key, next)
    return next
  }
  /** Whether a role row passes `where`. An `id`, `inherits: { equals }` and an `updatedAt` are what the adapter sends. */
  const roleMatches = (key: string, row: RoleRow, where: Record<string, unknown>): boolean => {
    for (const [field, asked] of Object.entries(where)) {
      if (field === 'id') {
        if (!same(row.id, asked)) return false
      } else if (field === 'updatedAt') {
        const at: unknown = Reflect.get(row, 'updatedAt')
        if (!(asked instanceof Date) || !(at instanceof Date) || at.getTime() !== asked.getTime()) return false
      } else if (field === 'inherits' && typeof asked === 'object' && asked !== null && 'equals' in asked) {
        // `String[]` on Postgres compares the arrays, in order; SQLite compares the text.
        const held = jsonAsText ? inheritsText.get(key) : JSON.stringify(row.inherits)
        if (held !== JSON.stringify(asked.equals)) return false
      } else {
        throw new Error(`the mock reads no where on ${field}`)
      }
    }
    return true
  }

  return {
    accessPolicy: {
      findMany: vi.fn(async () => Array.from(policies.values())),
      findUnique: vi.fn(async ({ where }: { where: { id: string } }) => policies.get(keyOf(where.id)) ?? null),
      // Like a real `upsert`: `create` only on insert, `update` only on conflict.
      upsert: vi.fn(async ({ where, create, update }: IamUpsertArgs) => {
        const prev = policies.get(keyOf(where.id))
        const next = (prev ? { ...prev, ...update } : create) as unknown as PolicyRow
        policies.set(keyOf(where.id), next)
        return next
      }),
      // INFO: `deleteMany` reports a count on a miss, where Prisma's `delete` throws `P2025`.
      deleteMany: vi.fn(async ({ where }: { where: { id: string } }) => {
        const count = policies.delete(keyOf(where.id)) ? 1 : 0
        return { count }
      }),
    },
    accessRole: {
      findMany: vi.fn(async () => Array.from(roles.values())),
      findUnique: vi.fn(async ({ where }: { where: { id: string } }) => roles.get(keyOf(where.id)) ?? null),
      upsert: vi.fn(async ({ where, create, update }: IamUpsertArgs) => {
        const prev = roles.get(keyOf(where.id))
        return storeRole(keyOf(where.id), (prev ? { ...prev, ...update } : create) as unknown as RoleRow)
      }),
      // Like Prisma's: it changes the rows `where` matches, and creates none.
      updateMany: vi.fn(async ({ where, data }: { where: Record<string, unknown>; data: Record<string, unknown> }) => {
        let count = 0
        for (const [key, row] of [...roles]) {
          if (!roleMatches(key, row, where)) continue
          storeRole(key, { ...row, ...data } as RoleRow)
          count++
        }
        return { count }
      }),
      // See `accessPolicy.deleteMany`.
      deleteMany: vi.fn(async ({ where }: { where: { id: string } }) => {
        const count = roles.delete(keyOf(where.id)) ? 1 : 0
        // INFO: `AccessAssignment.role` is `onDelete: Cascade`, so the database drops the grants with the role.
        for (let i = assignments.length - 1; foreignKeys && i >= 0; i--) {
          if (same(assignments[i]?.roleId, where.id)) assignments.splice(i, 1)
        }
        return { count }
      }),
    },
    accessAssignment: {
      // Honours `roleId`, so an unrelated grant never reads as an existing one.
      findMany: vi.fn(
        async ({
          where,
          take,
        }: {
          where: { subjectId: string; roleId?: string; scope?: string | null }
          take?: number
        }) => {
          const hits = assignments.filter((a) => {
            if (!same(a.subjectId, where.subjectId)) return false
            if (where.roleId !== undefined && !same(a.roleId, where.roleId)) return false
            // Mirror Prisma: `scope: null` filter matches NULL rows only.
            if ('scope' in where) return same(a.scope, where.scope)
            return true
          })
          return take === undefined ? hits : hits.slice(0, take)
        },
      ),
      // INFO: the reference schema's `@@unique([subjectId, roleId, scope])` raises P2002 on a duplicate.
      create: vi.fn(async ({ data }: { data: Record<string, unknown> }) => {
        const row = data as unknown as AssignmentRow
        // INFO: `AccessAssignment.role` is a required relation, so a grant naming a missing role raises P2003.
        if (foreignKeys && !roles.has(keyOf(row.roleId))) {
          throw prismaError('P2003', 'Foreign key constraint failed on the field: `roleId`')
        }
        const clash = assignments.some(
          (a) => same(a.subjectId, row.subjectId) && same(a.roleId, row.roleId) && same(a.scope, row.scope),
        )
        if (uniqueKey && clash) {
          throw prismaError('P2002', 'Unique constraint failed on the fields: (`subjectId`,`roleId`,`scope`)')
        }
        assignments.push(row)
        return row
      }),
      deleteMany: vi.fn(async ({ where }: { where: Record<string, unknown> }) => {
        const before = assignments.length
        for (let i = assignments.length - 1; i >= 0; i--) {
          if (matchesWhere(assignments[i]!, where, same)) assignments.splice(i, 1)
        }
        return { count: before - assignments.length }
      }),
      updateMany: vi.fn(async ({ where, data }: { where: Record<string, unknown>; data: Record<string, unknown> }) => {
        let count = 0
        for (const a of assignments) {
          if (!matchesWhere(a, where, same)) continue
          Object.assign(a, data)
          count++
        }
        return { count }
      }),
    },
    accessSubjectAttr: {
      findUnique: vi.fn(
        async ({ where }: { where: { subjectId: string } }) => attrs.get(keyOf(where.subjectId)) ?? null,
      ),
      upsert: vi.fn(
        async ({
          where,
          create,
          update,
        }: {
          where: { subjectId: string }
          create: Record<string, unknown>
          update: Record<string, unknown>
        }) => {
          const existing = attrs.get(keyOf(where.subjectId))
          if (existing) {
            attrs.set(keyOf(where.subjectId), { ...existing, ...(update as Partial<AttrRow>) })
          } else {
            attrs.set(keyOf(where.subjectId), create as unknown as AttrRow)
          }
          return attrs.get(keyOf(where.subjectId))!
        },
      ),
    },
    /** Every grant row as stored, for a test to read or put back. */
    grantRows: {
      read: (): AssignmentRow[] => assignments.map((a) => ({ ...a })),
      restore(rows: readonly AssignmentRow[]): void {
        assignments.splice(0, assignments.length, ...rows.map((a) => ({ ...a })))
      },
    },
    /** With `jsonAsText`, stores the `inherits` of role `id` as `text`, as another writer may have spelled it. */
    spellInherits(id: string, text: string): void {
      inheritsText.set(keyOf(id), text)
    },
  }
}

// IamAdapter compliance - fresh prisma mock per call.
runAdapterCompliance('IamPrismaAdapter', () => new IamPrismaAdapter(makePrismaMock()), {
  supports: OPTIONAL_SUPPORT.IamPrismaAdapter,
})

// SECURITY: a grant of a role that is not stored, or one left by a deleted role, applies once a role is created
// under that id. The adapter must hold that line itself where the database does not.
runAdapterCompliance(
  'IamPrismaAdapter (no foreign key)',
  () => new IamPrismaAdapter(makePrismaMock({ foreignKeys: false })),
  { supports: OPTIONAL_SUPPORT.IamPrismaAdapter },
)

runEngineCapabilityCompliance('IamPrismaAdapter', () => new IamPrismaAdapter(makePrismaMock()))

// The ids the suite uses are of one spelling each, so a database that folds them must pass it as well.
runAdapterCompliance(
  'IamPrismaAdapter (ids compared without case or accents)',
  () => new IamPrismaAdapter(makePrismaMock({ folds: true })),
  { foldsIds: true, supports: OPTIONAL_SUPPORT.IamPrismaAdapter },
)

/** Stores roles so assignments naming them pass the `P2003` relation check. */
async function seedRoles(prisma: ReturnType<typeof makePrismaMock>, ...ids: string[]): Promise<void> {
  for (const id of ids) {
    const row = { id, name: id, permissions: [] }
    await prisma.accessRole.upsert({ create: row, update: row, where: { id } })
  }
}

describe('IamPrismaAdapter', () => {
  let prisma: ReturnType<typeof makePrismaMock>
  let adapter: IamPrismaAdapter<A, R, Ro, S>

  beforeEach(() => {
    prisma = makePrismaMock()
    adapter = new IamPrismaAdapter<A, R, Ro, S>(prisma)
  })

  describe('IamAdapter.IPolicyStore', () => {
    const policy: AccessControl.IPolicy<A, R, Ro> = {
      id: 'p1',
      name: 'Test AccessControl.IPolicy',
      description: 'desc',
      version: 1,
      algorithm: 'deny-overrides',
      rules: [],
      targets: { actions: ['read'] },
    }

    it('listPolicies returns empty initially', async () => {
      expect(await adapter.listPolicies()).toEqual([])
    })

    it('savePolicy writes via upsert', async () => {
      await adapter.savePolicy(policy)
      expect(prisma.accessPolicy.upsert).toHaveBeenCalledOnce()
      const list = await adapter.listPolicies()
      expect(list).toHaveLength(1)
      expect(list[0]?.id).toBe('p1')
    })

    it('getPolicy roundtrips description and targets', async () => {
      await adapter.savePolicy(policy)
      const got = await adapter.getPolicy('p1')
      expect(got?.description).toBe('desc')
      expect(got?.targets).toEqual({ actions: ['read'] })
    })

    it('getPolicy null when missing', async () => {
      expect(await adapter.getPolicy('nope')).toBeNull()
    })

    it('savePolicy normalizes optional fields to null', async () => {
      await adapter.savePolicy({
        id: 'p2',
        name: 'Bare',
        algorithm: 'allow-overrides',
        rules: [],
      })
      const args = (prisma.accessPolicy.upsert as ReturnType<typeof vi.fn>).mock.calls[0]![0] as {
        create: Record<string, unknown>
      }
      expect(args.create.description).toBeNull()
      expect(args.create.targets).toBeNull()
      expect(args.create.version).toBe(1)
    })

    it('toPolicy converts null description back to undefined', async () => {
      await adapter.savePolicy({
        id: 'p3',
        name: 'Bare',
        algorithm: 'first-match',
        rules: [],
      })
      const got = await adapter.getPolicy('p3')
      expect(got?.description).toBeUndefined()
      expect(got?.targets).toBeUndefined()
    })

    it('deletePolicy removes the row', async () => {
      await adapter.savePolicy(policy)
      await adapter.deletePolicy('p1')
      expect(prisma.accessPolicy.deleteMany).toHaveBeenCalledWith({ where: { id: 'p1' } })
      expect(await adapter.listPolicies()).toEqual([])
    })

    // INFO: Prisma's `delete` raises `P2025` when nothing matches, so a retried delete must not use it.
    it('deletePolicy is idempotent, like every other adapter', async () => {
      await adapter.savePolicy(policy)
      await adapter.deletePolicy('p1')
      await expect(adapter.deletePolicy('p1')).resolves.toBeUndefined()
      await expect(adapter.deletePolicy('never-existed')).resolves.toBeUndefined()
    })
  })

  describe('IamAdapter.IRoleStore', () => {
    const role: AccessControl.IRole<A, R, Ro, S> = {
      id: 'editor',
      name: 'Editor',
      description: 'Can edit',
      permissions: [{ action: 'write', resource: 'post' }],
      inherits: ['viewer'] as Ro[],
      scope: 'org-1',
      metadata: { color: 'blue' },
    }

    it('listRoles empty', async () => {
      expect(await adapter.listRoles()).toEqual([])
    })

    it('saveRole + getRole roundtrip', async () => {
      await adapter.saveRole(role)
      const got = await adapter.getRole('editor')
      expect(got).toMatchObject({
        id: 'editor',
        name: 'Editor',
        description: 'Can edit',
        inherits: ['viewer'],
        scope: 'org-1',
        metadata: { color: 'blue' },
      })
    })

    it('getRole null when missing', async () => {
      expect(await adapter.getRole('nope')).toBeNull()
    })

    it('saveRole normalizes optionals', async () => {
      await adapter.saveRole({
        id: 'minimal' as Ro,
        name: 'Minimal',
        permissions: [],
      })
      const args = (prisma.accessRole.upsert as ReturnType<typeof vi.fn>).mock.calls[0]![0] as {
        create: Record<string, unknown>
      }
      expect(args.create.description).toBeNull()
      expect(args.create.scope).toBeNull()
      expect(args.create.metadata).toBeNull()
      expect(args.create.inherits).toEqual([])
    })

    // The write path sends `inherits: []`, but the read omits absent keys so every adapter returns the same shape.
    it('toRole omits the keys the stored role does not have', async () => {
      const saved = { id: 'r2' as Ro, name: 'R', permissions: [] }
      await adapter.saveRole(saved)
      const got = await adapter.getRole('r2')

      expect(got).toEqual(saved)
      expect(Object.keys(got ?? {}).sort()).toEqual(['id', 'name', 'permissions'])
      expect('inherits' in (got ?? {})).toBe(false)
      expect('description' in (got ?? {})).toBe(false)
      expect('scope' in (got ?? {})).toBe(false)
      expect('metadata' in (got ?? {})).toBe(false)
    })

    it('toRole keeps every key the stored role does have', async () => {
      const saved = {
        id: 'r3' as Ro,
        name: 'R3',
        description: 'has one',
        permissions: [],
        inherits: ['viewer' as Ro],
        scope: 'org-1' as S,
        metadata: { tier: 'gold' },
      }
      await adapter.saveRole(saved)
      expect(await adapter.getRole('r3')).toEqual(saved)
    })

    it('deleteRole removes the row', async () => {
      await adapter.saveRole(role)
      await adapter.deleteRole('editor')
      expect(await adapter.listRoles()).toEqual([])
    })
  })

  describe('IamAdapter.ISubjectStore', () => {
    beforeEach(async () => {
      await seedRoles(prisma, 'editor', 'viewer')
    })

    // INFO: a repeat scoped `create` raises `P2002`; a repeat unscoped one inserts again, since SQL unique
    // indexes do not collapse `NULL`s.
    it('assignRole is idempotent for a scoped grant', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await expect(adapter.assignRole('user-1', 'editor' as Ro, 'org-1')).resolves.toBeUndefined()
      expect(await adapter.getSubjectScopedRoles('user-1')).toEqual([{ role: 'editor', scope: 'org-1' }])
    })

    it('assignRole does not accumulate duplicate rows for an unscoped grant', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro)
      expect(prisma.accessAssignment.create).toHaveBeenCalledOnce()
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
    })

    // Without this, an `assignRole` that stopped writing after the first call would pass the tests above.
    it('control: distinct grants are still distinct rows', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-2')
      expect(prisma.accessAssignment.create).toHaveBeenCalledTimes(3)
      expect((await adapter.getSubjectScopedRoles('user-1')).map((r) => r.scope).sort()).toEqual(['org-1', 'org-2'])
    })

    // On a client with `$transaction`, as Prisma's own: on the `tx` of a transaction see `prisma-with-client.test.ts`.
    it('two identical grants at the same moment both succeed and leave one row', async () => {
      const client = new IamPrismaAdapter<A, R, Ro, S>(withTransactions(prisma))
      await Promise.all([
        client.assignRole('user-1', 'editor' as Ro, 'org-1'),
        client.assignRole('user-1', 'editor' as Ro, 'org-1'),
      ])
      // Both looked before either one wrote, so the second `create` was refused with `P2002`.
      expect(prisma.accessAssignment.create).toHaveBeenCalledTimes(2)
      expect(await adapter.getSubjectScopedRoles('user-1')).toEqual([{ role: 'editor', scope: 'org-1' }])
    })

    it.each<[string, unknown]>([
      ['a Prisma error', prismaError('P1001', "Can't reach database server")],
      ['plain text', 'connection closed'],
    ])('assignRole passes on any other failure of the write, here %s', async (_name, failure) => {
      vi.mocked(prisma.accessAssignment.create).mockRejectedValueOnce(failure)
      await expect(adapter.assignRole('user-1', 'editor' as Ro)).rejects.toBe(failure)
    })

    it('deleteRole is idempotent, like every other adapter', async () => {
      await adapter.saveRole({ id: 'r-gone' as Ro, name: 'R', permissions: [] })
      await adapter.deleteRole('r-gone')
      await expect(adapter.deleteRole('r-gone')).resolves.toBeUndefined()
      await expect(adapter.deleteRole('never-existed')).resolves.toBeUndefined()
    })

    it('getSubjectRoles returns deduplicated list', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await adapter.assignRole('user-1', 'viewer' as Ro)
      const out = await adapter.getSubjectRoles('user-1')
      expect(out.sort()).toEqual(['editor', 'viewer'])
    })

    it('getSubjectScopedRoles returns only scoped', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro) // unscoped
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await adapter.assignRole('user-1', 'viewer' as Ro, 'org-2')
      const out = await adapter.getSubjectScopedRoles('user-1')
      expect(out).toHaveLength(2)
      expect(out).toContainEqual({ role: 'editor', scope: 'org-1' })
      expect(out).toContainEqual({ role: 'viewer', scope: 'org-2' })
    })

    it('assignRole writes scope:null when omitted', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      const call = (prisma.accessAssignment.create as ReturnType<typeof vi.fn>).mock.calls[0]![0] as {
        data: Record<string, unknown>
      }
      expect(call.data.scope).toBeNull()
    })

    it('revokeRole without scope clears all scopes', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await adapter.revokeRole('user-1', 'editor' as Ro)
      expect(await adapter.getSubjectRoles('user-1')).toEqual([])
    })

    it('revokeRole refuses an empty-string scope and leaves both grants standing', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await expect(adapter.revokeRole('user-1', 'editor' as Ro, '' as S)).rejects.toThrow('IAM_SCOPE_INVALID')
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
      expect((await adapter.getSubjectScopedRoles('user-1')).map((r) => r.scope)).toEqual(['org-1'])
    })

    it('revokeRole with scope only clears matching scope', async () => {
      await adapter.assignRole('user-1', 'editor' as Ro)
      await adapter.assignRole('user-1', 'editor' as Ro, 'org-1')
      await adapter.revokeRole('user-1', 'editor' as Ro, 'org-1')
      const remaining = await adapter.getSubjectScopedRoles('user-1')
      expect(remaining).toEqual([])
      expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
    })

    it('getSubjectAttributes returns {} when missing', async () => {
      expect(await adapter.getSubjectAttributes('nobody')).toEqual({})
    })

    it('setSubjectAttributes upsert + merge', async () => {
      await adapter.setSubjectAttributes('user-1', { team: 'A' })
      await adapter.setSubjectAttributes('user-1', { plan: 'pro' })
      const got = await adapter.getSubjectAttributes('user-1')
      expect(got).toEqual({ team: 'A', plan: 'pro' })
    })

    it('setSubjectAttributes overwrites existing keys on merge', async () => {
      await adapter.setSubjectAttributes('user-1', { team: 'A' })
      await adapter.setSubjectAttributes('user-1', { team: 'B' })
      expect((await adapter.getSubjectAttributes('user-1')).team).toBe('B')
    })
  })

  describe('iamPrismaAdapter factory', () => {
    it('builds an adapter equivalent to `new IamPrismaAdapter(...)`', async () => {
      const built = iamPrismaAdapter(makePrismaMock())
      expect(built).toBeInstanceOf(IamPrismaAdapter)
      await built.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] })
      expect((await built.listPolicies()).map((p) => p.id)).toEqual(['p1'])
    })

    it('binds the client it was handed, not a shared one', async () => {
      const a = iamPrismaAdapter(makePrismaMock())
      const b = iamPrismaAdapter(makePrismaMock())
      await a.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] })
      expect(await b.listPolicies()).toEqual([])
    })
  })
})

// A mock more forgiving than the driver would hide real divergences, so it must reject what Prisma rejects.
// SECURITY: with `relationMode = "prisma"` the database checks no foreign key, so the adapter alone keeps a grant from
// outliving its role, also when the grant and the delete of the role run at once. Otherwise a role created later under
// that id goes to its holder again. With the key, `onDelete: Cascade` covers it, which the control pins.
describe.each([
  ['with `relationMode = "prisma"`', false],
  ['CONTROL: with the foreign key', true],
] as const)('a grant made while its role is deleted does not outlive it, %s', (_label, foreignKeys) => {
  /** Holds the next call of `fn`, once it has run, until `release` is called. */
  function pauseAfterNext(fn: ReturnType<typeof vi.fn>) {
    const real = fn.getMockImplementation() as ((...args: unknown[]) => Promise<unknown>) | undefined
    if (real === undefined) throw new Error('the mock has no implementation to hold')
    let reached!: () => void
    let release!: () => void
    const atGate = new Promise<void>((resolve) => {
      reached = resolve
    })
    const held = new Promise<void>((resolve) => {
      release = resolve
    })
    fn.mockImplementationOnce(async (...args: unknown[]) => {
      const out = await real(...args)
      reached()
      await held
      return out
    })
    return { atGate, release: () => release() }
  }

  async function seeded() {
    const mock = makePrismaMock({ foreignKeys })
    await seedRoles(mock, 'temp')
    const adapter = new IamPrismaAdapter<A, R, Ro, S>(mock)
    const grantsOf = async (roleId: string) =>
      (await mock.accessAssignment.findMany({ where: { subjectId: 'mallory' } })).filter((a) => a.roleId === roleId)
    return { adapter, grantsOf, mock }
  }

  const outcome = (call: Promise<unknown>) =>
    call.then(
      () => 'granted',
      (err: unknown) => (hasIamErrorCode(err, 'IAM_ROLE_NOT_FOUND') ? 'refused' : err),
    )

  it('assignRole that read the role before the delete is refused, and leaves no grant', async () => {
    const { adapter, grantsOf, mock } = await seeded()
    const { atGate, release } = pauseAfterNext(mock.accessRole.findUnique)
    const granting = outcome(adapter.assignRole('mallory', 'temp' as Ro))
    await atGate
    await adapter.deleteRole('temp')
    release()

    expect(await granting).toBe('refused')
    expect(await grantsOf('temp')).toEqual([])
    await seedRoles(mock, 'temp')
    expect(await adapter.getSubjectRoles('mallory')).toEqual([])
  })

  it('assignRole made while the delete runs leaves no grant once the role is gone', async () => {
    const { adapter, grantsOf, mock } = await seeded()
    const { atGate, release } = pauseAfterNext(mock.accessAssignment.deleteMany)
    const deleting = adapter.deleteRole('temp')
    await atGate
    await outcome(adapter.assignRole('mallory', 'temp' as Ro))
    release()
    await deleting

    expect(await grantsOf('temp')).toEqual([])
    await seedRoles(mock, 'temp')
    expect(await adapter.getSubjectRoles('mallory')).toEqual([])
  })

  it('assignRole refuses a role that is not stored, also where a grant of it was left behind', async () => {
    const { adapter, mock } = await seeded()
    await mock.accessRole.deleteMany({ where: { id: 'temp' } })
    if (!foreignKeys)
      await mock.accessAssignment.create({ data: { roleId: 'temp', scope: null, subjectId: 'mallory' } })
    expect(await outcome(adapter.assignRole('mallory', 'temp' as Ro))).toBe('refused')
  })
})

// SECURITY: deleteRole reads every role once, then writes back each one that inherited the deleted role. Up to 6.0.0
// it upserted the whole row it had read, so a saveRole made meanwhile was undone, a permission it took away included,
// and a role another admin deleted meanwhile was created again. Either is a wrong allow.
describe('deleteRole takes an inherits edge away without undoing a write made meanwhile', () => {
  const viewer: AccessControl.IRole = {
    id: 'viewer',
    name: 'Viewer',
    permissions: [{ action: 'read', resource: 'post' }],
  }
  const editor: AccessControl.IRole = {
    id: 'editor',
    name: 'Editor',
    permissions: [{ action: 'write', resource: 'post' }],
  }
  const staff: AccessControl.IRole = {
    id: 'staff',
    inherits: ['editor', 'viewer'],
    name: 'Staff',
    permissions: [
      { action: 'read', resource: 'comment' },
      { action: 'write', resource: 'comment' },
    ],
  }
  type Mock = ReturnType<typeof makePrismaMock>
  type UpdateManyArgs = { where: Record<string, unknown>; data: Record<string, unknown> }

  async function seeded(options: Parameters<typeof makePrismaMock>[0] = {}) {
    const mock = makePrismaMock(options)
    const adapter = new IamPrismaAdapter(mock)
    for (const role of [viewer, editor, staff]) await adapter.saveRole(role)
    return { adapter, mock }
  }

  /** Runs `write` once the rewrite has read the roles, before it writes any of them back. */
  function onceTheRolesAreRead(mock: Mock, write: () => Promise<unknown>): void {
    const read = mock.accessRole.findMany.getMockImplementation()
    if (read === undefined) throw new Error('the mock has no findMany to hold')
    mock.accessRole.findMany.mockImplementationOnce(async () => {
      // A copy, as a database answers: a write made afterwards does not change it.
      const rows = structuredClone(await read())
      await write()
      return rows
    })
  }

  /** Runs `write` just before each write of role `id` that `updateMany` is asked for. */
  function beforeEachWriteOf(mock: Mock, id: string, write: () => Promise<unknown>): void {
    const update = mock.accessRole.updateMany.getMockImplementation()
    if (update === undefined) throw new Error('the mock has no updateMany to hold')
    mock.accessRole.updateMany.mockImplementation(async (args: UpdateManyArgs) => {
      if (args.where.id === id) await write()
      return update(args)
    })
  }

  /** How `run` ended, its error's message or `'resolved'`, and each `console.warn` line it made. */
  async function warnedWhile(run: () => Promise<unknown>): Promise<{ outcome: string; warned: string[] }> {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const outcome = await run().then(
        () => 'resolved',
        (err: unknown) => (err instanceof Error ? err.message : String(err)),
      )
      return { outcome, warned: warn.mock.calls.map((args) => args.join(' ')) }
    } finally {
      warn.mockRestore()
    }
  }

  const inheritsOf = async (adapter: IamPrismaAdapter, id: string) => (await adapter.getRole(id))?.inherits ?? []

  it('keeps a permission a saveRole took away meanwhile', async () => {
    const { adapter, mock } = await seeded()
    const fewer = { ...staff, permissions: [{ action: 'read', resource: 'comment' }] }
    onceTheRolesAreRead(mock, () => adapter.saveRole(fewer))
    await adapter.deleteRole('editor')
    expect(await adapter.getRole('staff')).toEqual({ ...fewer, inherits: ['viewer'] })
  })

  // SECURITY: written back, the inherit the admin took away grants the parent's permissions again.
  it('keeps an inherit a saveRole took away meanwhile', async () => {
    const { adapter, mock } = await seeded()
    onceTheRolesAreRead(mock, () => adapter.saveRole({ ...staff, inherits: ['editor'] }))
    await adapter.deleteRole('editor')
    expect(await inheritsOf(adapter, 'staff')).toEqual([])
  })

  it('does not store again a role another admin deleted meanwhile', async () => {
    const { adapter, mock } = await seeded()
    onceTheRolesAreRead(mock, () => adapter.deleteRole('staff'))
    await adapter.deleteRole('editor')
    expect((await adapter.listRoles()).map((r) => r.id)).toEqual(['viewer'])
  })

  it('reports a role that changed before each of five writes and rejects, once the others have lost the edge', async () => {
    const { adapter, mock } = await seeded()
    await adapter.saveRole({ id: 'lead', inherits: ['editor'], name: 'Lead', permissions: [] })
    let saves = 0
    // Another admin saves staff just before each write, each time with its parents in the other order.
    beforeEachWriteOf(mock, 'staff', () =>
      adapter.saveRole({ ...staff, inherits: ++saves % 2 === 1 ? ['viewer', 'editor'] : ['editor', 'viewer'] }),
    )
    const run = await warnedWhile(() => adapter.deleteRole('editor'))
    expect({
      ...run,
      lead: await inheritsOf(adapter, 'lead'),
      writesOfStaff: mock.accessRole.updateMany.mock.calls.filter(([args]) => args.where.id === 'staff').length,
    }).toEqual({
      lead: [],
      outcome:
        'IamPrismaAdapter: role "staff" changed before each of 5 writes that would take away its inherits edge to "editor"',
      warned: [
        '[@gentleduck/iam:prisma] unfinished sweep "roles:editor": the role was deleted but role "staff" may still ' +
          'inherit it: that row changed before each of 5 writes. Call deleteRole again.',
      ],
      writesOfStaff: 5,
    })
  })

  // Deleted first, the role and its grants would be gone while staff kept its edge to the id.
  it('refuses on a client whose accessRole has no updateMany, before it deletes the role or its grants', async () => {
    const mock = makePrismaMock()
    const { updateMany: _, ...accessRole } = mock.accessRole
    const adapter = new IamPrismaAdapter({ ...mock, accessRole })
    for (const role of [viewer, editor, staff]) await adapter.saveRole(role)
    await adapter.assignRole('alice', 'editor')
    const run = await warnedWhile(() => adapter.deleteRole('editor'))
    expect({
      ...run,
      grants: await adapter.getSubjectRoles('alice'),
      roles: (await adapter.listRoles()).map((r) => [r.id, r.inherits ?? []]),
    }).toEqual({
      grants: ['editor'],
      outcome:
        'IamPrismaAdapter: this client has no accessRole.updateMany, which deleteRole needs to take "editor" out of ' +
        'the roles that inherit it. Nothing was deleted.',
      roles: [
        ['viewer', []],
        ['editor', []],
        ['staff', ['editor', 'viewer']],
      ],
      warned: [],
    })
  })

  // SECURITY: a role that keeps the edge gives its holders a role saved again under the deleted id.
  it('goes on past a role row it cannot read, and rejects with IAM_UNREADABLE_ROLE once the others lost the edge', async () => {
    const mock = makePrismaMock()
    const adapter = new IamPrismaAdapter(mock)
    for (const role of [viewer, editor]) await adapter.saveRole(role)
    // Read before staff. Its `permissions` is a string, so the adapter cannot read the row.
    const broken = { id: 'broken', inherits: ['editor'], name: 'Broken', permissions: 'not-an-array' }
    await mock.accessRole.upsert({ create: broken, update: broken, where: { id: 'broken' } })
    await adapter.saveRole(staff)
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const refused = await adapter.deleteRole('editor').then(
      () => false,
      (err: unknown) => hasIamErrorCode(err, 'IAM_UNREADABLE_ROLE'),
    )
    warn.mockRestore()
    expect({ refused, staff: await inheritsOf(adapter, 'staff') }).toEqual({ refused: true, staff: ['viewer'] })
  })

  // On SQLite Prisma compares a `Json` column as the text it holds, so a row another writer spelled otherwise never
  // equals what was read from it. There the rewrite compares the `updatedAt` Prisma sets on each write instead.
  describe('on SQLite, where Prisma compares a JSON column as text', () => {
    it('takes the edge away from a row whose text is spelled otherwise', async () => {
      const { adapter, mock } = await seeded({ jsonAsText: true, updatedAt: true })
      mock.spellInherits('staff', '["editor", "viewer"]')
      await adapter.deleteRole('editor')
      expect(await inheritsOf(adapter, 'staff')).toEqual(['viewer'])
    })

    it('and keeps an inherit a saveRole took away just before the write that compares updatedAt', async () => {
      const { adapter, mock } = await seeded({ jsonAsText: true, updatedAt: true })
      mock.spellInherits('staff', '["editor", "viewer"]')
      let writes = 0
      beforeEachWriteOf(mock, 'staff', async () => {
        if (++writes === 2) await adapter.saveRole({ ...staff, inherits: ['editor'] })
      })
      await adapter.deleteRole('editor')
      expect(await inheritsOf(adapter, 'staff')).toEqual([])
    })

    it('reports a row without updatedAt and rejects, and saving that role again lets deleteRole finish', async () => {
      const { adapter, mock } = await seeded({ jsonAsText: true })
      mock.spellInherits('staff', '["editor", "viewer"]')
      const run = await warnedWhile(() => adapter.deleteRole('editor'))
      const kept = await inheritsOf(adapter, 'staff')
      await adapter.saveRole(staff)
      await adapter.deleteRole('editor')
      expect({ ...run, kept, now: await inheritsOf(adapter, 'staff') }).toEqual({
        kept: ['editor', 'viewer'],
        now: ['viewer'],
        outcome:
          'IamPrismaAdapter: role "staff" could not be compared with what was read from it, so its inherits edge to ' +
          '"editor" was not taken away',
        warned: [
          '[@gentleduck/iam:prisma] unfinished sweep "roles:editor": the role was deleted but role "staff" may still ' +
            'inherit it: that row does not compare equal to what was read from it, and has no updatedAt to compare ' +
            'instead. Save that role again, then call deleteRole again.',
        ],
      })
    })
  })
})

describe('the prisma mock rejects what Prisma rejects', () => {
  it('raises P2002 on a duplicate (subjectId, roleId, scope)', async () => {
    const prisma = makePrismaMock()
    await seedRoles(prisma, 'editor')
    const row = { roleId: 'editor', scope: null, subjectId: 'user-1' }
    await prisma.accessAssignment.create({ data: row })
    await expect(prisma.accessAssignment.create({ data: row })).rejects.toMatchObject({ code: 'P2002' })
  })

  it("so the adapter's duplicate-assign pre-check is what keeps the write legal", async () => {
    const mock = makePrismaMock()
    await seedRoles(mock, 'editor')
    const adapter = new IamPrismaAdapter<A, R, Ro, S>(mock)
    await adapter.assignRole('user-1', 'editor')
    // The `findMany` pre-check skips `create` here.
    await expect(adapter.assignRole('user-1', 'editor')).resolves.toBeUndefined()
    expect(await adapter.getSubjectRoles('user-1')).toEqual(['editor'])
  })

  it('interprets `NOT` in a deleteMany where-clause', async () => {
    const prisma = makePrismaMock()
    await seedRoles(prisma, 'editor')
    await prisma.accessAssignment.create({ data: { roleId: 'editor', scope: 'org-1', subjectId: 'user-1' } })
    await prisma.accessAssignment.create({ data: { roleId: 'editor', scope: 'org-2', subjectId: 'user-1' } })
    // Drops the row on `org-2` but never the one on `org-1`.
    const result = await prisma.accessAssignment.deleteMany({
      where: { NOT: { scope: 'org-1' }, roleId: 'editor', scope: 'org-2', subjectId: 'user-1' },
    })
    expect(result.count).toBe(1)
    expect(await prisma.accessAssignment.findMany({ where: { subjectId: 'user-1' } })).toHaveLength(1)
  })

  it('runs the conflict-drop end to end: moving onto a scope the subject already holds', async () => {
    const mock = makePrismaMock()
    await seedRoles(mock, 'editor')
    const adapter = new IamPrismaAdapter<A, R, Ro, S>(mock)
    await adapter.assignRole('user-1', 'editor', 'org-1')
    await adapter.assignRole('user-1', 'editor', 'org-2')
    expect(await adapter.updateAssignmentScope('user-1', 'editor', 'org-1', 'org-2')).toBe(true)
    expect(await adapter.getSubjectScopedRoles?.('user-1')).toEqual([{ role: 'editor', scope: 'org-2' }])
  })
})

/**
 * The policy, role and grant tables of a database that keeps text as UTF-8, as Postgres does through Prisma: half of a
 * surrogate pair becomes U+FFFD in an id. `inherits` is kept as given, as a MySQL or SQLite `Json` column keeps a `\u`
 * escape. With `fold`, the ids also compare without case, as the `utf8mb4_unicode_ci` tables Prisma makes on MySQL do.
 */
function utf8RoleStore({ fold = false }: { fold?: boolean } = {}) {
  const kept = (text: string) => Buffer.from(text, 'utf8').toString('utf8')
  /** The form the id column compares. */
  const key = (text: string) => (fold ? kept(text).toLowerCase() : kept(text))
  const policies = new Map<string, PolicyRow>()
  const roles = new Map<string, RoleRow>()
  const grants: AssignmentRow[] = []
  /** Whether a grant row holds every key of `where`, each compared in the form the column compares. */
  const holds = (row: AssignmentRow, where: Partial<AssignmentRow>): boolean =>
    Object.entries(where).every(([name, wanted]) => {
      const held: unknown = Reflect.get(row, name)
      if (wanted === null || held === null) return wanted === held
      return typeof wanted === 'string' && typeof held === 'string' && key(held) === key(wanted)
    })
  const client = {
    accessAssignment: {
      deleteMany: vi.fn(async ({ where }: { where: Partial<AssignmentRow> }) => {
        const before = grants.length
        for (let i = grants.length - 1; i >= 0; i--) if (holds(grants[i] as AssignmentRow, where)) grants.splice(i, 1)
        return { count: before - grants.length }
      }),
      findMany: vi.fn(async ({ where }: { where: Partial<AssignmentRow> }) => grants.filter((g) => holds(g, where))),
      updateMany: vi.fn(async ({ data, where }: { data: Partial<AssignmentRow>; where: Partial<AssignmentRow> }) => {
        let count = 0
        for (const [i, row] of grants.entries()) {
          if (!holds(row, where)) continue
          grants[i] = { ...row, ...data, ...(typeof data.scope === 'string' && { scope: kept(data.scope) }) }
          count++
        }
        return { count }
      }),
    },
    accessPolicy: {
      deleteMany: vi.fn(async ({ where }: { where: { id: string } }) => ({
        count: policies.delete(key(where.id)) ? 1 : 0,
      })),
      findMany: vi.fn(async () => [...policies.values()]),
      findUnique: vi.fn(async ({ where }: { where: { id: string } }) => policies.get(key(where.id)) ?? null),
    },
    accessRole: {
      deleteMany: vi.fn(async ({ where }: { where: { id: string } }) => ({
        count: roles.delete(key(where.id)) ? 1 : 0,
      })),
      findMany: vi.fn(async () => [...roles.values()]),
      // As the database does: the id is compared in the form it keeps.
      findUnique: vi.fn(async ({ where }: { where: { id: string } }) => roles.get(key(where.id)) ?? null),
      // Every key of `where` must hold: the id in the form kept, `{ equals }` as JSON, any other as it is.
      updateMany: vi.fn(async ({ data, where }: { data: Partial<RoleRow>; where: Record<string, unknown> }) => {
        const row = roles.get(key(String(where.id)))
        if (row === undefined) return { count: 0 }
        for (const [key, wanted] of Object.entries(where)) {
          if (key === 'id') continue
          const held: unknown = Reflect.get(row, key)
          const equals =
            wanted !== null && typeof wanted === 'object' && 'equals' in wanted
              ? JSON.stringify(held) === JSON.stringify(wanted.equals)
              : JSON.stringify(held) === JSON.stringify(wanted)
          if (!equals) return { count: 0 }
        }
        roles.set(key(row.id), { ...row, ...data })
        return { count: 1 }
      }),
      upsert: vi.fn(async ({ where, create, update }: IamUpsertArgs) => {
        const prev = roles.get(key(where.id))
        const next = { ...((prev ? { ...prev, ...update } : create) as unknown as RoleRow), id: kept(where.id) }
        roles.set(key(next.id), next)
        return next
      }),
    },
  }
  const seed = (id: string, inherits: string[] = []) =>
    roles.set(key(id), {
      description: null,
      id: kept(id),
      inherits,
      metadata: null,
      name: id,
      permissions: [],
      scope: null,
    })
  const seedPolicy = (id: string) =>
    policies.set(key(id), {
      algorithm: 'deny-overrides',
      description: null,
      id: kept(id),
      name: id,
      rules: [],
      targets: null,
      version: 1,
    })
  const edges = () => Object.fromEntries([...roles.values()].map((r) => [r.id, r.inherits]))
  const ids = () => ({ policies: [...policies.values()].map((p) => p.id), roles: [...roles.values()].map((r) => r.id) })
  /** Stores `editor` for `u` at `scope`, in the form the store keeps. */
  const grant = (scope: string) => grants.push({ roleId: 'editor', scope: kept(scope), subjectId: 'u' })
  const scopes = () => grants.map((g) => g.scope)
  return { adapter: new IamPrismaAdapter(client as never), edges, grant, ids, scopes, seed, seedPolicy }
}

describe('IamPrismaAdapter deleteRole on a store that keeps text as UTF-8', () => {
  // SECURITY: an edge left to a deleted role re-attaches to a role saved again under its id.
  it('by r\\uD800 takes the edges to r\\uFFFD, the role the store deleted, and no other edge', async () => {
    const { adapter, edges, seed } = utf8RoleStore()
    seed('r\uFFFD')
    seed('member', ['r\uFFFD'])
    seed('other', ['r', 'r\uFFFD\uFFFD', 'rx'])
    await adapter.deleteRole('r\uD800')
    expect(edges()).toEqual({ member: [], other: ['r', 'r\uFFFD\uFFFD', 'rx'] })
  })

  it('by r\\uFFFD takes an edge 6.0.0 kept as r\\ud800, so the store reads again', async () => {
    const { adapter, edges, seed } = utf8RoleStore()
    seed('r\uD800')
    seed('staff', ['r\uD800', 'r'])
    await adapter.deleteRole('r\uFFFD')
    expect(edges()).toEqual({ staff: ['r'] })
  })
})

// SECURITY: a store that keeps text as UTF-8 cannot hold `p\uD800` and `p\uFFFD` apart, and its `WHERE` for the one
// reaches the row of the other: the same row, not another spelling. A delete by the form 6.0.0 saved takes it. A read
// by half of a pair still names no row, and another case is still another spelling.
// SECURITY: the engine takes a `fromScope` with half of a surrogate pair as a lookup, as a revoke is, so it can name a
// grant 6.0.0 wrote that way. The store keeps that grant at U+FFFD, and the move's `deleteMany` and `updateMany` reach
// it, so it is the grant asked for. Read as another spelling, the move answered `false` while the grant was there.
describe('IamPrismaAdapter updateAssignmentScope from half of a surrogate pair, on a store that keeps text as UTF-8', () => {
  it('a move from org\\uD800 to org-2 moves the grant kept at org\\uFFFD', async () => {
    const { adapter, grant, scopes } = utf8RoleStore()
    grant('org\uFFFD')
    expect({
      moved: await adapter.updateAssignmentScope('u', 'editor', 'org\uD800', 'org-2'),
      scopes: scopes(),
    }).toEqual({
      moved: true,
      scopes: ['org-2'],
    })
  })

  it('ORG\\uD800 is still another spelling of org\\uFFFD where ids ignore case', async () => {
    const { adapter, grant, scopes } = utf8RoleStore({ fold: true })
    grant('org\uFFFD')
    expect({
      moved: await adapter.updateAssignmentScope('u', 'editor', 'ORG\uD800', 'org-2'),
      scopes: scopes(),
    }).toEqual({
      moved: false,
      scopes: ['org\uFFFD'],
    })
  })

  it.each(['org-2', 'org\uFFFD'])('when %s already holds the grant, the move ends with one grant there', async (to) => {
    const { adapter, grant, scopes } = utf8RoleStore()
    grant('org\uFFFD')
    if (to !== 'org\uFFFD') grant(to)
    expect({ moved: await adapter.updateAssignmentScope('u', 'editor', 'org\uD800', to), scopes: scopes() }).toEqual({
      moved: true,
      scopes: [to],
    })
  })

  // The engine refuses a `toScope` with half of a pair, so only a direct call names one. The store keeps the move at
  // U+FFFD, and its `deleteMany` reaches the grant kept there, so that grant is the one the move lands on.
  it('a move to org\\uD800 while org\\uFFFD holds the grant ends with one grant there', async () => {
    const { adapter, grant, scopes } = utf8RoleStore()
    grant('org-1')
    grant('org\uFFFD')
    expect({
      moved: await adapter.updateAssignmentScope('u', 'editor', 'org-1', 'org\uD800'),
      scopes: scopes(),
    }).toEqual({
      moved: true,
      scopes: ['org\uFFFD'],
    })
  })
})

describe('IamPrismaAdapter by an id with half of a surrogate pair, on a store that keeps text as UTF-8', () => {
  const refusal = (call: Promise<unknown>) =>
    call.then(
      () => 'resolved',
      (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : String(err)),
    )

  it('deletePolicy by p\\uD800 takes the policy kept as p\\uFFFD, and no other', async () => {
    const { adapter, ids, seedPolicy } = utf8RoleStore()
    seedPolicy('p\uFFFD')
    seedPolicy('p')
    await adapter.deletePolicy('p\uD800')
    expect(ids().policies).toEqual(['p'])
  })

  it('R\\uD800 and P\\uD800 are still other spellings of r\\uFFFD and p\\uFFFD where ids ignore case', async () => {
    const { adapter, ids, seed, seedPolicy } = utf8RoleStore({ fold: true })
    seed('r\uFFFD')
    seedPolicy('p\uFFFD')
    expect({
      policy: await refusal(adapter.deletePolicy('P\uD800')),
      role: await refusal(adapter.deleteRole('R\uD800')),
      stored: ids(),
    }).toEqual({
      policy: { name: 'id', reason: 'collides' },
      role: { name: 'id', reason: 'collides' },
      stored: { policies: ['p\uFFFD'], roles: ['r\uFFFD'] },
    })
  })

  it('getRole and getPolicy by r\\uD800 and p\\uD800 answer null, while r\\uFFFD and p\\uFFFD read the rows', async () => {
    const { adapter, seed, seedPolicy } = utf8RoleStore()
    seed('r\uFFFD')
    seedPolicy('p\uFFFD')
    expect({
      halfPair: [await adapter.getRole('r\uD800'), await adapter.getPolicy('p\uD800')],
      kept: [(await adapter.getRole('r\uFFFD'))?.id, (await adapter.getPolicy('p\uFFFD'))?.id],
    }).toEqual({ halfPair: [null, null], kept: ['r\uFFFD', 'p\uFFFD'] })
  })
})

// SECURITY: Prisma makes MySQL tables `utf8mb4_unicode_ci`, which answers `ERIN` with the rows of `erin`. Read as hers,
// another spelling gets her grants; read as none, it gets past a deny on her attributes. A write or a delete under it
// lands on her rows.
describe('on a database that compares ids without case or accents, as the MySQL tables Prisma makes do', () => {
  const post = { attributes: {}, type: 'post' }
  const editor: AccessControl.IRole = {
    id: 'editor',
    name: 'Editor',
    permissions: [{ action: 'write', resource: 'post' }],
  }
  /** Allows everything, except to a subject whose attributes say it is suspended. */
  const noSuspended: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'no-suspended',
    name: 'No suspended',
    rules: [
      {
        actions: ['*'],
        conditions: { all: [{ field: 'subject.attributes.suspended', operator: 'eq', value: true }] },
        effect: 'deny',
        id: 'deny-suspended',
        priority: 0,
        resources: ['*'],
      },
      { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'allow-rest', priority: 0, resources: ['*'] },
    ],
  }

  /** erin holds `editor` unscoped and in `org-1`, and her bag says `plan: 'pro'`. */
  async function setup() {
    const mock = makePrismaMock({ folds: true })
    const adapter = new IamPrismaAdapter(mock)
    await adapter.saveRole(editor)
    await adapter.savePolicy({ algorithm: 'deny-overrides', id: 'p1', name: 'P', rules: [] })
    await adapter.assignRole('erin', 'editor')
    await adapter.assignRole('erin', 'editor', 'org-1')
    await adapter.setSubjectAttributes('erin', { plan: 'pro' })
    return { adapter, mock }
  }

  /** Every row, read through the mock, which answers every spelling. */
  async function stored(mock: ReturnType<typeof makePrismaMock>) {
    return {
      assignments: await mock.accessAssignment.findMany({ where: { subjectId: 'erin' } }),
      attrs: await mock.accessSubjectAttr.findUnique({ where: { subjectId: 'erin' } }),
      policies: await mock.accessPolicy.findMany(),
      roles: await mock.accessRole.findMany(),
    }
  }

  const refusal = (call: Promise<unknown>) =>
    call.then(
      (value) => ({ resolved: value }),
      (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : { threw: String(err) }),
    )

  // SECURITY: a ban granted under `ERIN` while erin's own rows are stored. Reads skip it as another spelling, so the
  // ban never applied, and the call reported success.
  it('refuses a grant under another spelling of a subject whose rows are stored, and writes nothing', async () => {
    const banned: AccessControl.IRole = { id: 'banned', name: 'Banned', permissions: [] }
    const attempt = async (subject: string, seed: (adapter: IamPrismaAdapter) => Promise<void>) => {
      const mock = makePrismaMock({ folds: true })
      const adapter = new IamPrismaAdapter(mock)
      await adapter.saveRole(editor)
      await adapter.saveRole(banned)
      await seed(adapter)
      const before = JSON.stringify(await mock.accessAssignment.findMany({ where: { subjectId: 'erin' } }))
      const outcome = await refusal(adapter.assignRole(subject, 'banned'))
      const after = JSON.stringify(await mock.accessAssignment.findMany({ where: { subjectId: 'erin' } }))
      return { outcome, unchanged: before === after }
    }
    expect({
      grants: await attempt('ERIN', (a) => a.assignRole('erin', 'editor', 'org-1')),
      bag: await attempt('Erin', (a) => a.setSubjectAttributes('erin', { plan: 'pro' })),
      sameKey: await attempt('ERIN', (a) => a.assignRole('erin', 'banned')),
    }).toEqual({
      grants: { outcome: { name: 'subjectId', reason: 'collides' }, unchanged: true },
      bag: { outcome: { name: 'subjectId', reason: 'collides' }, unchanged: true },
      sameKey: { outcome: { name: 'subjectId', reason: 'collides' }, unchanged: true },
    })
  })

  // A writer that stores `ERIN`'s grant after the reads makes the create collide with it, which read as success.
  it('refuses a grant whose create collides with another spelling stored meanwhile', async () => {
    const mock = withTransactions(makePrismaMock({ folds: true }))
    const adapter = new IamPrismaAdapter(mock)
    await adapter.saveRole(editor)
    const create = mock.accessAssignment.create.getMockImplementation()!
    mock.accessAssignment.create.mockImplementationOnce(async (args) => {
      await create({ data: { roleId: 'editor', scope: 'org-1', subjectId: 'ERIN' } })
      return create(args)
    })
    expect(await refusal(adapter.assignRole('erin', 'editor', 'org-1'))).toEqual({
      name: 'subjectId',
      reason: 'collides',
    })
  })

  it('CONTROL: a racing writer that stores the same grant first is still success', async () => {
    const mock = withTransactions(makePrismaMock({ folds: true }))
    const adapter = new IamPrismaAdapter(mock)
    await adapter.saveRole(editor)
    const create = mock.accessAssignment.create.getMockImplementation()!
    mock.accessAssignment.create.mockImplementationOnce(async (args) => {
      await create({ data: { roleId: 'editor', scope: 'org-1', subjectId: 'erin' } })
      return create(args)
    })
    expect(await refusal(adapter.assignRole('erin', 'editor', 'org-1'))).toEqual({ resolved: undefined })
  })

  it('reads no grant, role or policy stored under another spelling', async () => {
    const { adapter } = await setup()
    expect({
      ERIN: {
        policy: await adapter.getPolicy('P1'),
        role: await adapter.getRole('EDITOR'),
        roles: await adapter.getSubjectRoles('ERIN'),
        scoped: await adapter.getSubjectScopedRoles('ERIN'),
      },
      erin: {
        roles: await adapter.getSubjectRoles('erin'),
        scoped: await adapter.getSubjectScopedRoles('erin'),
      },
    }).toEqual({
      ERIN: { policy: null, role: null, roles: [], scoped: [] },
      erin: { roles: ['editor'], scoped: [{ role: 'editor', scope: 'org-1' }] },
    })
  })

  it('refuses attributes stored under another spelling, to read and to write', async () => {
    const { adapter, mock } = await setup()
    const before = await stored(mock)
    expect({
      read: await refusal(adapter.getSubjectAttributes('ERIN')),
      write: await refusal(adapter.setSubjectAttributes('ERIN', { plan: 'free' })),
      stored: await stored(mock),
    }).toEqual({
      read: { name: 'subjectId', reason: 'collides' },
      write: { name: 'subjectId', reason: 'collides' },
      stored: before,
    })
  })

  it('does not save over a role or a policy stored under another spelling', async () => {
    const { adapter, mock } = await setup()
    const before = await stored(mock)
    expect({
      policy: await refusal(adapter.savePolicy({ algorithm: 'allow-overrides', id: 'P1', name: 'Taken', rules: [] })),
      role: await refusal(adapter.saveRole({ id: 'EDITOR', name: 'Taken', permissions: [] })),
      stored: await stored(mock),
    }).toEqual({
      policy: { name: 'id', reason: 'collides' },
      role: { name: 'id', reason: 'collides' },
      stored: before,
    })
  })

  // SECURITY: the delete would take the role of another spelling with its grants, and leave the `inherits` edges that
  // name it, so a role created again under that id would go to every holder of a role that inherits it.
  it('does not delete a role or a policy stored under another spelling', async () => {
    const { adapter, mock } = await setup()
    await adapter.saveRole({ id: 'staff', inherits: ['editor'], name: 'Staff', permissions: [] })
    const before = await stored(mock)
    expect({
      policy: await refusal(adapter.deletePolicy('P1')),
      role: await refusal(adapter.deleteRole('EDITOR')),
      stored: await stored(mock),
    }).toEqual({
      policy: { name: 'id', reason: 'collides' },
      role: { name: 'id', reason: 'collides' },
      stored: before,
    })
  })

  it('does not move a grant of another spelling, nor drop one in the way of a move', async () => {
    const { adapter, mock } = await setup()
    // As a 6.0.0 writer stored it: `assignRole` refuses it now.
    await mock.accessAssignment.create({ data: { roleId: 'editor', scope: 'org-2', subjectId: 'ERIN' } })
    const before = await stored(mock)
    expect({
      intoOther: await refusal(adapter.updateAssignmentScope('erin', 'editor', 'org-1', 'org-2')),
      ofOther: await refusal(adapter.updateAssignmentScope('ERIN', 'editor', 'org-1', 'org-3')),
      stored: await stored(mock),
    }).toEqual({
      intoOther: { name: 'subjectId', reason: 'collides' },
      ofOther: { resolved: false },
      stored: before,
    })
  })

  // The column answers `editor` with a grant of `EDITOR`, and `org-1` with one at `ORG-1`. Only the subject id was
  // compared again, so such a grant moved as if it were this one, and one at the target was dropped as in the way.
  // Drizzle on MySQL compares all three, and answers false or refuses.
  it('does not move a grant of another spelling of the role or the scope, nor drop one in the way', async () => {
    const spelled = async (rows: readonly AssignmentRow[], move: readonly [string, string, string, string]) => {
      const mock = makePrismaMock({ folds: true })
      const adapter = new IamPrismaAdapter(mock)
      await adapter.saveRole(editor)
      for (const row of rows) await mock.accessAssignment.create({ data: { ...row } })
      // As text, since the mock hands out its rows themselves and the update changes them in place.
      const rowsNow = async () => JSON.stringify(await mock.accessAssignment.findMany({ where: { subjectId: 'erin' } }))
      const before = await rowsNow()
      const moved = await refusal(adapter.updateAssignmentScope(...move))
      return { moved, unchanged: (await rowsNow()) === before }
    }
    const grant = (roleId: string, scope: string): AssignmentRow => ({ roleId, scope, subjectId: 'erin' })
    expect({
      onlyRole: await spelled([grant('EDITOR', 'org-1')], ['erin', 'editor', 'org-1', 'org-2']),
      onlyScope: await spelled([grant('editor', 'ORG-1')], ['erin', 'editor', 'org-1', 'org-2']),
      roleAtTarget: await spelled(
        [grant('editor', 'org-1'), grant('EDITOR', 'org-2')],
        ['erin', 'editor', 'org-1', 'org-2'],
      ),
      scopeAtTarget: await spelled(
        [grant('editor', 'org-1'), grant('editor', 'ORG-2')],
        ['erin', 'editor', 'org-1', 'org-2'],
      ),
    }).toEqual({
      onlyRole: { moved: { resolved: false }, unchanged: true },
      onlyScope: { moved: { resolved: false }, unchanged: true },
      roleAtTarget: { moved: { name: 'roleId', reason: 'collides' }, unchanged: true },
      scopeAtTarget: { moved: { name: 'toScope', reason: 'collides' }, unchanged: true },
    })
  })

  // The read before the create answers `editor` at `org-1` with a grant of `EDITOR`, or one at `ORG-1`. Only the
  // subject id was compared, so that grant passed for this one, and on a table without the key nothing was written:
  // the role asked for was never granted. Where the key folds, the create collides with that grant and is skipped.
  it('grants a role where only another spelling of the role or the scope is held, on a table without the key', async () => {
    const granted = async (held: AssignmentRow) => {
      const mock = makePrismaMock({ folds: true, uniqueKey: false })
      const adapter = new IamPrismaAdapter(mock)
      await adapter.saveRole(editor)
      await mock.accessAssignment.create({ data: { ...held } })
      await adapter.assignRole('erin', 'editor', 'org-1')
      const rows = await mock.accessAssignment.findMany({ where: { subjectId: 'erin' } })
      return rows.map((row) => `${row.roleId}@${row.scope}`)
    }
    expect({
      onlyRole: await granted({ roleId: 'EDITOR', scope: 'org-1', subjectId: 'erin' }),
      onlyScope: await granted({ roleId: 'editor', scope: 'ORG-1', subjectId: 'erin' }),
    }).toEqual({
      onlyRole: ['EDITOR@org-1', 'editor@org-1'],
      onlyScope: ['editor@ORG-1', 'editor@org-1'],
    })
  })

  // SECURITY: the column takes `ORG-1` for `org-1`, so the grant being moved is also the row at the target. Cleared
  // there as a grant in the way, it was deleted, and the move then found nothing to update and reported false.
  it('moves a grant to another case of its scope, rather than deleting it', async () => {
    const { adapter } = await setup()
    expect({
      moved: await refusal(adapter.updateAssignmentScope('erin', 'editor', 'org-1', 'ORG-1', 'admin-1')),
      roles: await adapter.getSubjectRoles('erin'),
      scoped: await adapter.getSubjectScopedRoles('erin'),
    }).toEqual({
      moved: { resolved: true },
      roles: ['editor'],
      scoped: [{ role: 'editor', scope: 'ORG-1' }],
    })
  })

  it('CONTROL: reads, writes, moves and deletes the rows of the id itself', async () => {
    const { adapter } = await setup()
    await adapter.setSubjectAttributes('erin', { suspended: false })
    await adapter.saveRole({ ...editor, name: 'Editors' })
    const moved = await adapter.updateAssignmentScope('erin', 'editor', 'org-1', 'org-2')
    await adapter.deletePolicy('p1')
    expect({
      attrs: await adapter.getSubjectAttributes('erin'),
      moved,
      policies: await adapter.listPolicies(),
      role: (await adapter.getRole('editor'))?.name,
      scoped: await adapter.getSubjectScopedRoles('erin'),
    }).toEqual({
      attrs: { plan: 'pro', suspended: false },
      moved: true,
      policies: [],
      role: 'Editors',
      scoped: [{ role: 'editor', scope: 'org-2' }],
    })
    await adapter.deleteRole('editor')
    expect(await adapter.getSubjectRoles('erin')).toEqual([])
  })

  it('a check for another spelling gets none of the grants of the stored one', async () => {
    const { adapter } = await setup()
    const engine = new IamEngine({ adapter, cacheTTL: 0 })
    expect({
      ERIN: await engine.can('ERIN', 'write', post),
      erin: await engine.can('erin', 'write', post),
    }).toEqual({ ERIN: false, erin: true })
  })

  // SECURITY: read as no bag, `Erin` would pass the deny on the `suspended` of `erin`, and the policy allows the rest.
  it('a check for a subject whose bag is stored under another spelling is denied, not let past the deny', async () => {
    const { adapter } = await setup()
    await adapter.savePolicy(noSuspended)
    await adapter.setSubjectAttributes('erin', { suspended: true })
    const onError = vi.fn()
    const engine = new IamEngine({ adapter, cacheTTL: 0, hooks: { onError } })
    expect({
      Erin: await engine.can('Erin', 'write', post),
      erin: await engine.can('erin', 'write', post),
      errors: onError.mock.calls.map(([err]: unknown[]) =>
        hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : String(err),
      ),
    }).toEqual({ Erin: false, erin: false, errors: [{ name: 'subjectId', reason: 'collides' }] })
  })
})

/**
 * A client with `$transaction(fn)`, as Prisma's: `fn` runs on the same models, and a throw puts the grant rows, the only
 * table a batch writes, back as they were when it began.
 */
function withTransactions(mock: ReturnType<typeof makePrismaMock>) {
  return Object.assign(mock, {
    $transaction: vi.fn(async (run: (tx: unknown) => Promise<unknown>) => {
      const before = mock.grantRows.read()
      try {
        return await run(mock)
      } catch (err) {
        mock.grantRows.restore(before)
        throw err
      }
    }),
  })
}

// SECURITY: the engine wrote a Prisma batch row by row, so a row refused for another spelling of its subject threw after
// the rows before it had landed, and the error said nothing of them. Nothing stored for either spelling, a batch to
// `alice` and `ALICE` stored the first and refused the second, the shape L33 closed for an unknown role.
describe('a grant batch on a database that compares ids without case or accents', () => {
  const role = (id: string): AccessControl.IRole => ({ id, name: id, permissions: [] })
  async function setup({ inTransaction = true } = {}) {
    const base = makePrismaMock({ folds: true })
    const mock = inTransaction ? withTransactions(base) : base
    const adapter = new IamPrismaAdapter(mock)
    for (const id of ['editor', 'viewer', 'banned']) await adapter.saveRole(role(id))
    const engine = new IamEngine({ adapter })
    const grants = () =>
      mock.grantRows
        .read()
        .map((g) => `${g.subjectId}/${g.roleId}${g.scope === null ? '' : `@${g.scope}`}`)
        .sort()
    const begun = (mock as Partial<ReturnType<typeof withTransactions>>).$transaction
    const transactions = () => begun?.mock.calls.length ?? 0
    return { adapter, engine, grants, mock, transactions }
  }
  const meta = (call: Promise<unknown>) =>
    call.then(
      (value) => ({ resolved: value }),
      (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : { threw: String(err) }),
    )

  it('refuses a batch whose second row is a subject stored under another spelling, and writes no row', async () => {
    const { adapter, engine, grants, mock } = await setup({ inTransaction: false })
    await adapter.assignRole('erin', 'viewer')
    mock.accessAssignment.create.mockClear()
    const batch = [
      { roleId: 'editor', subjectId: 'bob' },
      { roleId: 'banned', subjectId: 'ERIN' },
    ]
    expect({
      adapter: await meta(adapter.assignRoleMany(batch)),
      engine: await meta(engine.admin.assignRoles(batch)),
    }).toEqual({
      adapter: { name: 'subjectId', reason: 'collides' },
      engine: { name: 'subjectId', reason: 'collides' },
    })
    expect([grants(), mock.accessAssignment.create.mock.calls.length]).toEqual([['erin/viewer'], 0])
  })

  it('refuses a batch to two spellings of one subject, nothing stored for either, and writes no row', async () => {
    const { adapter, engine, grants, transactions } = await setup()
    const batch = [
      { roleId: 'editor', subjectId: 'alice' },
      { roleId: 'banned', subjectId: 'ALICE' },
    ]
    expect({
      adapter: await meta(adapter.assignRoleMany(batch)),
      engine: await meta(engine.admin.assignRoles(batch)),
    }).toEqual({
      adapter: { name: 'subjectId', reason: 'collides' },
      engine: { name: 'subjectId', reason: 'collides' },
    })
    expect([grants(), transactions()]).toEqual([[], 2])
  })

  it('refuses a batch to two spellings of one scope, and writes no row', async () => {
    const { adapter, grants } = await setup()
    expect(
      await meta(
        adapter.assignRoleMany([
          { roleId: 'editor', scope: 'org-1', subjectId: 'alice' },
          { roleId: 'editor', scope: 'ORG-1', subjectId: 'alice' },
        ]),
      ),
    ).toEqual({ name: 'scope', reason: 'collides' })
    expect(grants()).toEqual([])
  })

  // SECURITY: without the key nothing takes a deleted role's grants away. The check after the writes threw at the first
  // role it found gone, so the grants of a second one stayed, and came back with a role saved later under that id.
  it('takes away the grants of every role of the batch deleted while it wrote, then refuses it', async () => {
    const mock = withTransactions(makePrismaMock({ foreignKeys: false }))
    const adapter = new IamPrismaAdapter(mock)
    for (const id of ['editor', 'viewer']) await adapter.saveRole(role(id))
    const create = mock.accessAssignment.create.getMockImplementation()!
    mock.accessAssignment.create.mockImplementation(async (args) => {
      const row = await create(args)
      if (row.subjectId === 'bob')
        for (const id of ['editor', 'viewer']) await mock.accessRole.deleteMany({ where: { id } })
      return row
    })
    const err = await adapter
      .assignRoleMany([
        { roleId: 'editor', subjectId: 'alice' },
        { roleId: 'viewer', subjectId: 'bob' },
      ])
      .catch((e: unknown) => e)
    expect([hasIamErrorCode(err, 'IAM_ROLE_NOT_FOUND'), mock.grantRows.read()]).toEqual([true, []])
  })

  // SECURITY: a role deleted right after the batch committed was refused with IAM_ROLE_NOT_FOUND, while the batch's
  // rows of its other roles stayed, with no `role.assigned` for them: the audit log missed grants that were in force.
  it("refuses a batch whose role is deleted once it committed, and keeps none of the batch's rows", async () => {
    const mock = withTransactions(makePrismaMock({ foreignKeys: false }))
    const adapter = new IamPrismaAdapter(mock)
    for (const id of ['editor', 'viewer']) await adapter.saveRole(role(id))
    await adapter.assignRole('carol', 'editor')
    const transaction = mock.$transaction.getMockImplementation()!
    mock.$transaction.mockImplementationOnce(async (run) => {
      const out = await transaction(run)
      await mock.accessRole.deleteMany({ where: { id: 'viewer' } })
      return out
    })
    const err = await adapter
      .assignRoleMany([
        { roleId: 'editor', subjectId: 'alice' },
        { roleId: 'viewer', subjectId: 'bob' },
        { roleId: 'editor', subjectId: 'carol' },
      ])
      .catch((e: unknown) => e)
    expect([hasIamErrorCode(err, 'IAM_ROLE_NOT_FOUND'), mock.grantRows.read().map((g) => g.subjectId)]).toEqual([
      true,
      ['carol'],
    ])
  })

  // A client whose `$transaction` refuses an interactive one before it runs it, as Neon's HTTP adapter and the old Data
  // Proxy do: every batch threw, and batch grants never worked there.
  const withoutInteractive = (mock: ReturnType<typeof makePrismaMock>) =>
    Object.assign(mock, {
      $transaction: vi.fn(async () => {
        throw new Error('Transactions are not supported in HTTP mode')
      }),
    })

  it('writes the batch row by row where the client refuses an interactive transaction', async () => {
    const mock = withoutInteractive(makePrismaMock({ folds: true }))
    const adapter = new IamPrismaAdapter(mock)
    for (const id of ['editor', 'viewer']) await adapter.saveRole(role(id))
    await adapter.assignRole('carol', 'viewer')

    expect(
      await adapter.assignRoleMany([
        { roleId: 'editor', subjectId: 'alice' },
        { roleId: 'viewer', subjectId: 'carol' },
        { roleId: 'viewer', subjectId: 'bob' },
      ]),
    ).toEqual([0, 2])
    expect(mock.grantRows.read().map((g) => `${g.subjectId}/${g.roleId}`)).toEqual([
      'carol/viewer',
      'alice/editor',
      'bob/viewer',
    ])
  })

  // SECURITY: with no transaction to roll back, a row refused after the rows before it had landed left them in force,
  // with no event for them, so the rows the call wrote are taken away again.
  it('takes its own rows away there when a later row is refused', async () => {
    const mock = withoutInteractive(makePrismaMock({ folds: true }))
    const adapter = new IamPrismaAdapter(mock)
    for (const id of ['editor', 'viewer']) await adapter.saveRole(role(id))
    await adapter.assignRole('carol', 'viewer')

    const err = await adapter
      .assignRoleMany([
        { roleId: 'editor', subjectId: 'alice' },
        { roleId: 'editor', subjectId: 'ALICE' },
      ])
      .catch((e: unknown) => e)
    expect([hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID'), mock.grantRows.read().map((g) => g.subjectId)]).toEqual([
      true,
      ['carol'],
    ])
  })

  // SECURITY: written one by one with no transaction, a check between two rows could see a grant without the ban beside
  // it, and the take-back after a refused row came only after that.
  it('refuses there a batch that gives one subject two roles, before any write', async () => {
    const mock = withoutInteractive(makePrismaMock({ folds: true }))
    const adapter = new IamPrismaAdapter(mock)
    for (const id of ['editor', 'banned']) await adapter.saveRole(role(id))
    mock.accessAssignment.create.mockClear()

    await expect(
      adapter.assignRoleMany([
        { roleId: 'editor', subjectId: 'alice' },
        { roleId: 'banned', subjectId: 'alice' },
      ]),
    ).rejects.toMatchObject({ code: 'IAM_ENGINE_BATCH_NOT_ATOMIC', meta: { subjectId: 'alice' } })
    expect([mock.grantRows.read(), mock.accessAssignment.create.mock.calls.length]).toEqual([[], 0])
  })

  it('writes a batch in one transaction, and a failure part-way leaves no row', async () => {
    const mock = withTransactions(makePrismaMock({ folds: true }))
    const adapter = new IamPrismaAdapter(mock)
    for (const id of ['editor', 'banned']) await adapter.saveRole(role(id))
    const create = mock.accessAssignment.create.getMockImplementation()!
    mock.accessAssignment.create.mockImplementation(async (args) => {
      if (mock.accessAssignment.create.mock.calls.length === 2) throw new Error('connection reset')
      return create(args)
    })

    await expect(
      adapter.assignRoleMany([
        { roleId: 'editor', subjectId: 'alice' },
        { roleId: 'banned', subjectId: 'alice' },
      ]),
    ).rejects.toThrow('connection reset')
    expect([mock.$transaction.mock.calls.length, mock.grantRows.read()]).toEqual([1, []])
  })

  it('CONTROL: grants a batch of distinct subjects in one transaction, and reports the rows it wrote', async () => {
    const { adapter, engine, grants, transactions } = await setup()
    await adapter.assignRole('carol', 'viewer')
    const result = await engine.admin.assignRoles([
      { roleId: 'editor', subjectId: 'alice' },
      { roleId: 'viewer', subjectId: 'carol' },
      { roleId: 'editor', subjectId: 'bob' },
    ])
    expect(result.outcomes.map((o) => o.value.changed)).toEqual([true, false, true])
    expect([grants(), transactions()]).toEqual([['alice/editor', 'bob/editor', 'carol/viewer'], 1])
  })
})

// SECURITY: a save refuses an id while another spelling of it is stored, on a column that folds. An import that brought
// `EDITOR` where `editor` was stored stopped at that save, with the policies before it written.
describe('an import of an id stored under another spelling, on a database that compares ids without case', () => {
  it.each(['merge', 'replace'] as const)('in %s mode, is refused before any write, naming the row', async (mode) => {
    const mock = makePrismaMock({ folds: true })
    const adapter = new IamPrismaAdapter(mock)
    await adapter.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
    await adapter.savePolicy({ algorithm: 'deny-overrides', id: 'kept', name: 'Kept', rules: [] })
    const engine = new IamEngine({ adapter })
    const before = JSON.stringify([await mock.accessPolicy.findMany(), await mock.accessRole.findMany()])
    const err = await engine.admin
      .import(
        {
          policies: [{ algorithm: 'deny-overrides', id: 'p1', name: 'P1', rules: [] }],
          exportedAt: '2026-12-25T00:00:00.000Z',
          roles: [{ id: 'EDITOR', name: 'Editor', permissions: [] }],
          schemaVersion: 1,
        },
        { mode },
      )
      .catch((e: unknown) => e)
    expect(hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') && err.meta).toEqual({
      name: 'roles[0].id',
      reason: 'collides',
      with: 'stored',
    })
    expect(JSON.stringify([await mock.accessPolicy.findMany(), await mock.accessRole.findMany()])).toBe(before)
  })
})

// SECURITY: `import` asks these of every row before its first write. On the MySQL tables Prisma makes, every `String`
// is `varchar(191)`, so a longer id, name, description or scope stopped the import at its write.
describe('assertWritableId and assertWritableRow, on the provider the client names', () => {
  const on = (provider: string | undefined) =>
    new IamPrismaAdapter(Object.assign(makePrismaMock(), provider === undefined ? {} : { _activeProvider: provider }))
  const refusal = (check: () => unknown) => {
    try {
      check()
      return 'ok'
    } catch (err) {
      if (hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')) return err.meta.issues
      return hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : String(err)
    }
  }
  const long = 'x'.repeat(192)

  // An unknown provider, as a client that hides it, gets the strictest limit.
  it.each(['mysql', 'sqlserver', undefined])(
    'refuses on %s a value longer than 191 characters, and takes 191',
    (provider) => {
      const a = on(provider)
      expect({
        description: refusal(() =>
          a.assertWritableRow('policy', {
            algorithm: 'deny-overrides',
            description: long,
            id: 'p',
            name: 'P',
            rules: [],
          }),
        ),
        fits: refusal(() =>
          a.assertWritableRow('role', { id: 'x'.repeat(191), name: 'x'.repeat(191), permissions: [] }),
        ),
        id: refusal(() => a.assertWritableId('policy', long)),
        name: refusal(() => a.assertWritableRow('role', { id: 'r', name: long, permissions: [] })),
        scope: refusal(() => a.assertWritableRow('role', { id: 'r', name: 'R', permissions: [], scope: long })),
      }).toEqual({
        description: { length: 192, name: 'description', reason: 'too-long' },
        fits: 'ok',
        id: { length: 192, name: 'id', reason: 'too-long' },
        name: { length: 192, name: 'name', reason: 'too-long' },
        scope: { length: 192, name: 'scope', reason: 'too-long' },
      })
    },
  )

  it.each(['postgresql', 'cockroachdb', 'sqlite'])('takes them on %s, whose String columns are text', (provider) => {
    const a = on(provider)
    expect([
      refusal(() => a.assertWritableId('policy', long)),
      refusal(() => a.assertWritableRow('role', { description: long, id: long, name: long, permissions: [] })),
    ]).toEqual(['ok', 'ok'])
  })

  // The largest key a Postgres btree index entry holds, as on the Drizzle tables. A role's scope has
  // `@@index([scope])`, so it has the limit too.
  it.each(['postgresql', 'cockroachdb'])('refuses on %s an id or a role scope over 2,692 UTF-8 bytes', (provider) => {
    const a = on(provider)
    const role = (scope: string) => ({ id: 'r', name: 'R', permissions: [], scope })
    expect([
      refusal(() => a.assertWritableId('role', `${'\u4e00'.repeat(897)}x`)),
      refusal(() => a.assertWritableId('role', '\u4e00'.repeat(898))),
      refusal(() => a.assertWritableRow('role', role(`${'\u4e00'.repeat(897)}x`))),
      refusal(() => a.assertWritableRow('role', role('\u4e00'.repeat(898)))),
    ]).toEqual([
      'ok',
      { length: 2694, name: 'id', reason: 'too-long' },
      'ok',
      { length: 2694, name: 'scope', reason: 'too-long' },
    ])
  })

  // `@@unique([subjectId, roleId, scope])` holds the three ids in one index entry. Each passed the check of its own
  // column, and Postgres refused the three together with a raw 54000 a caller cannot tell from an outage.
  it.each(['postgresql', 'cockroachdb'])(
    'refuses on %s a grant whose three ids pass the index entry together, before it writes',
    async (provider) => {
      const mock = Object.assign(makePrismaMock(), { _activeProvider: provider })
      const a = new IamPrismaAdapter<A, R, Ro, string>(mock)
      await a.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
      // 'alice' and 'editor' are 11 bytes; 885 CJK characters are 2,655 more, the most the entry's 2,667 bytes hold.
      const fits = '\u4e00'.repeat(885)
      const over = '\u4e00'.repeat(886)
      const grant = (call: () => Promise<unknown>) =>
        call().then(
          () => 'ok',
          (err: unknown) => (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : String(err)),
        )
      const tooLong = { length: 2669, name: 'subjectId, roleId, scope', reason: 'too-long' }
      expect([
        await grant(() => a.assignRole('alice', 'editor', fits)),
        await grant(() => a.assignRole('alice', 'editor', over)),
        await grant(() => a.assignRoleMany([{ roleId: 'editor', scope: over, subjectId: 'alice' }])),
        await grant(() => a.updateAssignmentScope('alice', 'editor', fits, over)),
      ]).toEqual(['ok', tooLong, tooLong, tooLong])
      expect(mock.accessAssignment.create).toHaveBeenCalledTimes(1)
      expect(mock.accessAssignment.updateMany).not.toHaveBeenCalled()
    },
  )

  it('refuses on MySQL an actor over 191 characters, and JSON nested deeper than 100', () => {
    const a = on('mysql')
    let deep: unknown = 1
    for (let i = 1; i < 101; i++) deep = { n: deep }
    const role = { id: 'r', name: 'R', permissions: [] }
    expect([
      refusal(() => a.assertWritableRow('role', role, { actor: 'a'.repeat(191) })),
      refusal(() => a.assertWritableRow('role', role, { actor: 'a'.repeat(192) })),
      refusal(() => a.assertWritableRow('role', { ...role, metadata: deep as never })),
      refusal(() => on('postgresql').assertWritableRow('role', { ...role, metadata: deep as never }, { actor: long })),
    ]).toEqual([
      'ok',
      { length: 192, name: 'actor', reason: 'too-long' },
      ['LIMIT_EXCEEDED at "metadata": "metadata" is nested deeper than the 100 levels MySQL keeps in a JSON column'],
      'ok',
    ])
  })
})

// SECURITY: a Postgres `uuid` column of an app's own stores a capitalised id in lower case, and every read compares the
// subject exactly, so a ban given to `0190E4F2-...` was stored, reported done and never read.
describe('a grant or a bag the column stores under another spelling than the one asked', () => {
  const upper = '0190E4F2-0000-7000-8000-00000000000A'
  /** A store whose subject columns are `uuid`: each write keeps the id in lower case and returns that row. */
  const uuidStore = () => {
    const mock = makePrismaMock({ folds: true })
    const create = mock.accessAssignment.create
    mock.accessAssignment.create = vi.fn(async ({ data }: { data: Record<string, unknown> }) =>
      create({ data: { ...data, subjectId: String(data.subjectId).toLowerCase() } }),
    )
    const upsert = mock.accessSubjectAttr.upsert
    const attrDeletes: unknown[] = []
    const store = Object.assign(mock, {
      accessSubjectAttr: {
        ...mock.accessSubjectAttr,
        deleteMany: vi.fn(async ({ where }: { where: unknown }) => {
          attrDeletes.push(where)
          return { count: 1 }
        }),
        upsert: vi.fn(async (args: Parameters<typeof upsert>[0]) => {
          const row = await upsert(args)
          return { ...row, subjectId: String(row.subjectId).toLowerCase() }
        }),
      },
    })
    return { attrDeletes, mock: store }
  }

  it.each([
    ['assignRole', (a: IamPrismaAdapter<string, string, string, string>) => a.assignRole(upper, 'banned')],
    [
      'assignRoleMany',
      (a: IamPrismaAdapter<string, string, string, string>) =>
        a.assignRoleMany([{ roleId: 'banned', subjectId: upper }]),
    ],
  ])('%s refuses the grant, and takes the row it wrote away', async (_label, write) => {
    const { mock } = uuidStore()
    const a = new IamPrismaAdapter<string, string, string, string>(mock)
    await a.saveRole({ id: 'banned', name: 'Banned', permissions: [] })

    const err = await write(a).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') && err.meta).toEqual({
      name: 'subjectId',
      reason: 'collides',
    })
    expect(mock.grantRows.read()).toEqual([])
  })

  it('setSubjectAttributes refuses the bag, and takes the row it wrote away', async () => {
    const { attrDeletes, mock } = uuidStore()
    const a = new IamPrismaAdapter<string, string, string, string>(mock)

    const err = await a.setSubjectAttributes(upper, { suspended: true }).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') && err.meta).toEqual({
      name: 'subjectId',
      reason: 'collides',
    })
    expect(attrDeletes).toEqual([{ subjectId: upper.toLowerCase() }])
  })

  it('CONTROL: a lower-case id is stored and read as asked', async () => {
    const { mock } = uuidStore()
    const a = new IamPrismaAdapter<string, string, string, string>(mock)
    await a.saveRole({ id: 'banned', name: 'Banned', permissions: [] })
    await a.assignRole(upper.toLowerCase(), 'banned')
    await a.setSubjectAttributes(upper.toLowerCase(), { suspended: true })
    expect(await a.getSubjectRoles(upper.toLowerCase())).toEqual(['banned'])
  })
})

// SECURITY: the grant writes and the saves checked no length, so MySQL's varchar(191) cut a longer subject id, role id
// or scope, which could fold two grants into one or move a ban to a shorter scope.
describe('on MySQL, every write refuses a value its varchar(191) column would cut, before it writes', () => {
  const long = 'x'.repeat(192)
  const writes = (a: IamPrismaAdapter<string, string, string, string>) =>
    ({
      'assignRole actor': () => a.assignRole('u1', 'editor', 'org-1', { actor: long }),
      'assignRole scope': () => a.assignRole('u1', 'editor', long),
      'assignRole subjectId': () => a.assignRole(long, 'editor'),
      'assignRoleMany scope': () =>
        a.assignRoleMany([
          { roleId: 'editor', scope: 'org-1', subjectId: 'u1' },
          { roleId: 'editor', scope: long, subjectId: 'u2' },
        ]),
      'assignRoleMany subjectId': () => a.assignRoleMany([{ roleId: 'editor', subjectId: long }]),
      'savePolicy id': () => a.savePolicy({ algorithm: 'deny-overrides', id: long, name: 'P', rules: [] }),
      'saveRole name': () => a.saveRole({ id: 'viewer', name: long, permissions: [] }),
      'setSubjectAttributes subjectId': () => a.setSubjectAttributes(long, { suspended: true }),
      'updateAssignmentScope actor': () => a.updateAssignmentScope('u1', 'editor', undefined, 'org-2', long),
      'updateAssignmentScope toScope': () => a.updateAssignmentScope('u1', 'editor', undefined, long),
    }) as const

  it.each(Object.keys(writes(new IamPrismaAdapter(makePrismaMock()))))('%s', async (name) => {
    const mock = Object.assign(makePrismaMock(), { _activeProvider: 'mysql' })
    const a = new IamPrismaAdapter<string, string, string, string>(mock)
    await a.saveRole({ id: 'editor', name: 'Editor', permissions: [] })
    await a.assignRole('u1', 'editor')
    const before = mock.accessAssignment.create.mock.calls.length

    const err = await writes(a)
      [name as keyof ReturnType<typeof writes>]()
      .then(
        () => undefined,
        (e: unknown) => e,
      )
    expect(hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') && err.meta).toMatchObject({
      length: 192,
      reason: 'too-long',
    })
    expect({
      attrs: mock.accessSubjectAttr.upsert.mock.calls.length,
      created: mock.accessAssignment.create.mock.calls.length - before,
      grants: await a.getSubjectRoles('u1'),
      policies: mock.accessPolicy.upsert.mock.calls.length,
      roles: mock.accessRole.upsert.mock.calls.length,
    }).toEqual({ attrs: 0, created: 0, grants: ['editor'], policies: 0, roles: 1 })
  })

  // MySQL's utf8mb4 varchar counts characters, where a JavaScript string's length counts UTF-16 code units.
  it('counts characters as MySQL does, so 191 astral characters fit and 192 do not', () => {
    const a = new IamPrismaAdapter(Object.assign(makePrismaMock(), { _activeProvider: 'mysql' }))
    const refusal = (id: string) => {
      try {
        a.assertWritableId('role', id)
        return 'ok'
      } catch (err) {
        return hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID') ? err.meta : String(err)
      }
    }
    expect([refusal('\u{1F986}'.repeat(191)), refusal('\u{1F986}'.repeat(192))]).toEqual([
      'ok',
      { length: 192, name: 'id', reason: 'too-long' },
    ])
  })
})

// SECURITY: Prisma's query engine parses a Json value's numbers and keeps some that need 16 or 17 digits as a
// neighbour, on every provider. A `lt 0.1 + 0.2` was stored as `lt 0.3`.
describe('a Json number the query engine would keep as another is refused before the write', () => {
  const inexact = 0.1 + 0.2
  const policy = (value: number): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id: 'p1',
    name: 'P1',
    rules: [
      {
        actions: ['read'],
        conditions: { all: [{ field: 'subject.attributes.risk', operator: 'gt', value }] },
        effect: 'deny',
        id: 'r1',
        priority: 1,
        resources: ['*'],
      },
    ],
  })
  const MESSAGE =
    'INVALID_TYPE at "rules[0].conditions.all[0].value": "rules[0].conditions.all[0].value" has more than 15 ' +
    "significant digits, which Prisma's query engine keeps as another number"

  it('setSubjectAttributes refuses a merged bag whose stored number the engine would change, naming its key', async () => {
    const mock = makePrismaMock()
    await mock.accessSubjectAttr.upsert({
      create: { data: { score: inexact }, subjectId: 'alice' },
      update: {},
      where: { subjectId: 'alice' },
    })
    const adapter = new IamPrismaAdapter(mock)
    const refused = await adapter.setSubjectAttributes('alice', { suspended: true }).then(
      () => 'written',
      (err: unknown) => (hasIamErrorCode(err, 'IAM_ATTRIBUTES_INVALID') ? err.meta : String(err)),
    )
    expect({
      refused,
      stored: (await mock.accessSubjectAttr.findUnique({ where: { subjectId: 'alice' } }))?.data,
    }).toEqual({
      refused: { adapter: 'prisma', key: 'score', reason: 'not-storable', subjectId: 'alice' },
      stored: { score: inexact },
    })
    await adapter.setSubjectAttributes('alice', { score: 0.3, suspended: true })
    expect(await adapter.getSubjectAttributes('alice')).toEqual({ score: 0.3, suspended: true })
  })

  it.each(['postgresql', 'sqlite', 'mysql', undefined])(
    'on %s, in savePolicy, saveRole, setSubjectAttributes and assertWritableRow',
    async (provider) => {
      const mock = Object.assign(makePrismaMock(), provider === undefined ? {} : { _activeProvider: provider })
      const adapter = new IamPrismaAdapter(mock)
      const outcome = (write: Promise<unknown> | (() => void)) =>
        Promise.resolve()
          .then(() => (typeof write === 'function' ? write() : write))
          .then(
            () => 'ok',
            (err: unknown) =>
              hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')
                ? err.meta.issues
                : hasIamErrorCode(err, 'IAM_ATTRIBUTES_INVALID')
                  ? err.meta
                  : String(err),
          )
      const role: AccessControl.IRole = { id: 'r', metadata: { weight: inexact }, name: 'R', permissions: [] }
      expect({
        attrs: await outcome(adapter.setSubjectAttributes('alice', { risk: inexact })),
        fits: await outcome(adapter.savePolicy(policy(0.3))),
        policy: await outcome(adapter.savePolicy(policy(inexact))),
        role: await outcome(adapter.saveRole(role)),
        row: await outcome(() => adapter.assertWritableRow('policy', policy(inexact))),
        stored: [
          (await mock.accessPolicy.findMany()).length,
          await mock.accessSubjectAttr.findUnique({ where: { subjectId: 'alice' } }),
        ],
      }).toEqual({
        attrs: { adapter: 'prisma', key: 'risk', reason: 'not-storable', subjectId: 'alice' },
        fits: 'ok',
        policy: [MESSAGE],
        role: [
          'INVALID_TYPE at "metadata.weight": "metadata.weight" has more than 15 significant digits, which Prisma\'s query engine keeps as another number',
        ],
        row: [MESSAGE],
        stored: [1, null],
      })
    },
  )
})
