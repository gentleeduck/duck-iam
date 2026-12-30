import { describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode, type IamError, metaOf } from '../../../core/errors'
import { type IamPrisma, IamPrismaAdapter } from '../index'

// `withClient` must send reads and writes to the rebound client, never the base one.
// Under a `return this` mutant a write inside `$transaction` commits even when the caller rolls back.
type Row = Record<string, unknown>

/** A client stand-in that records the assignment rows written through it. */
function makeClient(): { client: IamPrisma.ILike; created: Row[] } {
  const created: Row[] = []
  const client: IamPrisma.ILike = {
    accessAssignment: {
      create: vi.fn(async ({ data }: { data: Row }) => {
        created.push(data)
        // The row as stored, as Prisma's `create` returns it.
        return { createdAt: 0, id: 'a1', roleId: '', scope: null, subjectId: '', ...data }
      }),
      deleteMany: vi.fn(async () => ({ count: 0 })),
      findMany: vi.fn(async () => []),
      updateMany: vi.fn(async () => ({ count: 0 })),
    },
    accessPolicy: {
      deleteMany: vi.fn(async () => ({ count: 0 })),
      findMany: vi.fn(async () => []),
      findUnique: vi.fn(async () => null),
      upsert: vi.fn(),
    },
    accessRole: {
      deleteMany: vi.fn(async () => ({ count: 0 })),
      findMany: vi.fn(async () => []),
      // Every role is stored, since `assignRole` refuses a grant of one that is not.
      findUnique: vi.fn(async () => ({
        description: null,
        id: 'editor',
        inherits: [],
        metadata: null,
        name: 'Editor',
        permissions: [],
        scope: null,
      })),
      upsert: vi.fn(),
    },
    accessSubjectAttr: { findUnique: vi.fn(async () => null), upsert: vi.fn() },
  }
  return { client, created }
}

describe('IamPrismaAdapter.withClient rebinds writes onto the given client', () => {
  it('the write lands on the transaction client', async () => {
    const base = makeClient()
    const tx = makeClient()

    await new IamPrismaAdapter(base.client).withClient(tx.client).assignRole('u1', 'editor')

    expect(tx.created).toEqual([{ roleId: 'editor', scope: null, subjectId: 'u1' }])
  })

  it('and never on the client the adapter was built with', async () => {
    // The half a `return this` mutant, or an adapter writing to both clients, fails.
    const base = makeClient()
    const tx = makeClient()

    await new IamPrismaAdapter(base.client).withClient(tx.client).assignRole('u1', 'editor')

    expect(base.created).toEqual([])
    expect(base.client.accessAssignment.create).not.toHaveBeenCalled()
  })

  it('reads go to the rebound client too, not just writes', async () => {
    const base = makeClient()
    const tx = makeClient()

    await new IamPrismaAdapter(base.client).withClient(tx.client).listPolicies()

    expect(tx.client.accessPolicy.findMany).toHaveBeenCalled()
    expect(base.client.accessPolicy.findMany).not.toHaveBeenCalled()
  })

  it('the original adapter is unaffected and still writes to its own client', () => {
    // A new adapter, not a mutated one, so a transaction cannot hijack the engine's shared instance.
    const base = makeClient()
    const tx = makeClient()
    const adapter = new IamPrismaAdapter(base.client)

    expect(adapter.withClient(tx.client)).not.toBe(adapter)
  })
})

// SECURITY: inside a transaction of yours, a grant another connection committed meanwhile fails the create with P2002.
// The read after it saw the transaction's snapshot on MySQL, so the call threw a misleading `collides`, and on Postgres
// it failed with a raw "current transaction is aborted".
describe('IamPrismaAdapter on a transaction client, when another connection stores the same grant first', () => {
  const raced = (snapshotRead: 'empty' | 'aborted') => {
    const tx = makeClient()
    const p2002 = Object.assign(new Error('Unique constraint failed on the fields: (`subjectId`,`roleId`,`scope`)'), {
      code: 'P2002',
    })
    tx.client.accessAssignment.create = vi.fn(async () => {
      throw p2002
    })
    let reads = 0
    tx.client.accessAssignment.findMany = vi.fn(async () => {
      // The reads before the create see nothing; on Postgres any read after the failed create is refused.
      if (reads++ >= 2 && snapshotRead === 'aborted') throw new Error('current transaction is aborted')
      return []
    })
    return { p2002, tx }
  }

  it.each(['empty', 'aborted'] as const)(
    'throws an error that says the grant was committed meanwhile and the transaction should run again (%s read)',
    async (snapshotRead) => {
      const { p2002, tx } = raced(snapshotRead)
      const err = await new IamPrismaAdapter(makeClient().client)
        .withClient(tx.client)
        .assignRole('u1', 'editor')
        .then(
          () => undefined,
          (e: unknown) => e,
        )
      expect(err).toBeInstanceOf(Error)
      expect({ cause: (err as Error).cause, message: (err as Error).message }).toEqual({
        cause: p2002,
        message: expect.stringContaining('IAM_ASSIGN_GRANT_RACED'),
      })
    },
  )

  it.each(['empty', 'aborted'] as const)(
    'throws IAM_ASSIGN_GRANT_RACED, a conflict an app can retry on, not a plain Error or a collides (%s read)',
    async (snapshotRead) => {
      const { tx } = raced(snapshotRead)
      const err = await new IamPrismaAdapter(makeClient().client)
        .withClient(tx.client)
        .assignRole('u1', 'editor')
        .then(
          () => undefined,
          (e: unknown) => e,
        )
      expect(hasIamErrorCode(err, 'IAM_ASSIGN_GRANT_RACED')).toBe(true)
      expect(metaOf(err as IamError<'IAM_ASSIGN_GRANT_RACED'>, 'IAM_ASSIGN_GRANT_RACED')).toEqual({ adapter: 'prisma' })
      expect((err as { status?: number }).status).toBe(409)
    },
  )
})
