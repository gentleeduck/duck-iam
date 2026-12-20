import { describe, expect, it } from 'vitest'
import { type IamPrisma, IamPrismaAdapter } from '../index'

// Half of this file is the type check: the client `prisma generate` writes has to fit the adapter without a cast.
// Every call of that client is generic over its own arguments, and those are narrower than what the adapter passes.
// The types below are cut down from a generated client to the parts that decide whether it fits.

type InputJson =
  | string
  | number
  | boolean
  | { readonly [key: string]: InputJson | null }
  | readonly (InputJson | null)[]
type Json = string | number | boolean | { [key: string]: Json | undefined } | Json[] | null

/** Refuses a key the call does not have. */
type SelectSubset<T, U> = { [K in keyof T]: K extends keyof U ? T[K] : never }

/** A unique filter: every column is optional, and the key is there. */
type AtLeast<O extends object, K extends string> =
  | (K extends keyof O ? { [P in K]: O[P] } & O : O)
  | ({ [P in keyof O as P extends K ? P : never]-?: O[P] } & O)

type Where<TRow> = { [K in keyof TRow]?: TRow[K] | { equals?: TRow[K] } }
type Unique<TRow, K extends string> = AtLeast<{ [P in keyof TRow]?: P extends K ? TRow[P] : Where<TRow>[P] }, K>

type Find<TRow> = { where?: Where<TRow>; take?: number }
type Upsert<TRow, K extends string, TInput> = { where: Unique<TRow, K>; create: TInput; update: Partial<TInput> }
type Update<TRow, TInput> = { where?: Where<TRow>; data: Partial<TInput> }

interface Delegate<TRow, K extends string, TInput> {
  create<T extends { data: TInput }>(args: SelectSubset<T, { data: TInput }>): Promise<TRow>
  deleteMany<T extends Find<TRow>>(args?: SelectSubset<T, Find<TRow>>): Promise<{ count: number }>
  findMany<T extends Find<TRow>>(args?: SelectSubset<T, Find<TRow>>): Promise<TRow[]>
  findUnique<T extends { where: Unique<TRow, K> }>(
    args: SelectSubset<T, { where: Unique<TRow, K> }>,
  ): Promise<TRow | null>
  updateMany<T extends Update<TRow, TInput>>(args: SelectSubset<T, Update<TRow, TInput>>): Promise<{ count: number }>
  upsert<T extends Upsert<TRow, K, TInput>>(args: SelectSubset<T, Upsert<TRow, K, TInput>>): Promise<TRow>
}

type Written = { createdBy: string | null; updatedBy: string | null; createdAt: Date; updatedAt: Date }
type PolicyRow = Written & {
  id: string
  name: string
  description: string | null
  version: number
  algorithm: string
  rules: Json
  targets: Json
}
type RoleRow<TInherits> = Written & {
  id: string
  name: string
  description: string | null
  permissions: Json
  inherits: TInherits
  scope: string | null
  metadata: Json
}
type AssignmentRow = Written & { id: string; subjectId: string; roleId: string; scope: string | null }
type AttrRow = Written & { subjectId: string; data: Json }

interface GeneratedClient<TInherits> {
  accessPolicy: Delegate<PolicyRow, 'id', { id: string; name: string; rules: InputJson; targets?: InputJson }>
  accessRole: Delegate<RoleRow<TInherits>, 'id', { id: string; name: string; permissions: InputJson }>
  accessAssignment: Delegate<AssignmentRow, 'id', { subjectId: string; roleId: string; scope?: string | null }>
  accessSubjectAttr: Delegate<AttrRow, 'subjectId', { subjectId: string; data: InputJson }>
}

/** The key the adapter hands `upsert`. */
type UpsertKey = Parameters<IamPrisma.ILike['accessPolicy' | 'accessSubjectAttr']['upsert']>[0]['where']

const written: Written = { createdAt: new Date(0), createdBy: null, updatedAt: new Date(0), updatedBy: null }

/** A model with one stored row. */
function stored<TRow, K extends string, TInput>(row: TRow): Delegate<TRow, K, TInput> {
  return {
    create: async () => row,
    deleteMany: async () => ({ count: 1 }),
    findMany: async () => [row],
    findUnique: async () => row,
    updateMany: async () => ({ count: 1 }),
    upsert: async () => row,
  }
}

function generatedClient<TInherits>(inherits: TInherits): GeneratedClient<TInherits> {
  return {
    accessAssignment: stored({ ...written, id: 'a1', roleId: 'editor', scope: null, subjectId: 'u1' }),
    accessPolicy: stored({
      ...written,
      algorithm: 'deny-overrides',
      description: null,
      id: 'p1',
      name: 'P1',
      rules: [],
      targets: null,
      version: 1,
    }),
    accessRole: stored({
      ...written,
      description: null,
      id: 'editor',
      inherits,
      metadata: null,
      name: 'Editor',
      permissions: [{ action: 'read', resource: 'post' }],
      scope: null,
    }),
    accessSubjectAttr: stored({ ...written, data: { team: 'a' }, subjectId: 'u1' }),
  }
}

describe('IamPrismaAdapter takes the client prisma generates', () => {
  it('as it is, with every model the adapter reads', async () => {
    const adapter = new IamPrismaAdapter(generatedClient(['viewer']))
    // @ts-expect-error an optional key fits here, but not in a project with `exactOptionalPropertyTypes`
    const _key: UpsertKey = {}

    expect(await adapter.getPolicy('p1')).toMatchObject({ id: 'p1', rules: [] })
    expect(await adapter.getRole('editor')).toMatchObject({ id: 'editor', inherits: ['viewer'] })
    expect(await adapter.getSubjectRoles('u1')).toEqual(['editor'])
    expect(await adapter.getSubjectAttributes('u1')).toEqual({ team: 'a' })
  })

  it('with `inherits` in a JSON column, for a database without arrays', async () => {
    const inherits: Json = ['viewer']

    const adapter = new IamPrismaAdapter(generatedClient<Json>(inherits))

    expect(await adapter.getRole('editor')).toMatchObject({ inherits: ['viewer'] })
  })

  it('but not one that lacks a model', () => {
    const { accessSubjectAttr: _, ...rest } = generatedClient(['viewer'])

    // @ts-expect-error the adapter reads attributes through the missing model
    const adapter = new IamPrismaAdapter(rest)

    expect(adapter).toBeInstanceOf(IamPrismaAdapter)
  })
})
