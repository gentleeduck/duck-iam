import { describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode } from '../../../core/errors'
import { IamPrismaAdapter } from '../index'

async function rejectsWithAttributesCorrupt(p: Promise<unknown>): Promise<boolean> {
  const err = await p.then(
    () => undefined,
    (e: unknown) => e,
  )
  return hasIamErrorCode(err, 'IAM_ATTRIBUTES_CORRUPT')
}

function makePrismaWithAttrs(data: unknown): {
  adapter: IamPrismaAdapter
  attrs: Map<string, { subjectId: string; data: unknown }>
  /** The next attribute query rejects with `err`, the way a driver does when the connection drops. */
  failNextRead: (err: Error) => void
} {
  const attrs = new Map<string, { subjectId: string; data: unknown }>()
  let nextReadError: Error | undefined
  if (data !== undefined) attrs.set('user-1', { subjectId: 'user-1', data })
  const prisma = {
    accessPolicy: {
      findMany: vi.fn(),
      findUnique: vi.fn(),
      upsert: vi.fn(),
      deleteMany: vi.fn(),
    },
    accessRole: {
      findMany: vi.fn(),
      findUnique: vi.fn(),
      upsert: vi.fn(),
      deleteMany: vi.fn(),
    },
    accessAssignment: {
      findMany: vi.fn(),
      create: vi.fn(),
      deleteMany: vi.fn(),
      updateMany: vi.fn(),
    },
    accessSubjectAttr: {
      findUnique: vi.fn(async ({ where }: { where: { subjectId: string } }) => {
        const err = nextReadError
        nextReadError = undefined
        if (err !== undefined) throw err
        return attrs.get(where.subjectId) ?? null
      }),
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
          const ex = attrs.get(where.subjectId)
          if (ex) attrs.set(where.subjectId, { subjectId: where.subjectId, data: update.data })
          else attrs.set(where.subjectId, { subjectId: where.subjectId, data: create.data })
          return attrs.get(where.subjectId)!
        },
      ),
    },
  }
  const adapter = new IamPrismaAdapter(prisma)
  return {
    adapter,
    attrs,
    failNextRead: (err) => {
      nextReadError = err
    },
  }
}

describe('IamPrismaAdapter attribute corruption defense', () => {
  it('returns {} when no row exists (control)', async () => {
    const { adapter } = makePrismaWithAttrs(undefined)
    expect(await adapter.getSubjectAttributes('user-1')).toEqual({})
  })

  it('returns the attributes when row.data is a well-formed object', async () => {
    const { adapter } = makePrismaWithAttrs({ tier: 'pro', verified: true })
    expect(await adapter.getSubjectAttributes('user-1')).toEqual({ tier: 'pro', verified: true })
  })

  it('throws when row.data is a string (corruption)', async () => {
    const { adapter } = makePrismaWithAttrs('admin')
    expect(await rejectsWithAttributesCorrupt(adapter.getSubjectAttributes('user-1'))).toBe(true)
  })

  it('throws when row.data is null (treated as corruption)', async () => {
    const { adapter } = makePrismaWithAttrs(null)
    expect(await rejectsWithAttributesCorrupt(adapter.getSubjectAttributes('user-1'))).toBe(true)
  })

  it('throws when row.data is an array (NOT a JSON object)', async () => {
    const { adapter } = makePrismaWithAttrs([1, 2, 3])
    expect(await rejectsWithAttributesCorrupt(adapter.getSubjectAttributes('user-1'))).toBe(true)
  })

  it('throws when row.data is a number', async () => {
    const { adapter } = makePrismaWithAttrs(42)
    expect(await rejectsWithAttributesCorrupt(adapter.getSubjectAttributes('user-1'))).toBe(true)
  })

  it('throws when row.data is a boolean', async () => {
    const { adapter } = makePrismaWithAttrs(true)
    expect(await rejectsWithAttributesCorrupt(adapter.getSubjectAttributes('user-1'))).toBe(true)
  })

  it('returns a FRESH bag (mutations on caller side do not affect Prisma-managed row)', async () => {
    const { adapter, attrs } = makePrismaWithAttrs({ tier: 'pro' })
    const a = await adapter.getSubjectAttributes('user-1')
    a.tier = 'free'
    const stored = attrs.get('user-1')!.data as { tier: string }
    expect(stored.tier).toBe('pro')
  })

  describe('setSubjectAttributes onto a corrupt bag', () => {
    // SECURITY: merged onto `{}`, a write of any key dropped what the corrupt bag held, a hand-edited `suspended` among
    // it, and the deny on it lapsed. The row is repaired by SQL, or by a write that names every key the read refuses.
    it.each<[string, unknown]>([
      ['a string', 'corrupt-string'],
      ['an array', ['suspended']],
    ])('refuses a write onto %s, keeps the row, and warns', async (_label, data) => {
      const { adapter, attrs } = makePrismaWithAttrs(data)
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
      try {
        expect(await rejectsWithAttributesCorrupt(adapter.setSubjectAttributes('user-1', { tier: 'pro' }))).toBe(true)
        expect({ stored: attrs.get('user-1')?.data, warned: warn.mock.calls.length }).toEqual({
          stored: data,
          warned: 1,
        })
        expect(String(warn.mock.calls[0]?.[0])).toContain('are corrupt')
      } finally {
        warn.mockRestore()
      }
    })

    // A nested value 6.0.0 stored makes the read refuse the whole bag, though its other keys read as they are.
    it('keeps the readable keys of a bag the read refuses, once the write names every key it refuses', async () => {
      const nested = { prefs: { theme: { dark: true } }, suspended: true }
      const { adapter, attrs } = makePrismaWithAttrs(nested)
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
      try {
        expect(await rejectsWithAttributesCorrupt(adapter.setSubjectAttributes('user-1', { tier: 'pro' }))).toBe(true)
        expect(attrs.get('user-1')?.data).toEqual(nested)
        await adapter.setSubjectAttributes('user-1', { prefs: null, tier: 'pro' })
        expect(attrs.get('user-1')?.data).toEqual({ prefs: null, suspended: true, tier: 'pro' })
      } finally {
        warn.mockRestore()
      }
    })

    it('merges into well-formed existing data normally', async () => {
      const { adapter, attrs } = makePrismaWithAttrs({ tier: 'pro' })
      await adapter.setSubjectAttributes('user-1', { verified: true })
      const stored = attrs.get('user-1')!.data as Record<string, unknown>
      expect(stored).toEqual({ tier: 'pro', verified: true })
    })

    it('a read that failed for any other reason refuses the write and leaves the bag untouched', async () => {
      const { adapter, attrs, failNextRead } = makePrismaWithAttrs({ tier: 'pro' })
      failNextRead(new Error('connection terminated'))
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
      try {
        await expect(adapter.setSubjectAttributes('user-1', { verified: true })).rejects.toThrow(
          /connection terminated/,
        )
        expect(attrs.get('user-1')?.data).toEqual({ tier: 'pro' })
        expect(warn).not.toHaveBeenCalled()
      } finally {
        warn.mockRestore()
      }
    })

    it('control: getSubjectAttributes surfaces a failed query as that failure', async () => {
      const { adapter, failNextRead } = makePrismaWithAttrs({ tier: 'pro' })
      failNextRead(new Error('connection terminated'))
      const err = await adapter.getSubjectAttributes('user-1').then(
        () => null,
        (e: unknown) => e,
      )
      expect(err instanceof Error && err.message).toBe('connection terminated')
      expect(await adapter.getSubjectAttributes('user-1')).toEqual({ tier: 'pro' })
    })
  })
})

// A non-object payload must throw like on every adapter, not spread into per-character keys.
describe('IamPrismaAdapter rejects a non-object attribute payload', () => {
  it.each([
    ['a string', '"abc"'],
    ['an array', '[1,2]'],
    ['null', 'null'],
    ['a number', '7'],
  ])('rejects %s without writing', async (_label, json) => {
    const { adapter, attrs } = makePrismaWithAttrs(undefined)
    await expect(adapter.setSubjectAttributes('user-1', JSON.parse(json))).rejects.toThrow('IAM_ATTRIBUTES_INVALID')
    expect(attrs.size).toBe(0)
  })

  // Control: an ordinary object still writes, so the rejections above are not
  // the method having become inert.
  it('control: writes a plain object', async () => {
    const { adapter, attrs } = makePrismaWithAttrs(undefined)
    await adapter.setSubjectAttributes('user-1', { tier: 'gold' })
    expect(attrs.get('user-1')?.data).toEqual({ tier: 'gold' })
  })
})
