import { describe, expect, it } from 'vitest'
import { hasIamErrorCode } from '../../../core/errors'
import { IamFile, IamFileAdapter } from '../index'

async function rejectsWithAttributesCorrupt(p: Promise<unknown>): Promise<boolean> {
  const err = await p.then(
    () => undefined,
    (e: unknown) => e,
  )
  return hasIamErrorCode(err, 'IAM_ATTRIBUTES_CORRUPT')
}

// Pins that a corrupt attributes row still throws after a flush and reload, as on redis/http;
// losing it on flush would make an ABAC deny fail open after a restart.
function makeFs(initial: string): { fs: IamFile.IFS; read: () => string } {
  const files = new Map<string, string>([['/store.json', initial]])
  return {
    fs: {
      async mkdir() {},
      async readFile(p: string) {
        const v = files.get(p)
        if (v === undefined) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
        return v
      },
      async writeFile(p: string, d: string) {
        files.set(p, d)
      },
    },
    read: () => files.get('/store.json') ?? '',
  }
}

const CORRUPT = JSON.stringify({
  assignments: { 'someone-else': [{ role: 'viewer' }] },
  attributes: { bad: 'not-an-object', good: { tier: 'gold' } },
  policies: {},
  // `assignRole` refuses an unstored role, and the unrelated write below must succeed.
  roles: { editor: { id: 'editor', name: 'Editor', permissions: [] } },
})

function adapterOn(fs: IamFile.IFS) {
  return new IamFileAdapter({ fs, onPolicyError: () => {}, path: '/store.json', rootDir: '/' })
}

describe('file adapter: a corrupt attributes row survives a flush', () => {
  it('still throws after an unrelated write and a fresh load', async () => {
    const { fs, read } = makeFs(CORRUPT)

    const first = adapterOn(fs)
    expect(await rejectsWithAttributesCorrupt(first.getSubjectAttributes('bad'))).toBe(true)

    // An unrelated write, whose flush must not erase the corrupt row.
    await first.assignRole('someone-else', 'editor')

    const second = adapterOn(fs)
    expect(await rejectsWithAttributesCorrupt(second.getSubjectAttributes('bad'))).toBe(true)

    // The raw value goes back out verbatim, and the marker never reaches disk.
    const onDisk = JSON.parse(read())
    expect(onDisk.attributes.bad).toBe('not-an-object')
    expect(Object.hasOwn(onDisk, 'corruptAttributes')).toBe(false)
  })

  // A list of objects is no attribute value. Read without it, a deny that tests the attribute would not apply.
  it('counts a row with one value no condition can read as corrupt', async () => {
    const { fs } = makeFs(
      JSON.stringify({ attributes: { bad: { banned: [{ since: 1 }], tier: 'gold' } }, policies: {}, roles: {} }),
    )
    const reports: string[] = []
    const adapter = new IamFileAdapter({
      fs,
      onPolicyError: (err) => reports.push(err.message),
      path: '/store.json',
      rootDir: '/',
    })

    expect(await rejectsWithAttributesCorrupt(adapter.getSubjectAttributes('bad'))).toBe(true)
    expect(reports).toHaveLength(1)
    expect(reports[0]).toContain('attribute values must be scalars, arrays of scalars, or flat records of scalars')
  })

  it('keeps the unrelated rows and the unrelated write', async () => {
    const { fs, read } = makeFs(CORRUPT)
    const adapter = adapterOn(fs)

    expect(await adapter.getSubjectAttributes('good')).toEqual({ tier: 'gold' })
    await adapter.assignRole('someone-else', 'editor')

    const onDisk = JSON.parse(read())
    expect(onDisk.attributes.good).toEqual({ tier: 'gold' })
    expect(onDisk.assignments['someone-else']).toEqual([{ role: 'viewer' }, { role: 'editor' }])
  })

  // An admin write is the sanctioned repair: it clears the marker, and the row
  // must then read back normally in this process and the next.
  it('an admin write repairs the row for good', async () => {
    const { fs } = makeFs(CORRUPT)
    const first = adapterOn(fs)

    await first.setSubjectAttributes('bad', { tier: 'silver' })
    expect(await first.getSubjectAttributes('bad')).toEqual({ tier: 'silver' })

    const second = adapterOn(fs)
    expect(await second.getSubjectAttributes('bad')).toEqual({ tier: 'silver' })
  })
})
