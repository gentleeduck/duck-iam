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

  // Up to 6.0.0 any write cleared the marker and merged onto `{}`, so a `suspended` beside the key that did not read
  // was dropped, and the suspended subject was let in.
  const NESTED = JSON.stringify({
    attributes: { bad: { meta: { deep: { x: 1 } }, suspended: true } },
    policies: {},
    roles: {},
  })

  it.each([
    ['a row that is no object', CORRUPT],
    ['a row with a value nested too deep, beside suspended', NESTED],
  ])('refuses a partial write onto %s, and writes nothing', async (_what, store) => {
    const { fs, read } = makeFs(store)
    const adapter = adapterOn(fs)
    expect(await rejectsWithAttributesCorrupt(adapter.setSubjectAttributes('bad', { tier: 'silver' }))).toBe(true)
    expect(read()).toBe(store)
    expect(await rejectsWithAttributesCorrupt(adapter.getSubjectAttributes('bad'))).toBe(true)
  })

  // A write that names every key that does not read is the sanctioned repair: it keeps the keys that do, clears the
  // marker, and the row then reads back normally in this process and the next.
  it('a write naming each key that does not read repairs the row for good, and keeps the rest', async () => {
    const { fs } = makeFs(NESTED)
    const first = adapterOn(fs)

    await first.setSubjectAttributes('bad', { meta: 'flat' })
    expect(await first.getSubjectAttributes('bad')).toEqual({ meta: 'flat', suspended: true })

    const second = adapterOn(fs)
    expect(await second.getSubjectAttributes('bad')).toEqual({ meta: 'flat', suspended: true })
  })
})
