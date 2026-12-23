import { describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode } from '../../../core/errors'
import { IamHttpAdapter } from '../index'

async function rejectsWithIdInvalid(
  p: Promise<unknown>,
  reason: 'empty' | 'separator' | 'dot-segment' | 'too-long' | 'not-well-formed',
  field?: string,
): Promise<boolean> {
  const err = await p.then(
    () => undefined,
    (e: unknown) => e,
  )
  return (
    hasIamErrorCode(err, 'IAM_HTTP_ID_INVALID') &&
    err.meta.reason === reason &&
    (field === undefined || err.meta.field === field)
  )
}

function adapterWithSpy(body = '[]') {
  const fetchSpy = vi.fn(async () => new Response(body, { headers: { 'content-type': 'application/json' } }))
  const adapter = new IamHttpAdapter({ baseUrl: 'https://api.test/access', fetch: fetchSpy, retries: 0 })
  return { adapter, fetchSpy }
}

const calledUrl = (spy: ReturnType<typeof vi.fn>): string => String(spy.mock.calls[0]?.[0])

describe('http adapter builds path segments safely', () => {
  it('percent-encodes a hostile id that holds no separator', async () => {
    const { adapter, fetchSpy } = adapterWithSpy('null')
    await adapter.getPolicy('a?c#d')
    expect(calledUrl(fetchSpy)).toBe('https://api.test/access/policies/a%3Fc%23d')
  })

  it('refuses a dot-segment id rather than walking the remote path', async () => {
    const { adapter } = adapterWithSpy()
    expect(await rejectsWithIdInvalid(adapter.getPolicy('..'), 'dot-segment')).toBe(true)
    expect(await rejectsWithIdInvalid(adapter.getRole('.'), 'dot-segment')).toBe(true)
  })

  it('an empty id is a miss and never reaches the network', async () => {
    const { adapter, fetchSpy } = adapterWithSpy('null')
    expect(await adapter.getPolicy('')).toBeNull()
    expect(await adapter.getSubjectScopedRoles('')).toEqual([])
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  // SECURITY: `DELETE /policies/` is the address of the whole list, not of one policy.
  it.each<[string, (adapter: IamHttpAdapter) => Promise<void>]>([
    ['deletePolicy', (a) => a.deletePolicy('')],
    ['deleteRole', (a) => a.deleteRole('')],
    ['assignRole without a subject', (a) => a.assignRole('', 'editor')],
    ['assignRole without a role', (a) => a.assignRole('u1', '')],
    ['assignRole with a role that is not text', (a) => a.assignRole('u1', 5 as never)],
    ['revokeRole without a subject', (a) => a.revokeRole('', 'editor')],
    ['revokeRole without a role', (a) => a.revokeRole('u1', '')],
    ['setSubjectAttributes', (a) => a.setSubjectAttributes('', { tier: 'gold' })],
  ])('an empty id is refused on a write and never reaches the network: %s', async (_name, write) => {
    const { adapter, fetchSpy } = adapterWithSpy()
    expect(await rejectsWithIdInvalid(write(adapter), 'empty')).toBe(true)
    expect(fetchSpy).not.toHaveBeenCalled()
  })
})

// SECURITY: some servers decode `%2F` back into a separator before routing (e.g. Apache `AllowEncodedSlashes On`),
// so encoding `/` only moves the traversal downstream; ids with a separator are refused instead.
describe('http adapter refuses separators in an id', () => {
  const traversals = ['../../admin', 'a/../../b', 'a/b', '..\\..\\admin', 'a\\b']

  for (const id of traversals) {
    it(`refuses ${JSON.stringify(id)} without calling fetch`, async () => {
      const { adapter, fetchSpy } = adapterWithSpy()
      expect(await rejectsWithIdInvalid(adapter.getPolicy(id), 'separator')).toBe(true)
      expect(fetchSpy).not.toHaveBeenCalled()
    })
  }

  it('refuses a separator in any segment, not just the first', async () => {
    const { adapter } = adapterWithSpy()
    expect(await rejectsWithIdInvalid(adapter.getSubjectRoles('u/1'), 'separator')).toBe(true)
  })

  it('refuses an all-dot segment longer than two', async () => {
    const { adapter } = adapterWithSpy()
    expect(await rejectsWithIdInvalid(adapter.getRole('...'), 'dot-segment')).toBe(true)
  })

  // Control: an id that already spells its separator as `%2F` holds no literal
  // one, and double-encoding it leaves a segment no single decode can split.
  it('double-encodes a pre-encoded separator rather than refusing it', async () => {
    const { adapter, fetchSpy } = adapterWithSpy('null')
    await adapter.getPolicy('..%2F..%2Fadmin')
    expect(calledUrl(fetchSpy)).toBe('https://api.test/access/policies/..%252F..%252Fadmin')
  })

  // Control: dots that are not the whole segment are ordinary id characters.
  it('still allows a dotted id', async () => {
    const { adapter, fetchSpy } = adapterWithSpy('null')
    await adapter.getPolicy('org.post.read')
    expect(calledUrl(fetchSpy)).toBe('https://api.test/access/policies/org.post.read')
  })

  // Control: the other hostile characters are still encoded, not refused.
  it('still encodes rather than refuses a space, NUL and newline', async () => {
    const { adapter, fetchSpy } = adapterWithSpy('null')
    await adapter.getPolicy(`a ${String.fromCharCode(0)}b\nc`)
    expect(calledUrl(fetchSpy)).toBe('https://api.test/access/policies/a%20%00b%0Ac')
  })
})

// SECURITY: half of a surrogate pair cannot be written as UTF-8, so `encodeURIComponent` throws a URIError on it. Such an
// id or scope is refused with the adapter's own code before any request, on reads, grants, revokes and deletes alike.
describe('http adapter refuses text that is not well-formed in a URL', () => {
  it.each<[string, string, (adapter: IamHttpAdapter) => Promise<unknown>]>([
    ['getPolicy', 'policy id', (a) => a.getPolicy('p\uD800')],
    ['deletePolicy', 'policy id', (a) => a.deletePolicy('p\uDBFF')],
    ['getRole', 'role id', (a) => a.getRole('r\uDFFF')],
    ['deleteRole', 'role id', (a) => a.deleteRole('r\uD800')],
    ['getSubjectRoles', 'subject id', (a) => a.getSubjectRoles('x\uD800')],
    ['getSubjectScopedRoles', 'subject id', (a) => a.getSubjectScopedRoles('x\uD800')],
    ['getSubjectAttributes', 'subject id', (a) => a.getSubjectAttributes('x\uD800')],
    ['setSubjectAttributes', 'subject id', (a) => a.setSubjectAttributes('x\uD800', { tier: 'gold' })],
    ['assignRole by subject', 'subject id', (a) => a.assignRole('x\uD800', 'editor')],
    ['assignRole by role', 'role id', (a) => a.assignRole('u1', 'r\uD800')],
    ['assignRole in a scope', 'scope', (a) => a.assignRole('u1', 'editor', 'org\uD800')],
    ['revokeRole by subject', 'subject id', (a) => a.revokeRole('x\uD800', 'editor')],
    ['revokeRole by role', 'role id', (a) => a.revokeRole('u1', 'r\uDBFF')],
    ['revokeRole in a scope', 'scope', (a) => a.revokeRole('u1', 'editor', 'org\uD800')],
  ])('%s throws IAM_HTTP_ID_INVALID, not a URIError, and sends nothing', async (_name, field, call) => {
    const { adapter, fetchSpy } = adapterWithSpy()
    expect(await rejectsWithIdInvalid(call(adapter), 'not-well-formed', field)).toBe(true)
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  // Control: a whole pair is one character, written as its four UTF-8 bytes.
  it('still encodes a whole surrogate pair', async () => {
    const { adapter, fetchSpy } = adapterWithSpy()
    await adapter.revokeRole('u\u{1F986}', 'editor', 'org\u{1F986}')
    expect(calledUrl(fetchSpy)).toBe(
      'https://api.test/access/subjects/u%F0%9F%A6%86/roles/editor?scope=org%F0%9F%A6%86',
    )
  })
})

// `engine.admin.import` asks `assertWritableId` of every id before its first write, so it must refuse what the writes
// refuse, with the same code and reason, and send nothing.
describe('http adapter assertWritableId refuses what its writes refuse', () => {
  it.each<[string, 'policy' | 'role', string, 'empty' | 'separator' | 'dot-segment' | 'too-long' | 'not-well-formed']>([
    ['a separator', 'policy', 'team/a', 'separator'],
    ['a backslash', 'role', 'team\\a', 'separator'],
    ['a dot-segment', 'policy', '..', 'dot-segment'],
    ['an empty id', 'role', '', 'empty'],
    ['an overlong id', 'policy', 'p'.repeat(1025), 'too-long'],
    ['half of a surrogate pair', 'role', 'r\uD800', 'not-well-formed'],
  ])('%s', async (_name, kind, id, reason) => {
    const { adapter, fetchSpy } = adapterWithSpy()
    const field = kind === 'policy' ? 'policy id' : 'role id'
    expect(
      await rejectsWithIdInvalid(
        Promise.resolve().then(() => adapter.assertWritableId(kind, id)),
        reason,
        field,
      ),
    ).toBe(true)
    const write = kind === 'policy' ? adapter.deletePolicy(id) : adapter.deleteRole(id)
    expect(await rejectsWithIdInvalid(write, reason, field)).toBe(true)
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  // Control: an id the writes take passes, a dot and a whole pair included.
  it.each(['org.post.read', 'team-a', 'u\u{1F986}'])('takes %s', (id) => {
    const { adapter } = adapterWithSpy()
    expect(() => adapter.assertWritableId('policy', id)).not.toThrow()
    expect(() => adapter.assertWritableId('role', id)).not.toThrow()
  })
})
