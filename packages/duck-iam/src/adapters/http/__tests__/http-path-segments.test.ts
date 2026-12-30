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

// A grant whose revoke URL is too long for a server or proxy to take could be given and never taken back: a 1024-unit
// CJK subject and scope made an 18 KB revoke URL, which Node's own server answers with 431, and the grant stayed.
describe('http adapter refuses a grant it could not revoke', () => {
  const cjk = (n: number): string => '\u4e2d'.repeat(n)
  const baseUrl = 'https://api.test/access'
  // `https://api.test/access/subjects/` + subject + `/roles/` + role + `?scope=` + scope, every CJK unit 9 bytes.
  const revokeUrlLength = (subject: number, role: string, scope: number): number =>
    `${baseUrl}/subjects/`.length +
    9 * subject +
    `/roles/${role}`.length +
    (scope > 0 ? '?scope='.length + 9 * scope : 0)

  it('refuses a scoped grant whose revoke URL would pass 8 KiB, and sends nothing', async () => {
    const { adapter, fetchSpy } = adapterWithSpy()
    const err = await adapter.assignRole(cjk(1024), 'org-admin', cjk(1024)).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_HTTP_ID_INVALID') && err.meta).toEqual({
      field: 'revoke url',
      length: revokeUrlLength(1024, 'org-admin', 1024),
      limit: 8192,
      reason: 'url-too-long',
    })
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('takes a grant whose revoke URL is 8 KiB, and refuses one a byte longer', async () => {
    const { adapter, fetchSpy } = adapterWithSpy()
    // 47 bytes of base and path, 677 CJK units of subject (6093 bytes), a 1024-byte role: 1028 bytes are left.
    const subject = cjk(677)
    const role = 'r'.repeat(1024)
    expect(revokeUrlLength(677, role, 0) + '?scope='.length).toBe(8192 - 1028)
    await adapter.assignRole(subject, role, `${cjk(1)}${'s'.repeat(1019)}`)
    expect(fetchSpy).toHaveBeenCalledTimes(1)
    const over = await adapter.assignRole(subject, role, `${cjk(1)}${'s'.repeat(1020)}`).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(over, 'IAM_HTTP_ID_INVALID') && over.meta.length).toBe(8193)
    expect(fetchSpy).toHaveBeenCalledTimes(1)
  })

  it('refuses an unscoped grant whose revoke URL would pass 8 KiB', async () => {
    const { adapter, fetchSpy } = adapterWithSpy()
    const err = await adapter.assignRole(cjk(1000), 'r'.repeat(1000)).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_HTTP_ID_INVALID') && err.meta.reason).toBe('url-too-long')
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('refuses a scope longer than 1024 units, as an id', async () => {
    const { adapter, fetchSpy } = adapterWithSpy()
    expect(await rejectsWithIdInvalid(adapter.assignRole('u', 'r', 's'.repeat(1025)), 'too-long', 'scope')).toBe(true)
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('refuses the same grants through assertWritableGrant, which the engine asks before a batch or a move writes', () => {
    const { adapter, fetchSpy } = adapterWithSpy()
    let err: unknown
    try {
      adapter.assertWritableGrant(cjk(1024), 'org-admin', cjk(1024))
    } catch (e) {
      err = e
    }
    expect(hasIamErrorCode(err, 'IAM_HTTP_ID_INVALID') && err.meta.reason).toBe('url-too-long')
    expect(() => adapter.assertWritableGrant('u', 'r', 'org-1')).not.toThrow()
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('still revokes a grant of any length, so one stored before 6.1.0 can be taken back', async () => {
    const { adapter, fetchSpy } = adapterWithSpy()
    await adapter.revokeRole(cjk(1024), 'org-admin', cjk(1024))
    expect(fetchSpy).toHaveBeenCalledTimes(1)
  })
})

// The guard counted each character after the base as one byte, but fetch sends an apostrophe in the query as %27, so a
// grant it took could need a scoped revoke of about 10 KiB, which a default nginx refuses.
describe('http adapter measures the revoke URL fetch sends', () => {
  const baseUrl = 'https://api.test/access'
  /** Bytes of the revoke URL the grant needs, as fetch sends it. */
  const sentBytes = (subject: string, role: string, scope: string): number =>
    new TextEncoder().encode(
      new URL(
        `${baseUrl}/subjects/${encodeURIComponent(subject)}/roles/${encodeURIComponent(role)}?scope=${encodeURIComponent(scope)}`,
      ).href,
    ).length

  it('refuses a grant whose scope of apostrophes makes the revoke URL pass 8 KiB, and sends nothing', async () => {
    const { adapter, fetchSpy } = adapterWithSpy()
    // 7,471 bytes counted one a character after the base, 9,471 as sent.
    const subject = '\u4e2d'.repeat(600)
    const role = 'r'.repeat(1024)
    const scope = "'".repeat(1000)
    expect(sentBytes(subject, role, scope)).toBe(9471)
    const err = await adapter.assignRole(subject, role, scope).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_HTTP_ID_INVALID') && err.meta).toEqual({
      field: 'revoke url',
      length: sentBytes(subject, role, scope),
      limit: 8192,
      reason: 'url-too-long',
    })
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('CONTROL: takes the same grant with a scope of letters', async () => {
    const { adapter, fetchSpy } = adapterWithSpy()
    await adapter.assignRole('\u4e2d'.repeat(600), 'r'.repeat(1024), 'a'.repeat(1000))
    expect(fetchSpy).toHaveBeenCalledTimes(1)
  })
})

// The dot-segment refusal copied the whole id into meta.value at any length; a refusal never echoes the value.
describe('http adapter refuses an all-dots id without echoing it', () => {
  it('reports its length, not its value', async () => {
    const { adapter } = adapterWithSpy()
    const err = await adapter.getPolicy('...').then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_HTTP_ID_INVALID') && err.meta).toEqual({
      field: 'policy id',
      length: 3,
      reason: 'dot-segment',
    })
  })

  it('refuses an all-dots id over 1024 units as too long, before it looks at the dots', async () => {
    const { adapter } = adapterWithSpy()
    const err = await adapter.getRole('.'.repeat(5000)).then(
      () => undefined,
      (e: unknown) => e,
    )
    expect(hasIamErrorCode(err, 'IAM_HTTP_ID_INVALID') && err.meta).toEqual({
      field: 'role id',
      length: 5000,
      reason: 'too-long',
    })
  })
})
