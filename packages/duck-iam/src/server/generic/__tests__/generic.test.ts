import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine'
import { fail } from '../../../core/errors'
import type { AccessControl } from '../../../core/types'
import {
  createIamSubjectCan,
  generateIamPermissionMap,
  IAM_METHOD_ACTION_MAP,
  iamErrorToAuditString,
  iamExtractEnvironment,
  iamOptionalStringField,
  iamRequestHeader,
  iamRequireStringField,
  iamRunAccessCheck,
} from '../index'

type Action = 'read' | 'create' | 'update' | 'delete'
type ResourceType = 'post' | 'comment'
type RoleId = 'viewer' | 'editor'
type Scope = 'org-1'

const viewerRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'viewer',
  name: 'Viewer',
  permissions: [
    { action: 'read', resource: 'post' },
    { action: 'read', resource: 'comment' },
  ],
}

const editorRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'editor',
  name: 'Editor',
  inherits: ['viewer'],
  permissions: [
    { action: 'create', resource: 'post' },
    { action: 'update', resource: 'post' },
  ],
}

function createEngine() {
  const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
    roles: [viewerRole, editorRole],
    assignments: {
      'user-viewer': ['viewer'],
      'user-editor': ['editor'],
    },
  })
  return new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })
}

describe('generateIamPermissionMap()', () => {
  it('generates a permission map for a subject', async () => {
    const engine = createEngine()
    const map = await generateIamPermissionMap(engine, 'user-viewer', [
      { action: 'read', resource: 'post' },
      { action: 'create', resource: 'post' },
    ])
    expect(map['read:post']).toBe(true)
    expect(map['create:post']).toBe(false)
  })

  it('generates correct map for editor', async () => {
    const engine = createEngine()
    const map = await generateIamPermissionMap(engine, 'user-editor', [
      { action: 'read', resource: 'post' },
      { action: 'create', resource: 'post' },
      { action: 'update', resource: 'post' },
      { action: 'delete', resource: 'post' },
    ])
    expect(map['read:post']).toBe(true)
    expect(map['create:post']).toBe(true)
    expect(map['update:post']).toBe(true)
    expect(map['delete:post']).toBe(false)
  })
})

describe('createIamSubjectCan()', () => {
  it('returns a function that checks permissions', async () => {
    const engine = createEngine()
    const can = createIamSubjectCan(engine, 'user-viewer')

    expect(await can('read', 'post')).toBe(true)
    expect(await can('create', 'post')).toBe(false)
  })

  it('supports resourceId parameter', async () => {
    const engine = createEngine()
    const can = createIamSubjectCan(engine, 'user-viewer')

    expect(await can('read', 'post', 'post-42')).toBe(true)
  })
})

// SECURITY: past the id the checker took the scope and the attributes by place, so `can('read', 'post', 'org-1')`, with
// the scope written where the id goes, ran unscoped, and a deny scoped to that tenant was lost. `can.with` takes them by
// name, as `checkIamAccessWith` does.
describe('createIamSubjectCan() takes the scope and the attributes by name', () => {
  function engineWithDenies() {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      assignments: { 'user-viewer': ['viewer'] },
      policies: [
        {
          algorithm: 'deny-overrides',
          id: 'freeze',
          name: 'freeze',
          rules: [
            {
              actions: ['*'],
              conditions: {
                any: [
                  { field: 'scope', operator: 'eq', value: 'org-1' },
                  { field: 'resource.attributes.locked', operator: 'eq', value: true },
                ],
              },
              effect: 'deny',
              id: 'frozen',
              priority: 10,
              resources: ['*'],
            },
            {
              actions: ['*'],
              conditions: { all: [{ field: 'action', operator: 'eq', value: 'read' }] },
              effect: 'allow',
              id: 'rest',
              priority: 1,
              resources: ['*'],
            },
          ],
        },
      ],
      roles: [viewerRole],
    })
    return new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })
  }

  it('a scope by name meets the deny scoped to it', async () => {
    const can = createIamSubjectCan(engineWithDenies(), 'user-viewer')
    expect(await can.with('read', 'post', { scope: 'org-1' })).toBe(false)
    // Control: the same check with no scope is allowed.
    expect(await can.with('read', 'post')).toBe(true)
    expect(await can('read', 'post')).toBe(true)
  })

  it('the id and the attributes by name reach the check', async () => {
    const engine = engineWithDenies()
    const spy = vi.spyOn(engine, 'can')
    const can = createIamSubjectCan(engine, 'user-viewer')
    expect(await can.with('read', 'post', { attributes: { locked: true }, resourceId: 'p-1' })).toBe(false)
    expect(spy.mock.calls[0]?.[2]).toEqual({ attributes: { locked: true }, id: 'p-1', type: 'post' })
    expect(await can.with('read', 'post', { attributes: { locked: false }, resourceId: 'p-1' })).toBe(true)
  })

  it('refuses a key it does not read', () => {
    const can = createIamSubjectCan(engineWithDenies(), 'user-viewer')
    expect(() => can.with('read', 'post', { scopes: 'org-1' } as never)).toThrow(
      expect.objectContaining({
        code: 'IAM_SERVER_OPTION_INVALID',
        meta: expect.objectContaining({ fn: 'createIamSubjectCan', option: 'scopes' }),
      }),
    )
  })
})

describe('iamExtractEnvironment()', () => {
  it('reports the user agent without being asked for an IP', () => {
    const env = iamExtractEnvironment({
      ip: '192.168.1.1',
      headers: { 'user-agent': 'Mozilla/5.0' },
    })
    expect(env.userAgent).toBe('Mozilla/5.0')
    expect(env.timestamp).toBeGreaterThan(0)
  })

  it('leaves ip undefined unless the app opts in', () => {
    // SECURITY: forwarding headers are client-settable without a proxy, and `req.ip` exists only on express.
    expect(iamExtractEnvironment({ ip: '192.168.1.1' }).ip).toBeUndefined()
    expect(iamExtractEnvironment({ headers: { 'x-forwarded-for': '10.0.0.1' } }).ip).toBeUndefined()
    expect(iamExtractEnvironment({ headers: { 'x-real-ip': '10.0.0.2' } }).ip).toBeUndefined()
  })

  it('reads x-forwarded-for when the app opts in', () => {
    const env = iamExtractEnvironment({ headers: { 'x-forwarded-for': '10.0.0.1' } }, { trustProxy: true })
    expect(env.ip).toBe('10.0.0.1')
  })

  it('falls back to x-real-ip when the app opts in', () => {
    const env = iamExtractEnvironment({ headers: { 'x-real-ip': '10.0.0.2' } }, { trustProxy: true })
    expect(env.ip).toBe('10.0.0.2')
  })

  it('handles Headers object', () => {
    const headers = new Headers()
    headers.set('user-agent', 'TestAgent')
    headers.set('x-forwarded-for', '10.0.0.3')

    const env = iamExtractEnvironment({ headers }, { trustProxy: true })
    expect(env.userAgent).toBe('TestAgent')
    expect(env.ip).toBe('10.0.0.3')
  })

  it('handles missing headers gracefully', () => {
    const env = iamExtractEnvironment({})
    expect(env.ip).toBeUndefined()
    expect(env.userAgent).toBeUndefined()
  })

  it('handles array header values', () => {
    const env = iamExtractEnvironment(
      { headers: { 'x-forwarded-for': ['10.0.0.1', '10.0.0.2'] } },
      { trustProxy: true },
    )
    expect(env.ip).toBe('10.0.0.1')
  })
})

describe('IAM_METHOD_ACTION_MAP', () => {
  it('maps GET to read', () => {
    expect(IAM_METHOD_ACTION_MAP.GET).toBe('read')
  })

  it('maps POST to create', () => {
    expect(IAM_METHOD_ACTION_MAP.POST).toBe('create')
  })

  it('maps PUT and PATCH to update', () => {
    expect(IAM_METHOD_ACTION_MAP.PUT).toBe('update')
    expect(IAM_METHOD_ACTION_MAP.PATCH).toBe('update')
  })

  it('maps DELETE to delete', () => {
    expect(IAM_METHOD_ACTION_MAP.DELETE).toBe('delete')
  })

  it('maps HEAD and OPTIONS to read', () => {
    expect(IAM_METHOD_ACTION_MAP.HEAD).toBe('read')
    expect(IAM_METHOD_ACTION_MAP.OPTIONS).toBe('read')
  })
})

describe('iamErrorToAuditString', () => {
  it('returns class name when includeMessage is omitted (default safe)', () => {
    expect(iamErrorToAuditString(new TypeError('boom'))).toBe('TypeError')
  })

  // SECURITY: the value itself may be a credential, so only its type reaches the audit trail.
  it('names only the type of a thrown value that is not an Error', () => {
    expect(iamErrorToAuditString('token=hunter2')).toBe('string')
    expect(iamErrorToAuditString({ token: 'hunter2' })).toBe('object')
  })

  it('returns Error.message when includeMessage is true', () => {
    expect(iamErrorToAuditString(new Error('explicit'), true)).toBe('explicit')
  })

  // The class behind an `IamError` has an internal name, which tells the reader of an audit trail nothing.
  it('names an IamError as IamError, and by its code when includeMessage is true', () => {
    const refused = fail('IAM_VALIDATION_FAILED', { issues: [], kind: 'policy' })
    expect(iamErrorToAuditString(refused)).toBe('IamError')
    expect(iamErrorToAuditString(refused, true)).toBe('IAM_VALIDATION_FAILED')
  })

  it('tags non-Error throws + caps length when includeMessage is true', () => {
    const longSecret = 'X'.repeat(2000)
    const out = iamErrorToAuditString(longSecret, true)
    expect(out.startsWith('<non-Error string>')).toBe(true)
    expect(out).toContain('XXX')
    expect(out.length).toBeLessThan(500)
  })

  it('JSON.stringifies plain object non-Errors when includeMessage is true', () => {
    expect(iamErrorToAuditString({ kind: 'wrapper' }, true)).toBe('<non-Error object> {"kind":"wrapper"}')
  })

  it('falls back to String() on circular references', () => {
    const circ: Record<string, unknown> = {}
    circ.self = circ
    const out = iamErrorToAuditString(circ, true)
    expect(out.startsWith('<non-Error object>')).toBe(true)
    expect(out).toContain('[object Object]')
  })

  it('safe defaults for undefined / null', () => {
    expect(iamErrorToAuditString(undefined)).toBe('undefined')
    expect(iamErrorToAuditString(null)).toBe('null')
    expect(iamErrorToAuditString(undefined, true)).toBe('undefined')
    expect(iamErrorToAuditString(null, true)).toBe('null')
  })
})

// The check turned what it caught into an error inside its catch. For a value with no text that threw again, so the
// check rejected instead of answering, and on Express 4 nothing handled that rejection, which stops the process.
describe('iamRunAccessCheck() given a thrown value that has no text', () => {
  const VALUES: [string, () => unknown][] = [
    ['an object with no prototype', () => Object.create(null)],
    [
      'a Proxy whose getPrototypeOf throws',
      () =>
        new Proxy(
          {},
          {
            getPrototypeOf() {
              throw new Error('no prototype to read')
            },
          },
        ),
    ],
  ]
  const errorText = async (result: Promise<unknown>) => {
    const answer = (await result) as { phase: string; error?: unknown }
    return [answer.phase, answer.error instanceof Error ? answer.error.message : answer.error]
  }

  it.each(VALUES)('answers the error phase when getUserId throws %s', async (_name, value) => {
    const check = iamRunAccessCheck(
      {},
      () => {
        throw value()
      },
      async () => true,
    )
    expect(await errorText(check)).toEqual(['error', 'a value that cannot be turned into text'])
  })

  it.each(VALUES)('answers the error phase when the check rejects with %s', async (_name, value) => {
    const check = iamRunAccessCheck(
      {},
      () => 'user-1',
      async () => {
        throw value()
      },
    )
    expect(await errorText(check)).toEqual(['error', 'a value that cannot be turned into text'])
  })
})

// SECURITY: the body fields were read through the prototype, so with `Object.prototype` already polluted elsewhere in
// the app, an admin body `{}` named a role or a scope it never sent.
describe('the admin body readers read only the fields the body holds', () => {
  const proto = Object.prototype as Record<string, unknown>
  it('a polluted Object.prototype names no roleId and no scope', () => {
    proto.roleId = 'admin'
    proto.scope = 'org-1'
    try {
      expect(() => iamRequireStringField({}, 'roleId')).toThrow(
        expect.objectContaining({ code: 'IAM_VALIDATION_FAILED' }),
      )
      expect(iamOptionalStringField({}, 'scope')).toBeUndefined()
      // Control: a body that holds the field is read.
      expect(iamRequireStringField({ roleId: 'editor' }, 'roleId')).toBe('editor')
      expect(iamOptionalStringField({ scope: 'org-2' }, 'scope')).toBe('org-2')
    } finally {
      delete proto.roleId
      delete proto.scope
    }
  })
})

// The csrfCheck sample read `req.headers.origin`, which is no header on a fetch Request, and its pages read
// `req.headers.get`, which throws on Express, Nest and Hono, so the admin UI it was meant to let in got 403.
describe('iamRequestHeader reads a header from every request shape', () => {
  it.each([
    ['an Express or Nest request', { headers: { Origin: 'https://admin.example.com' } }],
    ['a node request with a repeated header', { headers: { origin: ['https://admin.example.com', 'https://x.test'] } }],
    ['a fetch Request', new Request('https://api.example.com/', { headers: { origin: 'https://admin.example.com' } })],
    [
      'a hono context',
      { req: { header: (name: string) => (name === 'origin' ? 'https://admin.example.com' : undefined) } },
    ],
  ])('on %s, in any letter case', (_label, req) => {
    expect(iamRequestHeader(req, 'origin')).toBe('https://admin.example.com')
    expect(iamRequestHeader(req, 'Origin')).toBe('https://admin.example.com')
    expect(iamRequestHeader(req, 'referer')).toBeUndefined()
  })

  it('gives undefined for what is no request', () => {
    for (const req of [undefined, null, 'GET /', 7, {}]) expect(iamRequestHeader(req, 'origin')).toBeUndefined()
  })
})
