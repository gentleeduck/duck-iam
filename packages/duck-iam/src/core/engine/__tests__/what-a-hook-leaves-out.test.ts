import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import type { AccessControl, IamRequest } from '../../types'
import { IamEngine } from '../engine'
import type { IamEngineTypes } from '../engine.types'

// SECURITY: what `beforeEvaluate` leaves out of the request it returns takes nothing away, and what it says two ways is
// refused. A field it leaves out was read as none, so a deny on it, or a ban held at the scope, no longer applied.

const MODES = ['production', 'development'] as const

const allowedOf = (result: boolean | AccessControl.IDecision) => (typeof result === 'boolean' ? result : result.allowed)

/** `viewer` may read a post, unless `field` holds `value`, or the subject holds `banned`. */
async function build(
  mode: AccessControl.Mode,
  field: string,
  value: unknown,
  beforeEvaluate: IamEngineTypes.IHooks<string, string, string>['beforeEvaluate'],
) {
  const deny = (id: string, condition: AccessControl.ICondition) =>
    ({ actions: ['*'], conditions: { all: [condition] }, effect: 'deny', id, priority: 0, resources: ['*'] }) as const
  const adapter = new IamMemoryAdapter<string, string, string, string>({
    assignments: { u1: ['viewer'] },
    policies: [
      {
        algorithm: 'deny-overrides',
        id: 'guard',
        name: 'Guard',
        rules: [
          { actions: ['*'], conditions: { all: [] }, effect: 'allow', id: 'a', priority: 0, resources: ['*'] },
          deny('field', { field, operator: 'eq', value } as AccessControl.ICondition),
          deny('banned', { field: 'subject.roles', operator: 'contains', value: 'banned' }),
        ],
      },
    ],
    roles: [
      { id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] },
      { id: 'banned', name: 'Banned', permissions: [] },
    ],
  })
  await adapter.assignRole('u1', 'banned', 'org-1')
  const errors: unknown[] = []
  const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
    adapter,
    hooks: { beforeEvaluate, onError: (err) => void errors.push(err) },
    mode,
  })
  return { engine, errors }
}

const post = { attributes: {}, type: 'post' }

describe.each(MODES)('%s: a request `beforeEvaluate` returns', (mode) => {
  it('without `scope` keeps the scope it was handed, so a ban held there applies', async () => {
    const hook = ({ action, environment, resource, subject }: IamRequest.IAccessRequest) =>
      ({ action, environment, resource, subject }) as IamRequest.IAccessRequest
    const { engine, errors } = await build(mode, 'action', 'none', hook)
    expect(await engine.can('u1', 'read', post, undefined, 'org-1')).toBe(false)
    expect(await engine.can('u1', 'read', post, undefined, 'org-2')).toBe(true)
    expect(
      Object.values(await engine.permissions('u1', [{ action: 'read', resource: 'post', scope: 'org-1' }])),
    ).toEqual([false])
    expect(errors).toEqual([])
  })

  it('with `scope: undefined` is an unscoped check, as it says', async () => {
    const { engine } = await build(mode, 'action', 'none', (req) => ({ ...req, scope: undefined }))
    expect(await engine.can('u1', 'read', post, undefined, 'org-1')).toBe(true)
  })

  it('without `environment` keeps the environment it was handed, so a deny on it applies', async () => {
    const hook = ({ action, resource, scope, subject }: IamRequest.IAccessRequest) =>
      ({ action, resource, scope, subject }) as IamRequest.IAccessRequest
    const { engine, errors } = await build(mode, 'environment.ip', '10.0.0.1', hook)
    expect(await engine.can('u1', 'read', post, { ip: '10.0.0.1' })).toBe(false)
    expect(await engine.can('u1', 'read', post, { ip: '10.0.0.2' })).toBe(true)
    expect(errors).toEqual([])
  })

  it('with a subject without `attributes` keeps the ones it was handed, so a deny on one applies', async () => {
    const hook = (req: IamRequest.IAccessRequest) => {
      const { id, roles, scopedRoles } = req.subject
      return { ...req, subject: { id, roles, scopedRoles } as IamRequest.ISubject }
    }
    const { engine, errors } = await build(mode, 'subject.attributes.flagged', true, hook)
    const subject = (flagged: boolean) => ({ attributes: { flagged }, id: 'u2', roles: ['viewer'] })
    expect(allowedOf(await engine.authorize({ action: 'read', resource: post, subject: subject(true) }))).toBe(false)
    expect(allowedOf(await engine.authorize({ action: 'read', resource: post, subject: subject(false) }))).toBe(true)
    expect(errors).toEqual([])
  })

  it('with a subject without `scopedRoles` keeps the grants it was handed, so a deny on one applies', async () => {
    const hook = (req: IamRequest.IAccessRequest) => {
      const { attributes, id, roles } = req.subject
      return { ...req, subject: { attributes, id, roles } }
    }
    const { engine, errors } = await build(mode, 'subject.scopedRoles.0.attributes.suspended', true, hook)
    const subject = (suspended: boolean) => ({
      attributes: {},
      id: 'u2',
      roles: ['viewer'],
      scopedRoles: [{ attributes: { suspended }, role: 'viewer', scope: 'org-1' }],
    })
    const request = (suspended: boolean) => ({
      action: 'read',
      resource: post,
      scope: 'org-1',
      subject: subject(suspended),
    })
    expect(allowedOf(await engine.authorize(request(true)))).toBe(false)
    expect(allowedOf(await engine.authorize(request(false)))).toBe(true)
    expect(errors).toEqual([])
  })

  it('that is nothing, or holds no subject, is refused with an error that names the hook', async () => {
    const hooks = [() => undefined, () => null, (req: IamRequest.IAccessRequest) => ({ ...req, subject: undefined })]
    for (const hook of hooks) {
      const { engine, errors } = await build(mode, 'action', 'none', hook as never)
      expect(await engine.can('u1', 'read', post)).toBe(false)
      expect(errors).toMatchObject([{ code: 'IAM_VALIDATION_FAILED', meta: { kind: 'request' } }])
      const issue = (errors[0] as { meta: { issues: string[] } }).meta.issues[0]
      expect(issue).toMatch(/^`beforeEvaluate` returned (no request|a `subject` that is no object)$/)
    }
  })
})

describe.each(MODES)('%s: a hook that sets the roles from elsewhere', (mode) => {
  // A session holds the global roles, and knows nothing of the grant at org-1 that holds the ban.
  const fromSession = (req: IamRequest.IAccessRequest) => {
    const { attributes, id } = req.subject
    return { ...req, subject: { attributes, id, roles: ['viewer'] } }
  }

  it('and leaves out the grant that holds a ban is refused, so the ban is not lifted', async () => {
    const { engine, errors } = await build(mode, 'action', 'none', fromSession)
    expect(await engine.can('u1', 'read', post, undefined, 'org-1')).toBe(false)
    expect(errors).toMatchObject([{ code: 'IAM_VALIDATION_FAILED', meta: { kind: 'request' } }])
    expect(String((errors[0] as { meta: { issues: string[] } }).meta.issues[0])).toContain('"banned"')
    // Where no grant applies there is nothing to take out.
    expect(await engine.can('u1', 'read', post, undefined, 'org-2')).toBe(true)
  })

  it('and drops the grant too is read as written', async () => {
    const hook = (req: IamRequest.IAccessRequest) => {
      const next = fromSession(req)
      return { ...next, subject: { ...next.subject, scopedRoles: [] } }
    }
    const { engine, errors } = await build(mode, 'action', 'none', hook)
    expect(await engine.can('u1', 'read', post, undefined, 'org-1')).toBe(true)
    expect(errors).toEqual([])
  })

  it('and keeps the roles it was handed keeps the ban', async () => {
    const { engine, errors } = await build(mode, 'action', 'none', (req) => ({ ...req }))
    expect(await engine.can('u1', 'read', post, undefined, 'org-1')).toBe(false)
    expect(errors).toEqual([])
  })
})
