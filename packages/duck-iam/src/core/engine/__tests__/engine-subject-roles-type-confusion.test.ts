import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { type IamError, metaOf } from '../../errors'
import type { AccessControl, IamRequest } from '../../types'
import { IamEngine } from '../engine'

describe('Engine subject.roles type-confusion defense', () => {
  it('refuses to substring-match string-typed subject.roles against policy.targets.roles', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>({
      policies: [
        {
          id: 'p1',
          name: 'admin-only',
          algorithm: 'allow-overrides',
          targets: { roles: ['admin'] },
          rules: [
            {
              id: 'r1',
              effect: 'allow',
              priority: 0,
              actions: ['*'],
              resources: ['*'],
              conditions: { all: [] },
            },
          ],
        },
      ],
    })
    const engine = new IamEngine<string, string, string, string, 'production'>({
      adapter,
      mode: 'production',
      defaultEffect: 'deny',
    })
    const subjectWithStringRoles = {
      id: 'u1',
      roles: 'admin-extra' as unknown as string[],
      attributes: {},
    }
    const allowed = await engine.authorize({
      subject: subjectWithStringRoles,
      action: 'read',
      resource: { type: 'post', attributes: {} },
    })
    expect(allowed).toBe(false)
  })

  it('refuses to substring-match via the RBAC-generated contains condition', async () => {
    const adapter = new IamMemoryAdapter({
      roles: [
        {
          id: 'admin',
          name: 'admin',
          permissions: [{ action: '*', resource: '*' }],
          inherits: [],
        },
      ],
    })
    const engine = new IamEngine<string, string, string, string, 'production'>({
      adapter,
      mode: 'production',
      defaultEffect: 'deny',
    })
    const subjectWithStringRoles = {
      id: 'u1',
      roles: 'admin-extra' as unknown as string[],
      attributes: {},
    }
    const allowed = await engine.authorize({
      subject: subjectWithStringRoles,
      action: 'read',
      resource: { type: 'post', attributes: {} },
    })
    expect(allowed).toBe(false)
  })

  it('non-array subject.roles ({}, null) denies and does not crash', async () => {
    const adapter = new IamMemoryAdapter()
    const engine = new IamEngine<string, string, string, string, 'production'>({
      adapter,
      mode: 'production',
      defaultEffect: 'deny',
    })
    const subjectNull = {
      id: 'u1',
      roles: null as unknown as string[],
      attributes: {},
    }
    await expect(
      engine.authorize({ subject: subjectNull, action: 'read', resource: { type: 'post', attributes: {} } }),
    ).resolves.toBe(false)
    const subjectObj = {
      id: 'u1',
      roles: { 0: 'admin' } as unknown as string[],
      attributes: {},
    }
    await expect(
      engine.authorize({ subject: subjectObj, action: 'read', resource: { type: 'post', attributes: {} } }),
    ).resolves.toBe(false)
  })

  it('counts roles that were left out as none, and replaces nothing but them', async () => {
    const seen: IamRequest.IAccessRequest[] = []
    const engine = new IamEngine<string, string, string, string, 'production'>({
      adapter: new IamMemoryAdapter(),
      hooks: {
        beforeEvaluate: (req) => {
          seen.push(req)
          return req
        },
      },
    })
    const request = {
      action: 'read',
      resource: { type: 'post', id: 'p1', attributes: { ownerId: 'u1' } },
      scope: 'org-1',
      subject: { id: 'u1', roles: undefined as unknown as string[], attributes: { team: 'a' } },
    }
    await engine.authorize(request)
    // `grants` is the engine's: the grants held at the scope, none here.
    expect(seen).toEqual([{ ...request, subject: { ...request.subject, grants: [], roles: [] } }])
  })

  it('legitimate array-typed roles still match policies correctly (no regression)', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>({
      policies: [
        {
          id: 'p1',
          name: 'admin-only',
          algorithm: 'allow-overrides',
          targets: { roles: ['admin'] },
          rules: [
            {
              id: 'r1',
              effect: 'allow',
              priority: 0,
              actions: ['*'],
              resources: ['*'],
              conditions: { all: [] },
            },
          ],
        },
      ],
    })
    const engine = new IamEngine<string, string, string, string, 'production'>({
      adapter,
      mode: 'production',
      defaultEffect: 'deny',
    })
    expect(
      await engine.authorize({
        subject: { id: 'u1', roles: ['admin'], attributes: {} },
        action: 'read',
        resource: { type: 'post', attributes: {} },
      }),
    ).toBe(true)
  })

  it('development mode also refuses substring-match (returns deny decision)', async () => {
    const adapter = new IamMemoryAdapter<string, string, string, string>({
      policies: [
        {
          id: 'p1',
          name: 'admin-only',
          algorithm: 'allow-overrides',
          targets: { roles: ['admin'] },
          rules: [
            {
              id: 'r1',
              effect: 'allow',
              priority: 0,
              actions: ['*'],
              resources: ['*'],
              conditions: { all: [] },
            },
          ],
        },
      ],
    })
    const engine = new IamEngine<string, string, string, string, 'development'>({
      adapter,
      mode: 'development',
      defaultEffect: 'deny',
    })
    const decision = await engine.authorize({
      subject: { id: 'u1', roles: 'admin-extra' as unknown as string[], attributes: {} },
      action: 'read',
      resource: { type: 'post', attributes: {} },
    })
    // The policy must NOT have applied via substring match.
    expect(decision.allowed).toBe(false)
  })
})

// Walked like a list, the text `a-team` holds a role `a`. Compared as text, it starts with `a`.
it.each(['production', 'development'] as const)(
  'text is never walked or compared as the roles (mode: %s)',
  async (mode) => {
    const engine = new IamEngine<string, string, string, string, AccessControl.Mode>({
      adapter: new IamMemoryAdapter({
        policies: [
          {
            algorithm: 'deny-overrides',
            id: 'p1',
            name: 'p1',
            rules: [
              {
                actions: ['edit'],
                conditions: { all: [{ field: 'subject.roles', operator: 'starts_with', value: 'a' }] },
                effect: 'allow',
                id: 'r1',
                priority: 0,
                resources: ['post'],
              },
            ],
          },
        ],
        roles: [{ id: 'a', name: 'A', permissions: [{ action: 'read', resource: 'post' }] }],
      }),
      mode,
    })
    const allowed = async (action: string, roles: unknown): Promise<boolean> => {
      const answer: boolean | AccessControl.IDecision = await engine.authorize({
        action,
        resource: { attributes: {}, type: 'post' },
        subject: { attributes: {}, id: 'u1', roles: roles as string[] },
      })
      return typeof answer === 'boolean' ? answer : answer.allowed
    }
    expect(await allowed('read', 'a-team')).toBe(false)
    expect(await allowed('edit', 'a-team')).toBe(false)
    // Control: the role itself grants the read.
    expect(await allowed('read', ['a'])).toBe(true)
  },
)

describe('a beforeEvaluate hook that loses the role list', () => {
  const policy = (
    id: string,
    effect: AccessControl.Effect,
    action: string,
    roles?: string[],
  ): AccessControl.IPolicy => ({
    algorithm: 'deny-overrides',
    id,
    name: id,
    rules: [{ actions: [action], conditions: { all: [] }, effect, id, priority: 0, resources: ['post'] }],
    ...(roles && { targets: { roles } }),
  })

  const engineWith = <TMode extends 'development' | 'production'>(
    mode: TMode,
    policyCombine: AccessControl.PolicyCombine,
    denied: string,
    roles: unknown,
  ): IamEngine<string, string, string, string, TMode> =>
    new IamEngine<string, string, string, string, TMode>({
      adapter: new IamMemoryAdapter({
        assignments: { u1: ['banned'] },
        policies: [policy('guard', 'deny', denied, ['banned']), policy('open', 'allow', 'read')],
        roles: [{ id: 'banned', name: 'Banned', permissions: [] }],
      }),
      hooks: { beforeEvaluate: (r) => ({ ...r, subject: { ...r.subject, roles: roles as string[] } }) },
      mode,
      policyCombine,
    })
  const LOST = [undefined, null, 'banned', { 0: 'banned' }, 7]

  // Reading it as "no roles" would skip the deny that targets `banned`, and everyone else may read.
  it.each([
    ['development', 'and', 'read'],
    ['development', 'and', '*'],
    ['development', 'first-applicable', 'read'],
    ['production', 'and', 'read'],
    ['production', 'and', '*'],
  ] as const)('is denied, not read as holding no roles (mode: %s, %s, deny on %s)', async (mode, combine, denied) => {
    const canRead = async (roles: unknown): Promise<[boolean, boolean]> => {
      const engine = engineWith(mode, combine, denied, roles)
      const batch: Record<string, boolean> = await engine.permissions('u1', [{ action: 'read', resource: 'post' }])
      return [await engine.can('u1', 'read', { attributes: {}, type: 'post' }), batch['read:post']!]
    }

    for (const lost of LOST) expect(await canRead(lost)).toEqual([false, false])
    // Controls: the same store answers a real list, empty or not.
    expect(await canRead(['banned'])).toEqual([false, false])
    expect(await canRead([])).toEqual([true, true])
  })

  it('makes explain() throw, where a trace would show an answer no check gives', async () => {
    const explain = (roles: unknown): Promise<unknown> =>
      engineWith('development', 'and', 'read', roles).explain('u1', 'read', { attributes: {}, type: 'post' })

    for (const lost of LOST) {
      const err = await explain(lost).then(
        () => undefined,
        (e: unknown) => e as IamError<'IAM_VALIDATION_FAILED'>,
      )
      expect(err?.code).toBe('IAM_VALIDATION_FAILED')
      expect(err && metaOf(err, 'IAM_VALIDATION_FAILED')).toEqual({
        issues: ['`beforeEvaluate` returned a `subject.roles` that is not an array'],
        kind: 'request',
      })
    }
    await expect(explain([])).resolves.toMatchObject({ decision: { allowed: true } })
  })
})
