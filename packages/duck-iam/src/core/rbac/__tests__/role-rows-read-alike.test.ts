// The compiled table reads a role as it is stored; the interpreter gets it as a policy made of conditions. Both must
// read the same thing, also in a row the types refuse, which an adapter that does not validate can still return.
import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../engine/engine'
import { type IamError, metaOf } from '../../errors'
import { MAX_REQUEST_TEXT_LENGTH } from '../../evaluate/evaluate.libs'
import type { AccessControl } from '../../types'

const post = { attributes: {}, type: 'post' }

const isU1: AccessControl.IConditionGroup = { all: [{ field: 'subject.id', operator: 'eq', value: 'u1' }] }

/** Grants the table holds in three different places. */
const PERMISSIONS: ReadonlyArray<readonly [string, AccessControl.IPermission]> = [
  ['a plain grant', { action: 'read', resource: 'post' }],
  ['a grant with a condition', { action: 'read', conditions: isU1, resource: 'post' }],
  ['a wildcard grant', { action: '*', resource: '*' }],
]

/** The verdict in both modes and from `explain()`, for `u1`, who holds `role` alone and belongs to `acme`. */
async function verdicts(
  role: { id: string; inherits?: null; scope?: string | null },
  permission: AccessControl.IPermission | readonly AccessControl.IPermission[],
  scopeMode: 'flat' | 'hierarchical',
  requestScope?: string,
): Promise<{ development: boolean; explained: boolean; production: boolean }> {
  const options = {
    adapter: new IamMemoryAdapter({
      assignments: { u1: [role.id] },
      attributes: { u1: { org: 'acme' } },
      roles: [{ name: role.id, permissions: [permission].flat(), ...role } as AccessControl.IRole],
    }),
    scopeMode,
  }
  const development = new IamEngine({ ...options, mode: 'development' })
  const production = new IamEngine({ ...options, mode: 'production' })
  return {
    development: (await development.check('u1', 'read', post, undefined, requestScope)).allowed,
    explained: (await development.explain('u1', 'read', post, undefined, requestScope)).decision.allowed,
    production: await production.can('u1', 'read', post, undefined, requestScope),
  }
}

const everywhere = (allowed: boolean) => ({ development: allowed, explained: allowed, production: allowed })

// In a condition, a value that starts with `$` is looked up in the request. A role's id and scope are not conditions.
describe.each(PERMISSIONS)('%s', (_name, permission) => {
  it('counts for a role whose `inherits` is `null`', async () => {
    expect(await verdicts({ id: 'r', inherits: null }, permission, 'flat')).toEqual(everywhere(true))
  })

  it('reaches the person who holds a role whose id starts with `$`', async () => {
    expect(await verdicts({ id: '$admin' }, permission, 'flat')).toEqual(everywhere(true))
  })

  describe.each(['flat', 'hierarchical'] as const)('scopeMode: %s', (scopeMode) => {
    const ORG = '$subject.attributes.org'

    it('a scope that starts with `$` is not looked up in the request', async () => {
      expect(await verdicts({ id: 'r', scope: ORG }, permission, scopeMode, 'acme')).toEqual(everywhere(false))
      expect(await verdicts({ id: 'r', scope: ORG }, permission, scopeMode)).toEqual(everywhere(false))
      expect(await verdicts({ id: 'r', scope: ORG }, permission, scopeMode, ORG)).toEqual(everywhere(true))
    })

    it('a scope that starts with `$` covers what is below it only when hierarchical', async () => {
      const below = everywhere(scopeMode === 'hierarchical')
      expect(await verdicts({ id: 'r', scope: ORG }, permission, scopeMode, `${ORG}.team`)).toEqual(below)
      expect(await verdicts({ id: 'r', scope: ORG }, permission, scopeMode, `${ORG}-2`)).toEqual(everywhere(false))
      expect(await verdicts({ id: 'r', scope: ORG }, permission, scopeMode, `x${ORG}.team`)).toEqual(everywhere(false))
    })

    // A pattern stops at 128 characters. The table compares the scope at any length a request may hold.
    it('a scope that starts with `$` covers what is below it at any length, only when hierarchical', async () => {
      const below = everywhere(scopeMode === 'hierarchical')
      const longest = `$org.${'x'.repeat(MAX_REQUEST_TEXT_LENGTH - 5)}`
      expect(await verdicts({ id: 'r', scope: '$org' }, permission, scopeMode, longest)).toEqual(below)
      await expect(verdicts({ id: 'r', scope: '$org' }, permission, scopeMode, `${longest}x`)).rejects.toThrow(
        'IAM_VALIDATION_FAILED',
      )
      const long = `$${'o'.repeat(87)}`
      expect(await verdicts({ id: 'r', scope: long }, permission, scopeMode, `${long}.team`)).toEqual(below)
      expect(await verdicts({ id: 'r', scope: long }, permission, scopeMode, `${long}-2.team`)).toEqual(
        everywhere(false),
      )
      expect(await verdicts({ id: 'r', scope: long }, permission, scopeMode, long)).toEqual(everywhere(true))
    })

    // What a nullable column reads back as, when an adapter passes the row on as it is.
    it('a scope of `null` is no scope', async () => {
      expect(await verdicts({ id: 'r', scope: null }, permission, scopeMode, 'org-1')).toEqual(everywhere(true))
      expect(await verdicts({ id: 'r', scope: null }, permission, scopeMode)).toEqual(everywhere(true))
    })
  })
})

describe('one condition where a permission needs a group of them', () => {
  const idIs = (value: string) => ({ field: 'subject.id', operator: 'eq', value })

  describe.each([
    ['a literal grant', { action: 'read', resource: 'post' }],
    ['a wildcard grant', { action: '*', resource: '*' }],
  ])('%s', (_name, target) => {
    it.each([
      ['holds', idIs('u1'), true],
      ['does not hold', idIs('u2'), false],
    ])('is that condition: %s', async (_label, conditions, expected) => {
      const permission = { ...target, conditions } as unknown as AccessControl.IPermission
      expect(await verdicts({ id: 'r' }, permission, 'flat')).toEqual(everywhere(expected))
    })

    // The validators refuse a condition that carries a group too. Read as a condition it was judged by that alone,
    // and read as a group by its other keys, where an empty `all` is no condition at all.
    it.each([
      ['an empty `all`, beside one that does not hold', { ...idIs('u2'), all: [] }],
      ['an empty `all`, beside one that holds', { ...idIs('u1'), all: [] }],
      ['an empty `any`, beside one that holds', { ...idIs('u1'), any: [] }],
    ])('carrying a group too fails that permission and no other: %s', async (_label, conditions) => {
      const broken = { ...target, conditions } as unknown as AccessControl.IPermission
      expect(await verdicts({ id: 'r' }, broken, 'flat')).toEqual(everywhere(false))
      expect(await verdicts({ id: 'r' }, [broken, target], 'flat')).toEqual(everywhere(true))
    })

    it.each(['"owner"', '7', '{"all":"owner"}', '{"all":["owner"]}', '{"all":[null]}', '{"all":[{"any":[7]}]}'])(
      'anything else, such as %s, fails that permission and no other',
      async (conditions) => {
        const broken: AccessControl.IPermission = { ...target, conditions: JSON.parse(conditions) }
        expect(await verdicts({ id: 'r' }, broken, 'flat')).toEqual(everywhere(false))
        expect(await verdicts({ id: 'r' }, [broken, target], 'flat')).toEqual(everywhere(true))
      },
    )
  })

  it.each(['development', 'production'] as const)(
    'anything else stops neither preload() nor a batch, and the validator still names the role (mode: %s)',
    async (mode) => {
      const broken = { action: 'write', conditions: 'owner', resource: 'post' } as unknown as AccessControl.IPermission
      const roles = [{ id: 'r', name: 'R', permissions: [broken, { action: 'read', resource: 'post' }] }]
      const engine = new IamEngine({ adapter: new IamMemoryAdapter({ assignments: { u1: ['r'] }, roles }), mode })
      await expect(engine.preload()).resolves.toBeUndefined()
      const checks = ['read', 'write'].map((action) => ({ action, resource: 'post' }))
      expect(await engine.permissions('u1', checks)).toEqual({ 'read:post': true, 'write:post': false })

      const err = await engine.preload({ validator: true }).then(
        () => undefined,
        (e: unknown) => e as IamError<'IAM_ENGINE_PRELOAD_VALIDATION_FAILED'>,
      )
      expect(err?.code).toBe('IAM_ENGINE_PRELOAD_VALIDATION_FAILED')
      expect(err && metaOf(err, 'IAM_ENGINE_PRELOAD_VALIDATION_FAILED').problems).toEqual([
        expect.stringContaining('role "r": '),
      ])
    },
  )
})
