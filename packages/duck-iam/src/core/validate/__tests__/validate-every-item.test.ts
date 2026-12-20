import { describe, expect, it } from 'vitest'
import { MAX_INHERITANCE_DEPTH } from '../../rbac'
import type { AccessControl } from '../../types'
import { validatePolicy, validateRole, validateRoles } from '../validate'
import type { IamValidate } from '../validate.types'

// With one role, rule or entry in a list, a validator that stops after the first item, or skips it, still looks right.
// So each problem here stands at every place of a list whose other items are fine.

const DECLARED = {
  actions: ['read', 'write', 'list'],
  resources: ['post', 'page', 'file'],
  roles: ['editor', 'viewer', 'owner'],
  scopes: ['org-1', 'org-2', 'org-3'],
}

/** Three items: `odd` at place `at`, and a good one at each of the others. */
const among = <T>(at: number, odd: T, good: (place: number) => T): T[] =>
  [0, 1, 2].map((place) => (place === at ? odd : good(place)))

const role = (id: string, over: Partial<AccessControl.IRole> = {}): AccessControl.IRole => ({
  id,
  name: id,
  permissions: [{ action: 'read', resource: 'post' }],
  ...over,
})

const rule = (id: string, over: Partial<AccessControl.IRule> = {}): AccessControl.IRule => ({
  actions: ['read'],
  conditions: { all: [] },
  effect: 'allow',
  id,
  priority: 1,
  resources: ['post'],
  ...over,
})

const policy = (over: object) => ({ algorithm: 'deny-overrides', id: 'p', name: 'p', rules: [rule('r')], ...over })

/** Each issue as its code and what it points at. */
const issues = (result: IamValidate.IResult) =>
  result.issues.map(({ code, path, roleId }) => `${code} ${path ?? roleId}`)

describe.each([0, 1, 2])('the odd one at place %i', (at) => {
  describe('in a catalog of roles', () => {
    const others = (place: number) => `good${place}`
    /** The role `bad` at place `at`, and what `validateRoles` says about the catalog. */
    const check = (over: Partial<AccessControl.IRole>, more: AccessControl.IRole[] = []) =>
      validateRoles([...among(at, role('bad', over), (place) => role(others(place))), ...more], DECLARED)

    it('a parent that is not text', () => {
      const result = check({ inherits: among<unknown>(at, 7, others) as string[] })
      expect(issues(result)).toEqual(['INVALID_TYPE bad'])
      expect(result.issues[0]?.message).toContain(`Role at index ${at}`)
    })

    it('an id used twice', () => {
      expect(issues(validateRoles(among(at, role('single'), () => role('twin'))))).toEqual(['DUPLICATE_ROLE_ID twin'])
    })

    it('a parent that does not exist', () => {
      expect(issues(check({ inherits: among(at, 'ghost', others) }))).toEqual(['DANGLING_INHERIT bad'])
    })

    it('a parent that leads back', () => {
      const back = role('back', { inherits: ['bad'] })
      const circle = ['CIRCULAR_INHERIT bad', 'CIRCULAR_INHERIT back']
      expect(issues(check({ inherits: among(at, 'back', others) }, [back]))).toEqual(circle)
      expect(issues(check({ inherits: ['ghost', 'back'] }, [back]))).toEqual(['DANGLING_INHERIT bad', ...circle])
    })

    it('a parent at the top of a chain that is as deep as allowed', () => {
      const chain = Array.from({ length: MAX_INHERITANCE_DEPTH + 1 }, (_, i) =>
        role(`chain${i}`, i < MAX_INHERITANCE_DEPTH ? { inherits: [`chain${i + 1}`] } : {}),
      )
      expect(issues(check({}, chain))).toEqual([])
      expect(issues(check({ inherits: among(at, 'chain0', others) }, chain))).toEqual(['INHERITANCE_TOO_DEEP bad'])
    })

    it('a role that grants nothing', () => {
      expect(issues(check({ permissions: [] }))).toEqual(['EMPTY_ROLE bad'])
    })

    it.each([
      [{ action: 'fly', resource: 'post' }, 'actions: "read", "write", "list"'],
      [{ action: 'read', resource: 'moon' }, 'resources: "post", "page", "file"'],
      [{ action: 'read', resource: 'post', scope: 'org-9' }, 'scopes: "org-1", "org-2", "org-3"'],
    ])('a grant the config never declared: %j', (grant, declared) => {
      // Between them the good grants use every declared name.
      const good = (n: number) => ({
        action: DECLARED.actions[n] ?? '',
        resource: DECLARED.resources[n] ?? '',
        scope: DECLARED.scopes[n] ?? '',
      })
      const result = check({ permissions: among<AccessControl.IPermission>(at, grant, good) })
      expect(issues(result)).toEqual([`UNREACHABLE_TARGET permissions[${at}]`])
      expect(result.issues[0]?.message).toContain(`Declared ${declared}.`)
    })
  })

  describe('in one role', () => {
    it('a permission that is not an object, among others that are wrong in another way', () => {
      const permissions = among<unknown>(at, null, () => ({ action: '', resource: 'post' }))
      const result = validateRole({ id: 'r', name: 'r', permissions })
      expect(issues(result)).toEqual(
        among(at, `INVALID_TYPE permissions[${at}]`, (place) => `MISSING_FIELD permissions[${place}].action`),
      )
    })

    it('a parent that is not text', () => {
      const result = validateRole(role('r', { inherits: among<unknown>(at, 7, () => 'good') as string[] }))
      expect(issues(result)).toEqual([`INVALID_TYPE inherits[${at}]`])
    })

    it('a control character', () => {
      expect(issues(validateRole(role(among(at, '\n', () => 'x').join(''))))).toEqual(['INVALID_TYPE id'])
    })

    it('an error among warnings, which still makes the role invalid', () => {
      const warning = { field: 'action', operator: 'eq', value: '$nowhere.id' } as const
      const conditions = (all: object[]) => ({ all }) as unknown as AccessControl.IConditionGroup
      const check = (all: object[]) =>
        validateRole(role('r', { permissions: [{ action: 'read', conditions: conditions(all), resource: 'post' }] }))
      expect(check([warning, warning, warning])).toMatchObject({ issues: { length: 3 }, valid: true })
      expect(check(among<object>(at, { ...warning, operator: 'nope' }, () => warning)).valid).toBe(false)
    })
  })

  describe('in a policy', () => {
    it('a rule that is not an object, among others that share an id', () => {
      const result = validatePolicy(policy({ rules: among<unknown>(at, null, () => rule('twin')) }))
      expect(issues(result)).toEqual([`INVALID_RULE rules[${at}]`, 'DUPLICATE_RULE_ID rules'])
    })

    it('the one rule that covers the target', () => {
      const targets = { actions: ['read'], resources: ['post'] }
      const check = (covering: AccessControl.IRule) =>
        issues(
          validatePolicy(policy({ rules: among(at, covering, (n) => rule(`r${n}`, { actions: ['write'] })), targets })),
        )
      const other = (n: number) => `other${n}`
      expect(check(rule('c'))).toEqual([])
      expect(check(rule('c', { actions: among(at, '*', other), resources: among(at, 'post', other) }))).toEqual([])
      expect(check(rule('c', { actions: among(at, 'read', other), resources: among(at, '*', other) }))).toEqual([])
      expect(check(rule('c', { effect: 'deny' }))).toEqual(['UNREACHABLE_TARGET targets'])
    })

    it('a name the config never declared', () => {
      const check = (over: object) => validatePolicy(policy(over), DECLARED)
      const actions = among(at, 'fly', (n) => DECLARED.actions[n] ?? '')
      const resources = among(at, 'moon', (n) => DECLARED.resources[n] ?? '')
      const roles = among(at, 'stranger', (n) => DECLARED.roles[n] ?? '')

      const inRules = check({ rules: [null, ...among(at, rule('bad', { actions, resources }), (n) => rule(`r${n}`))] })
      expect(issues(inRules)).toEqual([
        'INVALID_RULE rules[0]',
        `UNREACHABLE_TARGET rules[${at + 1}].actions[${at}]`,
        `UNREACHABLE_TARGET rules[${at + 1}].resources[${at}]`,
      ])
      expect(inRules.issues[1]?.message).toContain('Declared actions: "read", "write", "list".')

      const inRoles = check({ targets: { roles } })
      expect(issues(inRoles)).toEqual([`UNREACHABLE_TARGET targets.roles[${at}]`])
      expect(inRoles.issues[0]?.message).toContain('Declared roles: "editor", "viewer", "owner".')
    })

    it('a value that is too long', () => {
      const value = among(at, 'x'.repeat(10_000), () => 'x')
      const conditions = { all: [{ field: 'action', operator: 'in', value }] } as AccessControl.IConditionGroup
      const path = `rules[0].conditions.all[0].value[${at}]`
      expect(issues(validatePolicy(policy({ rules: [rule('r', { conditions })] })))).toEqual([`LIMIT_EXCEEDED ${path}`])
    })
  })
})
