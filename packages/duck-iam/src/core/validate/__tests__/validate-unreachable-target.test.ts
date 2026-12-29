import { describe, expect, it } from 'vitest'
import { validatePolicy } from '../validate'

/** A matched target with no matching rule folds `defaultEffect`, which is `deny`. */
const unreachable = (policy: unknown) =>
  validatePolicy(policy).issues.filter((issue) => issue.code === 'UNREACHABLE_TARGET')

const rule = (id: string, effect: 'allow' | 'deny', actions: string[], resources: string[]) => ({
  id,
  effect,
  priority: 10,
  actions,
  resources,
  conditions: { all: [] },
})

describe('validatePolicy() - unreachable targets', () => {
  it('reports when the target names a pair no allow rule covers', () => {
    const issues = unreachable({
      id: 'p',
      name: 'p',
      algorithm: 'deny-overrides',
      targets: { actions: ['create', 'update'], resources: ['post'] },
      rules: [rule('r1', 'allow', ['create'], ['post'])],
    })

    expect(issues).toHaveLength(1)
    expect(issues[0]?.message).toContain('"update" on "post"')
  })

  it('names one dimension as it was targeted, when the target names only that one', () => {
    const pairOf = (targets: { actions?: string[]; resources?: string[] }) =>
      unreachable({
        algorithm: 'deny-overrides',
        id: 'p',
        name: 'p',
        rules: [rule('r1', 'allow', ['create'], ['post'])],
        targets,
      }).map((issue) => issue.message)
    expect(pairOf({ actions: ['create', 'update'] })).toEqual([expect.stringContaining('admits "update" but')])
    expect(pairOf({ resources: ['post', 'vault'] })).toEqual([expect.stringContaining('admits "*" on "vault" but')])
  })

  it('stays quiet when every targeted pair is covered', () => {
    expect(
      unreachable({
        id: 'p',
        name: 'p',
        algorithm: 'deny-overrides',
        targets: { actions: ['create', 'update'], resources: ['post'] },
        rules: [rule('r1', 'allow', ['create', 'update'], ['post'])],
      }),
    ).toEqual([])
  })

  it('treats a wildcard allow as covering everything the target names', () => {
    expect(
      unreachable({
        id: 'p',
        name: 'p',
        algorithm: 'deny-overrides',
        targets: { actions: ['create', 'delete'], resources: ['post', 'comment'] },
        rules: [rule('r1', 'allow', ['*'], ['*'])],
      }),
    ).toEqual([])
  })

  it('leaves a purely restrictive policy alone', () => {
    expect(
      unreachable({
        id: 'immutable-log',
        name: 'immutable-log',
        algorithm: 'deny-overrides',
        targets: { actions: ['update', 'delete'], resources: ['events'] },
        rules: [rule('r1', 'deny', ['update', 'delete'], ['events'])],
      }),
    ).toEqual([])
  })

  it('reports once per uncovered pair, not once per policy', () => {
    const issues = unreachable({
      id: 'p',
      name: 'p',
      algorithm: 'deny-overrides',
      targets: { actions: ['create', 'delete'], resources: ['post', 'comment'] },
      rules: [rule('r1', 'allow', ['create'], ['post'])],
    })

    expect(issues).toHaveLength(3)
  })

  // An error so `PolicyBuilder.build()` throws where the policy is written; a denial looks like the system working.
  it('fails validation, so build() refuses the policy', () => {
    const result = validatePolicy({
      id: 'p',
      name: 'p',
      algorithm: 'deny-overrides',
      targets: { actions: ['create', 'update'], resources: ['post'] },
      rules: [rule('r1', 'allow', ['create'], ['post'])],
    })

    expect(result.valid).toBe(false)
    expect(result.issues.find((i) => i.code === 'UNREACHABLE_TARGET')?.type).toBe('error')
  })

  // An omitted dimension is unconstrained, not a literal `'*'` that demands a wildcard rule.
  it('does not require a wildcard rule when the target names no resources', () => {
    expect(
      unreachable({
        id: 'impersonation-gate',
        name: 'impersonation-gate',
        algorithm: 'deny-overrides',
        targets: { actions: ['impersonate'] },
        rules: [rule('r1', 'allow', ['impersonate'], ['users'])],
      }),
    ).toEqual([])
  })

  it('still reports an uncovered action when the target names no resources', () => {
    const issues = unreachable({
      id: 'p',
      name: 'p',
      algorithm: 'deny-overrides',
      targets: { actions: ['create', 'manageRoles'] },
      rules: [rule('r1', 'allow', ['create'], ['*'])],
    })

    expect(issues).toHaveLength(1)
    expect(issues[0]?.message).toContain('"manageRoles"')
  })

  it('does not require a wildcard rule when the target names no actions', () => {
    expect(
      unreachable({
        id: 'p',
        name: 'p',
        algorithm: 'deny-overrides',
        targets: { resources: ['post'] },
        rules: [rule('r1', 'allow', ['create'], ['post'])],
      }),
    ).toEqual([])
  })

  it('says nothing when the target constrains neither dimension', () => {
    expect(
      unreachable({
        id: 'p',
        name: 'p',
        algorithm: 'deny-overrides',
        targets: { roles: ['admin'] },
        rules: [rule('r1', 'allow', ['create'], ['post'])],
      }),
    ).toEqual([])
  })

  it('says nothing about a policy with no target at all', () => {
    expect(
      unreachable({
        id: 'p',
        name: 'p',
        algorithm: 'deny-overrides',
        rules: [rule('r1', 'allow', ['create'], ['post'])],
      }),
    ).toEqual([])
  })

  it('skips the check and warns once a target exceeds the cartesian budget, instead of one error per pair', () => {
    const actions = Array.from({ length: 50 }, (_, i) => `action${i}`)
    const resources = Array.from({ length: 21 }, (_, i) => `resource${i}`)
    const issues = unreachable({
      id: 'p',
      name: 'p',
      algorithm: 'deny-overrides',
      targets: { actions, resources },
      rules: [rule('r1', 'allow', ['action0'], ['resource0'])],
    })

    expect(issues).toHaveLength(1)
    expect(issues[0]?.type).toBe('warning')
    expect(issues[0]?.message).toContain('1050')
  })
})

// A target covered only by a rule pattern was refused, and one such stored row made the store unreadable.
describe('validatePolicy() reads a rule pattern as the engine matches it', () => {
  it.each([
    ['a resource pattern', { resources: ['posts:comments'] }, rule('r', 'allow', ['read'], ['posts:*'])],
    ['an action pattern', { actions: ['posts:read'] }, rule('r', 'allow', ['posts:*'], ['post'])],
  ])('%s covers what it matches', (_, targets, allow) => {
    expect(unreachable({ algorithm: 'deny-overrides', id: 'p', name: 'p', rules: [allow], targets })).toEqual([])
  })

  it('still reports a pair the pattern does not match', () => {
    const issues = unreachable({
      algorithm: 'deny-overrides',
      id: 'p',
      name: 'p',
      rules: [rule('r', 'allow', ['read'], ['posts:*'])],
      targets: { resources: ['billing:invoice'] },
    })
    expect(issues).toHaveLength(1)
  })
})

describe('the hints of UNREACHABLE_TARGET', () => {
  it('say an allow on a pair no role grants admits everyone', () => {
    const [issue] = unreachable({
      algorithm: 'deny-overrides',
      id: 'p',
      name: 'p',
      rules: [rule('r1', 'allow', ['create'], ['post'])],
      targets: { actions: ['create', 'update'], resources: ['post'] },
    })
    expect(issue?.message).toContain('only if a role grants it')
    expect(issue?.message).toContain('a subject with no roles included')
    expect(issue?.message).not.toContain('Add a rule that allows it')
  })

  it('say the check was skipped, and do not suggest narrowing the target itself', () => {
    const actions = Array.from({ length: 40 }, (_, i) => `a${i}`)
    const resources = Array.from({ length: 40 }, (_, i) => `r${i}`)
    const [issue] = unreachable({
      algorithm: 'deny-overrides',
      id: 'freeze',
      name: 'freeze',
      rules: [rule('r1', 'allow', ['a0'], ['r0'])],
      targets: { actions, resources },
    })
    expect(issue).toMatchObject({ type: 'warning' })
    expect(issue?.message).toContain('the check was skipped')
    expect(issue?.message).toContain('validate a copy')
    expect(issue?.message).not.toContain('Narrow the target')
  })
})
