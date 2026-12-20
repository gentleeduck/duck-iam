import { describe, expect, it } from 'vitest'
import { tableVerdict } from '../../../test/table-verdict'
import type { AccessControl, IamRequest } from '../../types'
import { evaluate, evaluatePolicyFast } from '../evaluate'
import { indexPolicy } from '../evaluate.libs'

/** An embedded NUL, built rather than written so the file stays greppable. */
const NUL = String.fromCharCode(0)

function rule(
  id: string,
  action: string,
  resource: string,
  effect: AccessControl.Effect = 'allow',
): AccessControl.IRule {
  return { actions: [action], conditions: { all: [] }, effect, id, priority: 1, resources: [resource] }
}

function request(action: string, type: string): IamRequest.IAccessRequest {
  return {
    action,
    environment: {},
    resource: { attributes: {}, type },
    subject: { attributes: {}, id: 'u1', roles: [] },
  }
}

// `readonly rules` is compile-time only; a replaced or appended array must not be served a stale index.
describe('indexPolicy memo tracks the rules array, not the policy object', () => {
  it('rebuilds after the rules array is replaced', () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'p1',
      name: 'p1',
      rules: [rule('r-allow', 'read', 'post')],
    }
    const req = request('read', 'post')
    expect(evaluatePolicyFast(policy, req, 'deny')).toBe(true)

    Object.assign(policy, { rules: [rule('r-deny', 'read', 'post', 'deny')] })

    const slow = evaluate([policy], req, 'deny', 'and').allowed
    expect(evaluatePolicyFast(policy, req, 'deny')).toBe(slow)
    expect(slow).toBe(false)
  })

  it('rebuilds after a rule is appended to the existing array', () => {
    const rules: AccessControl.IRule[] = [rule('r-allow', 'read', 'post')]
    const policy: AccessControl.IPolicy = { algorithm: 'deny-overrides', id: 'p2', name: 'p2', rules }
    const req = request('read', 'post')
    expect(evaluatePolicyFast(policy, req, 'deny')).toBe(true)

    rules.push(rule('r-deny', 'read', 'post', 'deny'))

    expect(evaluatePolicyFast(policy, req, 'deny')).toBe(evaluate([policy], req, 'deny', 'and').allowed)
    expect(evaluatePolicyFast(policy, req, 'deny')).toBe(false)
  })

  // The precomputed map bakes in the algorithm. Asserted on the index, since `evaluatePolicyFast` re-reads the algorithm
  // live for these rules and would mask a stale one.
  it('rebuilds after the combining algorithm changes', () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'allow-overrides',
      id: 'p3',
      name: 'p3',
      rules: [rule('r-allow', 'read', 'post'), rule('r-deny', 'read', 'post', 'deny')],
    }
    const before = indexPolicy(policy)

    Object.assign(policy, { algorithm: 'deny-overrides' })

    expect(indexPolicy(policy)).not.toBe(before)
  })

  // Control: otherwise the tests above would pass on a cache that never hits.
  it('still returns the same index object for an untouched policy', () => {
    const policy: AccessControl.IPolicy = {
      algorithm: 'deny-overrides',
      id: 'p4',
      name: 'p4',
      rules: [rule('r-allow', 'read', 'post')],
    }
    expect(indexPolicy(policy)).toBe(indexPolicy(policy))
  })
})

// A NUL-joined bucket key is not injective (`read<NUL>post` + `x` equals `read` + `post<NUL>x`),
// and a literal hit skips the shape check.
describe('a NUL in an action or resource name cannot forge a bucket hit', () => {
  const colliding: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'p-nul',
    name: 'nul',
    rules: [rule('r-nul', `read${NUL}post`, 'x')],
  }
  const victim = request('read', `post${NUL}x`)

  it('the fast path and the table agree with the interpreter that nothing applies', () => {
    const slow = evaluate([colliding], victim, 'deny', 'and')
    expect(slow.allowed).toBe(false)
    expect(slow.rule).toBeUndefined()
    expect(evaluatePolicyFast(colliding, victim, 'deny')).toBeNull()
    expect(tableVerdict([colliding], victim, 'deny', 'and')).toBe(false)
  })

  it('agrees under allow-overrides too', () => {
    const policy: AccessControl.IPolicy = { ...colliding, algorithm: 'allow-overrides' }
    expect(evaluate([policy], victim, 'deny', 'allow-overrides').allowed).toBe(false)
    expect(evaluatePolicyFast(policy, victim, 'deny')).toBeNull()
    expect(tableVerdict([policy], victim, 'deny', 'allow-overrides')).toBe(false)
  })

  // Control: the rule did not simply fall out of the index.
  it('the rule still matches its own action and resource', () => {
    const own = request(`read${NUL}post`, 'x')
    expect(evaluatePolicyFast(colliding, own, 'deny')).toBe(true)
    expect(tableVerdict([colliding], own, 'deny', 'and')).toBe(true)
    expect(evaluate([colliding], own, 'deny', 'and').allowed).toBe(true)
  })

  it('indexes the pair under nested keys, so no delimiter exists to collide on', () => {
    const idx = indexPolicy(colliding)
    expect(idx.byActionResource.get(`read${NUL}post`)?.get('x')).toHaveLength(1)
    expect(idx.byActionResource.get('read')).toBeUndefined()
  })
})
