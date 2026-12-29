/**
 * `validateRoles` takes untrusted roles (adapter rows, config, form bodies): malformed entries come back as
 * `INVALID_TYPE` issues, never a `TypeError`, and a string `inherits` is not walked per character.
 */
import { describe, expect, it } from 'vitest'
import { type IamError, metaOf } from '../../errors'
import { assertReadableRows } from '../../evaluate/evaluate.libs'
import type { AccessControl } from '../../types'
import { validateRole, validateRoles } from '../validate'

/** Malformed inputs, cast at the boundary the function guards. */
const MALFORMED: readonly (readonly [string, unknown])[] = [
  ['null', null],
  ['undefined', undefined],
  ['a string', 'admin'],
  ['a number', 42],
  ['an array', []],
  ['no id', { permissions: [] }],
  ['a non-string id', { id: 7, permissions: [] }],
  ['an empty id', { id: '', permissions: [] }],
  ['no permissions', { id: 'r1' }],
  ['a non-array permissions', { id: 'r1', permissions: 'all' }],
  ['a string inherits', { id: 'r1', inherits: 'admin', permissions: [] }],
  ['a parent that is not a string', { id: 'r1', inherits: [7], permissions: [] }],
  ['a hole among the parents', { id: 'r1', inherits: new Array(1), permissions: [] }],
  ['text for a permission', { id: 'r1', permissions: ['read'] }],
  ['null for a permission', { id: 'r1', permissions: [null] }],
  ['a hole among the permissions', { id: 'r1', permissions: new Array(1) }],
  ['a list for an action', { id: 'r1', permissions: [{ action: ['read'], resource: 'post' }] }],
  ['no resource', { id: 'r1', permissions: [{ action: 'read' }] }],
]

const GOOD: AccessControl.IRole = { id: 'reader', inherits: [], name: 'Reader', permissions: [] }

describe('validateRoles on input it does not trust', () => {
  it('CONTROL: a well-formed role validates, so the assertions below are about the malformed ones', () => {
    const result = validateRoles([GOOD])
    expect({ errors: result.issues.filter((i) => i.type === 'error'), valid: result.valid }).toEqual({
      errors: [],
      valid: true,
    })
  })

  for (const [label, role] of MALFORMED) {
    it(`reports ${label} as an issue instead of throwing`, () => {
      // The cast is the point: this is the untrusted value the signature exists to accept.
      const roles = [role] as unknown as readonly AccessControl.IRole[]
      for (const declared of [undefined, { actions: ['read'], resources: ['post'] }]) {
        const result = validateRoles(roles, declared)
        expect({
          code: result.issues[0]?.code,
          errorCount: result.issues.filter((i) => i.type === 'error').length,
          valid: result.valid,
        }).toEqual({ code: 'INVALID_TYPE', errorCount: 1, valid: false })
      }
    })
  }

  // A row that the engine cannot read is one that denies everybody, so none may pass here. An empty id it can read.
  it('names each row the engine refuses, with the same words', () => {
    for (const [label, role] of MALFORMED) {
      const roles = [role] as unknown as readonly AccessControl.IRole[]
      let refused: string | undefined
      try {
        assertReadableRows([], roles)
      } catch (err) {
        refused = metaOf(err as IamError<'IAM_POLICY_COMPILE_FAILED'>, 'IAM_POLICY_COMPILE_FAILED')?.detail
      }
      const message = validateRoles(roles).issues[0]?.message ?? ''
      const words = message.replace('Role at index 0', '')
      if (label === 'an empty id') expect({ refused, words }).toEqual({ refused: undefined, words: ': `id` is empty' })
      else expect(refused?.replace(/^role ("r1"|at index 0)/, '')).toBe(words)
    }
  })

  // A scope that is no text is a role the engine cannot read, so it is named as one.
  it('names a scope that no text can be made of, instead of throwing over its own message', () => {
    const scope = JSON.parse('{ "toString": 1 }')
    const row = { id: 'r1', permissions: [{ action: 'read', resource: 'post', scope }], scope }
    const { issues } = validateRoles([row] as unknown as readonly AccessControl.IRole[], { scopes: ['org-1'] })
    expect(issues).toEqual([
      expect.objectContaining({
        code: 'INVALID_TYPE',
        message: 'Role at index 0: `scope` is not a string',
        roleId: 'r1',
      }),
    ])
  })

  it('reads `inherits: null` as none, as the engine and `validateRole` do', () => {
    const row = { id: 'r1', inherits: null, name: 'R1', permissions: [{ action: 'read', resource: 'post' }] }
    expect(validateRoles([row] as unknown as readonly AccessControl.IRole[])).toEqual({ issues: [], valid: true })
    expect(validateRole(row).valid).toBe(true)
  })

  it('a malformed entry does not stop the good roles beside it from being checked', () => {
    const roles = [
      null,
      GOOD,
      { id: 'reader', inherits: [], name: 'Dup', permissions: [] },
    ] as unknown as readonly AccessControl.IRole[]
    const result = validateRoles(roles)

    // Both errors: the malformed row is skipped, not allowed to hide the rows after it.
    expect(
      result.issues
        .filter((i) => i.type === 'error')
        .map((i) => i.code)
        .sort(),
    ).toEqual(['DUPLICATE_ROLE_ID', 'INVALID_TYPE'])
  })

  it('a string inherits is not walked character by character', () => {
    const roles = [{ id: 'r1', inherits: 'admin', permissions: [] }] as unknown as readonly AccessControl.IRole[]
    const result = validateRoles(roles)

    // Guards against five DANGLING_INHERIT issues for 'a','d','m','i','n'.
    expect(result.issues.filter((i) => i.code === 'DANGLING_INHERIT')).toEqual([])
  })
})

// `roles.entries()` threw a bare TypeError on anything that is not an array, though the validators never throw.
describe('validateRoles() given something that is not a list', () => {
  it.each([
    ['text', 'admin'],
    ['null', null],
    ['nothing', undefined],
    ['a number', 5],
    ['an object', { roles: [] }],
  ])('%s', (_, roles) => {
    expect(validateRoles(roles as never)).toEqual({
      issues: [expect.objectContaining({ code: 'INVALID_TYPE', path: '', type: 'error' })],
      valid: false,
    })
  })
})
