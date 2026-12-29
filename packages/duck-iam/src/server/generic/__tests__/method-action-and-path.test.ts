import { describe, expect, it } from 'vitest'
import { hasIamErrorCode } from '../../../core/errors'
import {
  IAM_UNKNOWN_ACTION,
  IAM_UNKNOWN_RESOURCE,
  iamActionForMethod,
  iamDefaultResource,
  iamNormalizePathname,
  iamResourceIdOf,
} from '../index'

describe('iamActionForMethod', () => {
  it('maps the standard methods', () => {
    expect(iamActionForMethod('GET')).toBe('read')
    expect(iamActionForMethod('POST')).toBe('create')
    expect(iamActionForMethod('PUT')).toBe('update')
    expect(iamActionForMethod('PATCH')).toBe('update')
    expect(iamActionForMethod('DELETE')).toBe('delete')
  })

  it('is case-insensitive, so a lowercase DELETE is not authorized as a read', () => {
    expect(iamActionForMethod('delete')).toBe('delete')
    expect(iamActionForMethod('Post')).toBe('create')
  })

  it('an unmapped method gets a sentinel action, not read', () => {
    expect(iamActionForMethod('PURGE')).toBe(IAM_UNKNOWN_ACTION)
    expect(iamActionForMethod('')).toBe(IAM_UNKNOWN_ACTION)
    expect(iamActionForMethod(undefined)).toBe(IAM_UNKNOWN_ACTION)
  })
})

describe('iamNormalizePathname', () => {
  it.each([
    ['/admin', '/admin'],
    ['//admin', '/admin'],
    ['///admin', '/admin'],
    ['/%61dmin', '/admin'],
    ['/%2E%2E/admin', '/admin'],
    ['/./admin', '/admin'],
    ['/a/../admin', '/admin'],
    ['/admin/', '/admin/'],
    ['/', '/'],
  ])('normalizes %s to %s', (input, expected) => {
    expect(iamNormalizePathname(input)).toBe(expected)
  })

  it('keeps the raw path when the escape is malformed', () => {
    expect(iamNormalizePathname('/%zz')).toBe('/%zz')
  })

  it('cannot escape above the root', () => {
    expect(iamNormalizePathname('/../../etc/passwd')).toBe('/etc/passwd')
  })

  it('every encoded variant of /admin matches a /admin prefix rule', () => {
    for (const variant of ['//admin', '/%61dmin', '/./admin', '/x/../admin']) {
      expect(iamNormalizePathname(variant).startsWith('/admin')).toBe(true)
    }
  })
})

describe('iamDefaultResource', () => {
  it('reads type and id from a plain path', () => {
    expect(iamDefaultResource('/posts/42')).toEqual({ attributes: {}, id: '42', type: 'posts' })
  })

  it('an empty path is the root resource', () => {
    expect(iamDefaultResource('/').type).toBe('root')
  })

  // SECURITY: read as `/`, a request with no path was the type `root`, the home page's.
  it('a request with no path is refused, not read as the root', () => {
    expect(iamDefaultResource(undefined).type).toBe(IAM_UNKNOWN_RESOURCE)
  })

  it('a traversal is refused rather than resolved', () => {
    // SECURITY: routers disagree on how to resolve a traversal, so no resolution is right everywhere and it names no
    // resource.
    expect(iamDefaultResource('/posts/../admin/secret').type).toBe(IAM_UNKNOWN_RESOURCE)
    expect(iamDefaultResource('/posts/%2e%2e/admin/secret').type).toBe(IAM_UNKNOWN_RESOURCE)
    // The sentinel matches no policy target, so refusing is denying.
    expect(iamDefaultResource('/posts/../admin/secret').id).toBeUndefined()
  })

  it('a double-encoded segment falls back to the unmatched sentinel', () => {
    expect(iamDefaultResource('/posts/%252e%252e/admin').type).toBe(IAM_UNKNOWN_RESOURCE)
  })
})

// A `getResourceId` of your own skips the checks the guards make on their own id, unless it reads it through this.
describe('iamResourceIdOf', () => {
  const codeOf = (id: string | string[]): string | undefined => {
    try {
      iamResourceIdOf(id)
    } catch (err) {
      return hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') ? 'IAM_VALIDATION_FAILED' : String(err)
    }
    return undefined
  }

  it('joins the list a catch-all route gives with a slash, and passes text and nothing through', () => {
    expect(iamResourceIdOf(['2026', 'plan.txt'])).toBe('2026/plan.txt')
    expect(iamResourceIdOf('42')).toBe('42')
    expect(iamResourceIdOf(undefined)).toBeUndefined()
  })

  it.each(['secret/', '/secret', 'x/../secret', './secret', '..', 'a\\secret'])(
    'refuses %s, which names a file in more than one way',
    (id) => {
      expect(codeOf(id)).toBe('IAM_VALIDATION_FAILED')
    },
  )

  it('refuses such a path in a list too', () => {
    expect(codeOf(['x', '..', 'secret'])).toBe('IAM_VALIDATION_FAILED')
  })
})
