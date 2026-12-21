import { describe, expect, it } from 'vitest'
import { type IamError, metaOf } from '../../errors'
import { evaluate } from '../../evaluate/evaluate'
import type { AccessControl, IamRequest } from '../../types'
import { resolve } from '../resolve'

// `resolve` reads what an object holds itself, and the getters of its class. `Object.prototype` members never resolve,
// so `exists` asks whether the request carries the attribute.
const INHERITED = [
  'toString',
  'valueOf',
  'hasOwnProperty',
  'isPrototypeOf',
  'propertyIsEnumerable',
  'toLocaleString',
  '__defineGetter__',
  '__lookupGetter__',
]

const bare: IamRequest.IAccessRequest = {
  action: 'read',
  environment: {},
  resource: { attributes: {}, type: 'post' },
  subject: { attributes: {}, id: 'u1', roles: [] },
}

describe('resolve reads own properties only', () => {
  it.each(INHERITED)('does not resolve inherited `%s`', (name) => {
    expect(resolve(bare, `subject.attributes.${name}`)).toBeNull()
  })

  it.each(INHERITED)('does not resolve inherited `%s` on a request root either', (name) => {
    expect(resolve(bare, `environment.${name}`)).toBeNull()
  })

  // Controls: ownership matters, not the name, so an own attribute shadowing a prototype member still resolves.
  it('resolves own attributes', () => {
    const req: IamRequest.IAccessRequest = {
      ...bare,
      subject: { attributes: { status: 'active', tags: ['a', 'b'], toString: 'shadowed' }, id: 'u1', roles: [] },
    }
    expect(resolve(req, 'subject.attributes.status')).toBe('active')
    expect(resolve(req, 'subject.attributes.tags')).toEqual(['a', 'b'])
    expect(resolve(req, 'subject.attributes.toString')).toBe('shadowed')
    expect(resolve(req, 'subject.id')).toBe('u1')
  })

  it('still refuses the pollution segments', () => {
    expect(resolve(bare, 'subject.attributes.__proto__')).toBeNull()
    expect(resolve(bare, 'subject.constructor')).toBeNull()
  })

  it('does not resolve what is put on `Object.prototype`', () => {
    Object.defineProperty(Object.prototype, 'polluted', { configurable: true, value: 'yes' })
    try {
      expect(resolve(bare, 'subject.attributes.polluted')).toBeNull()
    } finally {
      Reflect.deleteProperty(Object.prototype, 'polluted')
    }
  })
})

/** A request whose resource has these attributes. */
const withAttributes = (attributes: object): IamRequest.IAccessRequest => ({
  ...bare,
  resource: { attributes: attributes as Record<string, never>, type: 'post' },
})

// SECURITY: an ORM defines the fields of a row as getters of its class. The app reads them like any other field, so a
// condition that took them for missing skipped every deny that names one.
describe('resolve reads the getters of a class', () => {
  class Row {
    #row = { status: 'locked' }
    get status() {
      return this.#row.status
    }
    get owner() {
      return new Row()
    }
    get nothing() {
      return undefined
    }
    get broken(): string {
      throw new Error('no connection')
    }
    set writeOnly(_value: string) {}
    archive() {}
  }
  class Post extends Row {}

  it.each([
    ['the class itself', new Row()],
    ['a class it extends', new Post()],
  ])('of %s', (_what, row) => {
    expect(resolve(withAttributes(row), 'resource.attributes.status')).toBe('locked')
    expect(resolve(withAttributes(row), 'resource.attributes.owner.status')).toBe('locked')
  })

  it.each(['archive', 'nothing', 'writeOnly', 'toString', 'missing'])('`%s` holds no value', (name) => {
    expect(resolve(withAttributes(new Post()), `resource.attributes.${name}`)).toBeNull()
  })

  it('its own field comes before the getter of its class', () => {
    const row = Object.defineProperty(new Post(), 'status', { value: 'open' })
    expect(resolve(withAttributes(row), 'resource.attributes.status')).toBe('open')
  })

  it('throws what the getter throws', () => {
    expect(() => resolve(withAttributes(new Post()), 'resource.attributes.broken')).toThrow('no connection')
  })
})

// SECURITY: `Object.assign` turns a `__proto__` key of a JSON body into inherited values. They must not grant, and the
// app reads them, so they must not be missing from a deny either.
describe('resolve refuses any other inherited value', () => {
  const body: object = JSON.parse('{"__proto__":{"status":"locked","owner":{"name":"u1"}}}')

  it.each([
    ['a `__proto__` key', Object.assign({}, body)],
    ['another object', Object.create({ owner: { name: 'u1' }, status: 'locked' })],
  ])('from %s', (_what, attributes) => {
    const problemOf = (path: string): unknown => {
      try {
        return resolve(withAttributes(attributes), path)
      } catch (err) {
        return metaOf(err as IamError, 'IAM_VALIDATION_FAILED')
      }
    }
    for (const field of ['status', 'owner', 'owner.name']) {
      const inherited = `\`resource.attributes.${field}\` reads a field that is inherited`
      expect(problemOf(`resource.attributes.${field}`)).toEqual({ issues: [inherited], kind: 'request' })
    }
    expect(problemOf('resource.attributes.missing')).toBeNull()
  })
})

/** A policy gated on `exists` / `not_exists`, to check the own-property rule at policy level. */
function policy(operator: AccessControl.Operator, effect: AccessControl.Effect): AccessControl.IPolicy {
  return {
    algorithm: 'deny-overrides',
    id: `p-${operator}`,
    name: operator,
    rules: [
      {
        actions: ['read'],
        conditions: { all: [{ field: 'subject.attributes.valueOf', operator }] },
        effect,
        id: 'r1',
        priority: 1,
        resources: ['post'],
      },
    ],
  }
}

describe('exists / not_exists on an inherited name', () => {
  it('an exists-gated allow does not fire for a subject with no attributes', () => {
    expect(evaluate([policy('exists', 'allow')], bare, 'deny', 'and').allowed).toBe(false)
  })

  it('a not_exists-gated deny does fire', () => {
    expect(evaluate([policy('not_exists', 'deny')], bare, 'deny', 'and').allowed).toBe(false)
  })

  // Control: the same allow rule still fires when the attribute is really there.
  it('the exists-gated allow fires on an own attribute of that name', () => {
    const req: IamRequest.IAccessRequest = {
      ...bare,
      subject: { attributes: { valueOf: 'present' }, id: 'u1', roles: [] },
    }
    expect(evaluate([policy('exists', 'allow')], req, 'deny', 'and').allowed).toBe(true)
  })
})
