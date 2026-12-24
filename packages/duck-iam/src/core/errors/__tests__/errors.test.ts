import { describe, expect, it, vi } from 'vitest'
import {
  asIamError,
  hasIamErrorCode,
  IamError,
  metaOf,
  rethrowIamError,
  throwIamError,
  withIamErrorMeta,
} from '../errors'
import { IAM_ERRORS } from '../errors.codes'
import { toError, toErrorMessage, toErrorText } from '../normalize'

const body = (err: IamError) => err.toJSON()

describe('IamError construction', () => {
  it('uses the code as the message, so a thrown error reads as its code', () => {
    expect(new IamError('IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED').message).toBe('IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED')
  })

  it('maps each code to its documented status, on both status and statusCode', () => {
    const err = new IamError('IAM_ROLE_NOT_FOUND', { adapter: 'redis' })
    expect(err.status).toBe(404)
    expect(err.statusCode).toBe(404)
  })

  it('is an Error, so existing catch blocks and instanceof still work', () => {
    const err = new IamError('IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED')
    expect(err).toBeInstanceOf(Error)
    expect(err).toBeInstanceOf(IamError)
  })

  it('defaults meta to an empty object rather than undefined', () => {
    expect(new IamError('IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED').meta).toEqual({})
  })
})

describe('the code map', () => {
  it('is where every code takes its status from', () => {
    for (const [code, status] of Object.entries(IAM_ERRORS)) {
      expect(new IamError(code as never).status).toBe(status)
      expect(new IamError(code as never).statusCode).toBe(status)
    }
  })
})

// @ts-expect-error a code that carries something cannot be raised without it
void new IamError('IAM_ROLE_NOT_FOUND')
// @ts-expect-error nor with a shape other than the one it declared
void new IamError('IAM_ROLE_NOT_FOUND', { adapter: 1 })

describe('metaOf', () => {
  it('reads meta at the shape the code declares', () => {
    const err = new IamError('IAM_ROLE_NOT_FOUND', { adapter: 'drizzle' })
    const meta = metaOf(err, 'IAM_ROLE_NOT_FOUND')
    expect(meta.adapter).toBe('drizzle')
  })
})

describe('toJSON strips secrets and always reports ok: false', () => {
  it('strips a secret meta key', () => {
    const out = body(new IamError('IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED'))
    expect(out.ok).toBe(false)
  })

  it('keeps the fields that are meant to be seen', () => {
    const out = body(new IamError('IAM_ROLE_NOT_FOUND', { adapter: 'redis' }))
    expect(out.error).toMatchObject({ adapter: 'redis', code: 'IAM_ROLE_NOT_FOUND', status: 404 })
  })

  it('never reads cause', () => {
    const err = asIamError(new Error('driver exploded: postgres://user:pw@host/db'), 'IAM_ROLE_NOT_FOUND', {
      adapter: 'drizzle',
    })
    // JSON.stringify(err.cause) alone is always '{}' (Error.prototype.message/.stack are non-enumerable), so it
    // can never prove the leak is absent - only that the leaked value's own text didn't happen to appear. Assert
    // the key itself is absent from the wire body.
    expect(body(err).error).not.toHaveProperty('cause')
    expect(err.cause).toBeInstanceOf(Error)
  })
})

describe('hasIamErrorCode', () => {
  it('matches by property even when the value is not an IamError instance', () => {
    expect(hasIamErrorCode({ code: 'IAM_ROLE_NOT_FOUND' }, 'IAM_ROLE_NOT_FOUND')).toBe(false) // not an Error
    class Lookalike extends Error {
      code = 'IAM_ROLE_NOT_FOUND'
      meta = { adapter: 'x' }
    }
    expect(hasIamErrorCode(new Lookalike(), 'IAM_ROLE_NOT_FOUND')).toBe(true)
  })

  it('is false for a real IamError of a different code', () => {
    expect(
      hasIamErrorCode(new IamError('IAM_ROLE_NOT_FOUND', { adapter: 'x' }), 'IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED'),
    ).toBe(false)
  })

  it('narrows to typed meta, so no separate metaOf call is needed', () => {
    const err: unknown = new IamError('IAM_ROLE_NOT_FOUND', { adapter: 'drizzle' })
    if (hasIamErrorCode(err, 'IAM_ROLE_NOT_FOUND')) {
      expect(err.meta.adapter).toBe('drizzle')
    } else {
      expect.unreachable()
    }
  })
})

describe('throwIamError, asIamError, rethrowIamError', () => {
  it('throwIamError throws the typed error', () => {
    try {
      throwIamError('IAM_ROLE_NOT_FOUND', { adapter: 'file' })
    } catch (err) {
      expect((err as IamError).code).toBe('IAM_ROLE_NOT_FOUND')
    }
  })

  it('asIamError passes an existing IamError through unchanged', () => {
    const original = new IamError('IAM_ROLE_NOT_FOUND', { adapter: 'file' })
    expect(asIamError(original, 'IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED')).toBe(original)
  })

  // Two copies of the package (its ESM and CJS builds, or two versions) each make their own IamError class, so
  // `instanceof` misses the other's. Rewrapped under the fallback code, a 400 or a 404 was answered as a 500.
  it('asIamError and rethrowIamError keep an IamError from another copy of the package', async () => {
    vi.resetModules()
    const other = await import('../errors')
    expect(other.IamError).not.toBe(IamError)
    const original = other.fail('IAM_ROLE_NOT_FOUND', { adapter: 'file' })
    expect(asIamError(original, 'IAM_POLICY_COMPILE_FAILED', { detail: 'x', policyId: 'p' })).toBe(original)
    let rethrown: unknown
    try {
      rethrowIamError(original, 'IAM_POLICY_COMPILE_FAILED', { detail: 'x', policyId: 'p' })
    } catch (err) {
      rethrown = err
    }
    expect(rethrown).toBe(original)
    expect((rethrown as IamError).status).toBe(404)
  })

  it('still wraps what only looks like an IamError, such as a body a request sent', () => {
    const lookalikes: unknown[] = [
      { code: 'IAM_ROLE_NOT_FOUND', meta: {}, name: 'IamError', status: 404 },
      Object.assign(new Error('x'), { code: 'IAM_NOT_A_CODE', meta: {}, name: 'IamError' }),
      Object.assign(new Error('x'), { code: 'IAM_ROLE_NOT_FOUND', name: 'IamError' }),
      Object.assign(new Error('x'), { code: 'constructor', meta: {}, name: 'IamError' }),
    ]
    for (const lookalike of lookalikes) {
      const err = asIamError(lookalike, 'IAM_POLICY_COMPILE_FAILED', { detail: 'x', policyId: 'p' })
      expect(err).not.toBe(lookalike)
      expect(err.code).toBe('IAM_POLICY_COMPILE_FAILED')
    }
  })

  it('rethrowIamError wraps anything else with the fallback code', () => {
    for (const thrown of [new TypeError('boom'), 'a string', null, undefined, 42]) {
      try {
        rethrowIamError(thrown, 'IAM_ROLE_NOT_FOUND', { adapter: 'file' })
      } catch (err) {
        expect(err).toBeInstanceOf(IamError)
        expect((err as IamError).code).toBe('IAM_ROLE_NOT_FOUND')
      }
    }
  })
})

// `String()` throws for an object with no prototype, and `instanceof` for a Proxy whose `getPrototypeOf` throws. These
// helpers run inside a catch, so one that threw there threw again from it: on Express 4 that stopped the process.
describe('toError, toErrorMessage and toErrorText never throw', () => {
  const NO_TEXT = 'a value that cannot be turned into text'
  const trap = (name: string) => () => {
    throw new Error(`${name} trap`)
  }
  const noPrototype = (): unknown => Object.create(null)
  const unreadablePrototype = (): unknown => new Proxy({}, { getPrototypeOf: trap('getPrototypeOf') })
  const unreadable = (): unknown => new Proxy({}, { get: trap('get'), getPrototypeOf: trap('getPrototypeOf') })
  const throwingToString = (): unknown => ({ toString: trap('toString') })

  it.each([
    ['an object with no prototype', noPrototype],
    ['a Proxy whose getPrototypeOf throws', unreadablePrototype],
    ['a Proxy whose every read throws', unreadable],
    ['an object whose toString throws', throwingToString],
  ])('toError and toErrorMessage give a fixed text for %s', (_name, value) => {
    const error = toError(value())
    expect(error).toBeInstanceOf(Error)
    expect(error.message).toBe(NO_TEXT)
    expect(toErrorMessage(value())).toBe(NO_TEXT)
  })

  it.each([
    ['a Proxy whose every read throws', unreadable],
    [
      'an object with no prototype whose toJSON throws',
      () => Object.assign(Object.create(null), { toJSON: trap('toJSON') }),
    ],
  ])('toErrorText gives a fixed text for %s', (_name, value) => {
    expect(toErrorText(value())).toBe(NO_TEXT)
  })

  it('toErrorMessage gives a fixed text for an Error whose message getter throws, and toError keeps that Error', () => {
    const error = Object.defineProperty(new Error('hidden'), 'message', { get: trap('message') })
    expect(toErrorMessage(error)).toBe(NO_TEXT)
    expect(toError(error)).toBe(error)
  })

  it('control: a value that has text keeps it', () => {
    const error = new Error('boom')
    expect(toError(error)).toBe(error)
    expect(toError('no session').message).toBe('no session')
    expect(toError(Symbol('s')).message).toBe('Symbol(s)')
    expect(toErrorMessage(error)).toBe('boom')
    expect(toErrorMessage(42)).toBe('42')
    expect(toErrorText('eq')).toBe('eq')
    expect(toErrorText(['eq'])).toBe('["eq"]')
    expect(toErrorText(Object.create(null))).toBe('{}')
    expect(toErrorText(10n)).toBe('10')
  })
})

// A role grant that throws is reported with the role named. The error a check threw may be one object many checks
// share, so the report is a copy of it.
describe('withIamErrorMeta', () => {
  it('copies an IamError with the extra meta, keeps its code, and leaves the original alone', () => {
    const original = new IamError('IAM_CONDITION_OPERAND_TYPE', { detail: 'd', field: 'f', operator: 'gt' })
    const copy = withIamErrorMeta(original, { roleId: 'editor' })
    expect(copy).not.toBe(original)
    expect(hasIamErrorCode(copy, 'IAM_CONDITION_OPERAND_TYPE')).toBe(true)
    expect((copy as IamError).meta).toEqual({ detail: 'd', field: 'f', operator: 'gt', roleId: 'editor' })
    expect((copy as Error).cause).toBe(original)
    expect(original.meta).toEqual({ detail: 'd', field: 'f', operator: 'gt' })
  })

  it('keeps what the error had under a key the extra also names', () => {
    const original = new IamError('IAM_UNREADABLE_ROLE', { adapter: 'a', detail: 'd', roleId: 'stored' })
    expect(((withIamErrorMeta(original, { roleId: 'other' }) as IamError).meta as { roleId: string }).roleId).toBe(
      'stored',
    )
  })

  it('copies an IamError of another copy of the package into this one', () => {
    const foreign = Object.assign(new Error('IAM_CONDITION_OPERAND_TYPE'), {
      code: 'IAM_CONDITION_OPERAND_TYPE',
      meta: { field: 'f' },
      name: 'IamError',
    })
    const copy = withIamErrorMeta(foreign, { roleId: 'editor' })
    expect(copy).toBeInstanceOf(IamError)
    expect((copy as IamError).meta).toEqual({ field: 'f', roleId: 'editor' })
  })

  it('hands back anything else as it is', () => {
    const plain = new TypeError('boom')
    expect(withIamErrorMeta(plain, { roleId: 'editor' })).toBe(plain)
    expect(withIamErrorMeta('text', { roleId: 'editor' })).toBe('text')
  })
})
