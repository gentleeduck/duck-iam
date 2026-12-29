import { runInNewContext } from 'node:vm'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { iamCopyRow, iamUnwritableAsJson } from '../row-copy'

// On the edge runtime the error a copy or JSON throws can come from another realm, so `instanceof RangeError` failed,
// and the admin handlers answered 500, not the coded 400, for a row nested too deep.
const foreign = (kind: 'RangeError' | 'TypeError', message: string): Error =>
  runInNewContext(`new ${kind}(${JSON.stringify(message)})`) as Error

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('row copies and errors of another realm', () => {
  it('CONTROL: the error is not a RangeError of this realm', () => {
    expect(foreign('RangeError', 'x') instanceof RangeError).toBe(false)
  })

  it('refuses a row whose copy overflows the stack with a RangeError of another realm', () => {
    vi.stubGlobal('structuredClone', () => {
      throw foreign('RangeError', 'Maximum call stack size exceeded')
    })
    const issue = (() => {
      try {
        iamCopyRow({ deep: {} }, (i) => {
          throw Object.assign(new Error('refused'), { issue: i })
        })
      } catch (err) {
        return (err as { issue?: { code: string } }).issue
      }
    })()
    expect(issue?.code).toBe('LIMIT_EXCEEDED')
  })

  it('reads a JSON RangeError and TypeError of another realm as the issues they are', () => {
    // Made before JSON is stubbed, since making one uses it.
    const tooDeep = foreign('RangeError', 'Maximum call stack size exceeded')
    const bigint = foreign('TypeError', 'Do not know how to serialize a BigInt')
    const stringify = vi.spyOn(JSON, 'stringify').mockImplementation(() => {
      throw tooDeep
    })
    expect(iamUnwritableAsJson({ deep: {} })?.code).toBe('LIMIT_EXCEEDED')
    stringify.mockImplementation(() => {
      throw bigint
    })
    expect(iamUnwritableAsJson({ big: 1 })?.code).toBe('INVALID_TYPE')
  })

  it('still throws an error of the caller as it is', () => {
    const own = new Error('a getter threw')
    vi.stubGlobal('structuredClone', () => {
      throw own
    })
    expect(() =>
      iamCopyRow({}, () => {
        throw new Error('refused')
      }),
    ).toThrow(own)
  })
})
