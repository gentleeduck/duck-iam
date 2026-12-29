import { describe, expect, it, vi } from 'vitest'
import { iamRowErrorReporter } from '../row-error-reporter'

describe('iamRowErrorReporter', () => {
  it('warns, tagged with the adapter name, when no handler is set', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const report = iamRowErrorReporter('file', undefined)
      report(new Error('bad json'), 'row-1')
      expect(warn).toHaveBeenCalledTimes(1)
      expect(warn).toHaveBeenCalledWith('[@gentleduck/iam:file] malformed row "row-1": bad json')
    } finally {
      warn.mockRestore()
    }
  })

  // A sweep that could not finish names no bad row, and someone scanning the log for one looks under its own words.
  it('warns a sweep that could not finish as one, not as a malformed row', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const report = iamRowErrorReporter('redis', undefined)
      report(new Error('the role was deleted but its grants were not'), 'roles:admin', 'sweep')
      expect(warn).toHaveBeenCalledTimes(1)
      expect(warn).toHaveBeenCalledWith(
        '[@gentleduck/iam:redis] unfinished sweep "roles:admin": the role was deleted but its grants were not',
      )
    } finally {
      warn.mockRestore()
    }
  })

  it('hands the handler the same arguments for a sweep as for a row', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const onPolicyError = vi.fn()
    try {
      const report = iamRowErrorReporter('redis', onPolicyError)
      const err = new Error('the role was deleted but its grants were not')
      report(err, 'roles:admin', 'sweep')
      expect(onPolicyError).toHaveBeenCalledTimes(1)
      expect(onPolicyError).toHaveBeenCalledWith(err, { adapter: 'redis', rowId: 'roles:admin' })
      expect(warn).not.toHaveBeenCalled()
    } finally {
      warn.mockRestore()
    }
  })

  it('routes to the handler instead of warning when one is set', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const onPolicyError = vi.fn()
    try {
      const report = iamRowErrorReporter('redis', onPolicyError)
      const err = new Error('bad json')
      report(err, 'row-1')
      expect(onPolicyError).toHaveBeenCalledTimes(1)
      expect(onPolicyError).toHaveBeenCalledWith(err, { adapter: 'redis', rowId: 'row-1' })
      expect(warn).not.toHaveBeenCalled()
    } finally {
      warn.mockRestore()
    }
  })
})

// An async onPolicyError whose promise rejected, as an arrow returning the pager client's promise does, left a
// rejection nobody handled, which ends the process on Node and Deno.
describe('iamRowErrorReporter and a handler whose promise rejects', () => {
  it('logs the rejection instead of leaving it unhandled', async () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const report = iamRowErrorReporter('redis', async () => {
        throw new Error('pager down')
      })
      report(new Error('bad row'), 'row-1')
      await new Promise((r) => setTimeout(r, 0))
      expect(error).toHaveBeenCalledTimes(1)
      expect(String(error.mock.calls[0]?.[0])).toContain('[@gentleduck/iam:redis] onPolicyError rejected')
    } finally {
      error.mockRestore()
    }
  })

  it('takes a thenable whose then cannot be read, and a console.error that throws', async () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {
      throw new Error('stdout closed')
    })
    try {
      const odd = Object.defineProperty({}, 'then', {
        get() {
          throw new Error('no then')
        },
      })
      expect(() => iamRowErrorReporter('file', () => odd as never)(new Error('bad'), 'r')).not.toThrow()
      const report = iamRowErrorReporter('file', () => Promise.reject(new Error('down')) as never)
      expect(() => report(new Error('bad'), 'r')).not.toThrow()
      await new Promise((r) => setTimeout(r, 0))
    } finally {
      error.mockRestore()
    }
  })

  it('CONTROL: still hands a handler that returns nothing the report', () => {
    const onPolicyError = vi.fn()
    iamRowErrorReporter('http', onPolicyError)(new Error('bad'), 'r')
    expect(onPolicyError).toHaveBeenCalledTimes(1)
  })
})
