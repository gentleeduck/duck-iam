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
