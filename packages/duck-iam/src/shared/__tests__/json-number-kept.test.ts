import { describe, expect, it } from 'vitest'
import { iamKeepsJsonNumber } from '../store-limits'

// A whole number from 2^63 up to 1e21 is printed by JavaScript with no exponent, so it passed the digit rule when its
// digits ended in zeros, though MySQL's JSON column and Prisma's query engine keep it as no 64-bit integer.
describe('iamKeepsJsonNumber and large whole numbers', () => {
  it.each([2 ** 63, 1e19, 2 ** 64, 2e19, 1e20, 5e20, -1e20, 999999999999999900000])('refuses %d', (n) => {
    expect(iamKeepsJsonNumber(n)).toBe(false)
  })

  it.each([0, 1, -1, 2 ** 53, 2 ** 60, 2 ** 63 - 2 ** 10, -(2 ** 62), 1e21, 1e22, 0.5, 1.25e-5])(
    'CONTROL: keeps %d',
    (n) => {
      expect(iamKeepsJsonNumber(n)).toBe(true)
    },
  )
})
