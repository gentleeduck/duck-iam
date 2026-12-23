import { readFileSync } from 'node:fs'
import { Argon2idHasher, DEFAULT_PASSWORDS_CONFIG } from '@gentleduck/auth/providers/passwords'
import { describe, expect, it } from 'vitest'

const pkg: { dependencies: Record<string, string> } = JSON.parse(
  readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
)

describe('package.json', () => {
  it('depends on @node-rs/argon2, which the password hasher loads at sign-in', () => {
    // shared/src/auth.ts uses passwords() with its default hasher. That hasher imports
    // @node-rs/argon2 only when it first runs, and duck-auth leaves the package to the app, so
    // without it here an install of this example answers every sign-in with a 500.
    expect(DEFAULT_PASSWORDS_CONFIG.hasher).toBeInstanceOf(Argon2idHasher)
    expect(pkg.dependencies).toHaveProperty('@node-rs/argon2')
  })
})
