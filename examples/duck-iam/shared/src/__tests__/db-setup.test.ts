import { readFileSync } from 'node:fs'
import { drizzle } from 'drizzle-orm/node-postgres'
import { afterEach, describe, expect, it } from 'vitest'
import { buildAuth } from '../auth'
import * as schema from '../schema'

const FRAMEWORKS = ['express', 'hono', 'nest', 'next'] as const

/** The `NAME=value` assignments a package script starts with, which the shell sets for that command. */
function leadingAssignments(script: string): Record<string, string> {
  const assigned: Record<string, string> = {}
  const assignment = /^(\w+)=(\S*)\s+/
  let rest = script
  for (let match = assignment.exec(rest); match; match = assignment.exec(rest)) {
    assigned[match[1] as string] = match[2] as string
    rest = rest.slice(match[0].length)
  }
  return assigned
}

const vitestNodeEnv = process.env.NODE_ENV

afterEach(() => {
  if (vitestNodeEnv === undefined) delete process.env.NODE_ENV
  else process.env.NODE_ENV = vitestNodeEnv
})

describe('db:seed', () => {
  for (const framework of FRAMEWORKS) {
    it(`${framework}: sets up the example's auth config with NODE_ENV unset, as the README runs it`, () => {
      const pkg = JSON.parse(readFileSync(new URL(`../../../${framework}/package.json`, import.meta.url), 'utf8'))
      // duck-auth treats an unset NODE_ENV as production and refuses the example's development config.
      delete process.env.NODE_ENV
      Object.assign(process.env, leadingAssignments(pkg.scripts['db:seed']))
      expect(() => buildAuth(drizzle.mock({ schema }))).not.toThrow()
    })
  }
})
