import { readFileSync } from 'node:fs'
import { generateDrizzleJson, generateMigration } from 'drizzle-kit/api'
import { describe, expect, it } from 'vitest'
import * as schema from '../schema'

const drizzleDir = new URL('../../drizzle/', import.meta.url)
const readJson = (path: string) => JSON.parse(readFileSync(new URL(path, drizzleDir), 'utf8'))

describe('shared/drizzle', () => {
  it('ends at the schema the example uses, duck-auth and duck-iam tables included', async () => {
    const journal: { entries: { idx: number }[] } = readJson('meta/_journal.json')
    const last = journal.entries.at(-1)?.idx ?? 0
    const snapshot = readJson(`meta/${String(last).padStart(4, '0')}_snapshot.json`)
    // What `bun run db:generate` would write next. Nothing, when db:migrate builds this schema.
    expect(await generateMigration(snapshot, generateDrizzleJson(schema, snapshot.id))).toEqual([])
  })
})
