import { Database } from 'bun:sqlite'
import { drizzle } from 'drizzle-orm/bun-sqlite'
import { integer, sqliteTable, text } from 'drizzle-orm/sqlite-core'

// ── Schema ──────────────────────────────────────────────────────

export const users = sqliteTable('users', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  role: text('role').notNull().default('viewer'),
})

export const posts = sqliteTable('posts', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  title: text('title').notNull(),
  body: text('body').notNull(),
  authorId: text('author_id').notNull(),
})

// duck-iam tables: the ones the package ships for SQLite, with the columns the adapter writes (time windows and
// per-grant attributes included). `seed.ts` creates them.
export {
  iamAssignments,
  iamPolicies,
  iamRoles,
  iamSubjectAttrs,
} from '@gentleduck/iam/adapters/drizzle/sqlite'

// ── Database connection ─────────────────────────────────────────

/** `packages/shared/data.db`, or the file BLOGDUCK_DB names, as the API's tests do. */
export const dbPath = process.env.BLOGDUCK_DB || new URL('../data.db', import.meta.url).pathname
const sqlite = new Database(dbPath)
export const db = drizzle({ client: sqlite })
