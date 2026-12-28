import { Database } from 'bun:sqlite'
import { allRoles } from './access'
import { db, dbPath, iamAssignments, iamRoles, posts, users } from './db'

const sqlite = new Database(dbPath)

sqlite.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer'
  );
  CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    author_id TEXT NOT NULL
  );
  -- duck-iam's tables, as @gentleduck/iam/adapters/drizzle/sqlite defines them.
  CREATE TABLE IF NOT EXISTS iam_roles (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    permissions TEXT NOT NULL,
    inherits TEXT DEFAULT '[]' NOT NULL,
    scope TEXT,
    metadata TEXT,
    created_by TEXT,
    updated_by TEXT,
    created_at INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
    updated_at INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
    CONSTRAINT ch_iam_roles_name_not_blank CHECK(trim(name, char(32) || char(9) || char(10) || char(11) || char(12) || char(13)) <> ''),
    CONSTRAINT ch_iam_roles_scope_not_blank CHECK(scope IS NULL OR trim(scope, char(32) || char(9) || char(10) || char(11) || char(12) || char(13)) <> '')
  );
  CREATE INDEX IF NOT EXISTS idx_iam_roles_scope ON iam_roles (scope) WHERE scope IS NOT NULL;
  CREATE TABLE IF NOT EXISTS iam_policies (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    version INTEGER DEFAULT 1 NOT NULL,
    algorithm TEXT DEFAULT 'deny-overrides' NOT NULL,
    rules TEXT NOT NULL,
    targets TEXT,
    created_by TEXT,
    updated_by TEXT,
    created_at INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
    updated_at INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
    CONSTRAINT ch_iam_policies_algorithm_valid CHECK(algorithm IN ('deny-overrides','allow-overrides','first-match','highest-priority')),
    CONSTRAINT ch_iam_policies_name_not_blank CHECK(trim(name, char(32) || char(9) || char(10) || char(11) || char(12) || char(13)) <> ''),
    CONSTRAINT ch_iam_policies_version_positive CHECK(version >= 1)
  );
  CREATE TABLE IF NOT EXISTS iam_assignments (
    id TEXT PRIMARY KEY NOT NULL,
    subject_id TEXT NOT NULL,
    role_id TEXT NOT NULL,
    scope TEXT,
    starts_at INTEGER,
    expires_at INTEGER,
    attributes TEXT,
    created_by TEXT,
    updated_by TEXT,
    created_at INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
    updated_at INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
    FOREIGN KEY (role_id) REFERENCES iam_roles(id) ON UPDATE NO ACTION ON DELETE CASCADE,
    CONSTRAINT ch_iam_assignments_subject_not_blank CHECK(trim(subject_id, char(32) || char(9) || char(10) || char(11) || char(12) || char(13)) <> ''),
    CONSTRAINT ch_iam_assignments_scope_not_blank CHECK(scope IS NULL OR trim(scope, char(32) || char(9) || char(10) || char(11) || char(12) || char(13)) <> ''),
    CONSTRAINT ch_iam_assignments_starts_before_expires CHECK(starts_at IS NULL OR expires_at IS NULL OR starts_at < expires_at)
  );
  CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_assignments_subject_role_scope ON iam_assignments (subject_id, role_id, scope) WHERE scope IS NOT NULL;
  CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_assignments_subject_role_global ON iam_assignments (subject_id, role_id) WHERE scope IS NULL;
  CREATE INDEX IF NOT EXISTS idx_iam_assignments_subject ON iam_assignments (subject_id);
  CREATE INDEX IF NOT EXISTS idx_iam_assignments_role ON iam_assignments (role_id);
  CREATE INDEX IF NOT EXISTS idx_iam_assignments_subject_scope ON iam_assignments (subject_id, scope) WHERE scope IS NOT NULL;
  CREATE INDEX IF NOT EXISTS idx_iam_assignments_expires_at ON iam_assignments (expires_at) WHERE expires_at IS NOT NULL;
  CREATE TABLE IF NOT EXISTS iam_subject_attrs (
    subject_id TEXT PRIMARY KEY NOT NULL,
    data TEXT NOT NULL,
    created_by TEXT,
    updated_by TEXT,
    created_at INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
    updated_at INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
    CONSTRAINT ch_iam_subject_attrs_subject_not_blank CHECK(trim(subject_id, char(32) || char(9) || char(10) || char(11) || char(12) || char(13)) <> '')
  );
`)

sqlite.exec(`
  DELETE FROM iam_assignments;
  DELETE FROM iam_roles;
  DELETE FROM posts;
  DELETE FROM users;
`)

for (const role of allRoles) {
  db.insert(iamRoles)
    .values({
      id: role.id,
      name: role.name,
      description: role.description,
      permissions: JSON.stringify(role.permissions),
      inherits: JSON.stringify(role.inherits ?? []),
      scope: role.scope,
      metadata: role.metadata ? JSON.stringify(role.metadata) : null,
    })
    .run()
}

db.insert(users)
  .values([
    { id: 'alice', name: 'Alice', role: 'viewer' },
    { id: 'bob', name: 'Bob', role: 'editor' },
    { id: 'charlie', name: 'Charlie', role: 'admin' },
  ])
  .run()

db.insert(iamAssignments)
  .values([
    { subjectId: 'alice', roleId: 'viewer', scope: null },
    { subjectId: 'bob', roleId: 'editor', scope: null },
    { subjectId: 'charlie', roleId: 'admin', scope: null },
  ])
  .run()

db.insert(posts)
  .values([
    { title: 'Hello World', body: 'This is the first post.', authorId: 'alice' },
    { title: 'Getting Started with duck-iam', body: 'Authorization made simple.', authorId: 'bob' },
    { title: 'Admin Announcement', body: 'System maintenance tomorrow.', authorId: 'charlie' },
  ])
  .run()

console.log('Database seeded!')
console.log('')
console.log('Users:')
console.log('  alice   (viewer) — can read posts')
console.log('  bob     (editor) — can read + create + update posts')
console.log('  charlie (admin)  — can do everything')
