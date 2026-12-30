# SQL adapters: Drizzle and Prisma

Two adapters back the engine with a relational database: `IamDrizzleAdapter`,
one implementation covering Postgres, MySQL and SQLite, and `IamPrismaAdapter`,
which talks to a Prisma client structurally without importing one. This
document gives the tables they expect column by column, the exact wiring for
each dialect, every place the three SQL dialects diverge in behaviour rather
than syntax, and the transaction contract both implement through `withClient`.
The shared method contract every adapter is held to lives in
[`adapters-runtime.md`](./adapters-runtime.md) and is not repeated here.

---

## 1. Entry points

| Import | Exports |
| --- | --- |
| `@gentleduck/iam/adapters/drizzle` | `IamDrizzleAdapter`, `iamDrizzleAdapter`, `createIamDrizzleAdapter`, namespace `IamDrizzle` |
| `@gentleduck/iam/adapters/drizzle/pg` | `iamPolicies`, `iamRoles`, `iamAssignments`, `iamSubjectAttrs`, `combineAlgorithm`, type namespace `Pg` |
| `@gentleduck/iam/adapters/drizzle/mysql` | `iamPolicies`, `iamRoles`, `iamAssignments`, `iamSubjectAttrs`, type namespace `Mysql` |
| `@gentleduck/iam/adapters/drizzle/sqlite` | `iamPolicies`, `iamRoles`, `iamAssignments`, `iamSubjectAttrs`, `IAM_COMBINE_ALGORITHMS`, type namespace `Sqlite` |
| `@gentleduck/iam/adapters/prisma` | `IamPrismaAdapter`, `iamPrismaAdapter`, namespace `IamPrisma` |

The dialect subpaths export **schema only**. The adapter class is dialect-neutral
and lives at `adapters/drizzle`; which dialect you are on is a runtime config
field, not a different class. A construction therefore names two imports:

```ts
import { IamDrizzleAdapter } from '@gentleduck/iam/adapters/drizzle'
import { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from '@gentleduck/iam/adapters/drizzle/pg'
```

The four table exports have the same names in all three subpaths, so switching
dialect is a one-line change to the import path plus the config fields in §4.

Prisma has no schema module. Copy the four models from
`src/adapters/prisma/schema.prisma` in the repository; the npm package does not
contain that file. See §8.

---

## 2. The tables

Four tables. Names are fixed only by the schema modules; the adapter reads
whatever table objects you hand it in `config.tables`, so a consumer with their
own naming can point it at their own tables as long as the *column property
names* match. Those property names are the real contract:

```
policies:    id name description version algorithm rules targets createdBy updatedBy createdAt updatedAt
roles:       id name description permissions inherits scope metadata createdBy updatedBy createdAt updatedAt
assignments: id subjectId roleId scope startsAt expiresAt attributes createdBy updatedBy createdAt updatedAt
attrs:       subjectId data createdBy updatedBy createdAt updatedAt
```

On MySQL every column that holds an id or a scope is also declared
`collate utf8mb4_0900_bin`, so ids compare byte for byte as they do on the other
two. See §5.5.

`schema-parity.test.ts` (`src/adapters/drizzle/__tests__/schema-parity.test.ts`)
holds the three dialect modules to one shape: same columns, same
NOT-NULL-without-default set, same named indexes, same CHECKs, same foreign
keys. Anything a dialect owns alone must be listed in that file's `DIALECT_ONLY`
allow-list with the reason the other two cannot express it, and a second test
asserts every allow-list entry actually exists. The same file also diffs
`src/test/pg-e2e-schema.sql` against `pg.schema.ts`, because a hand-kept SQL
mirror that nothing compares is a mirror that drifts.

### 2.1 `iam_policies`

Stored ABAC policies. `src/adapters/drizzle/pg/pg.schema.ts`.

| Column | Postgres | MySQL | SQLite | Null | Default |
| --- | --- | --- | --- | --- | --- |
| `id` | `text` | `varchar(191)` | `text` | no | — (PK) |
| `name` | `text` | `varchar(191)` | `text` | no | — |
| `description` | `text` | `varchar(1024)` | `text` | yes | — |
| `version` | `integer` | `int` | `integer` | no | `1` |
| `algorithm` | enum `iam_combine_algorithm` | `enum(...)` | `text` + CHECK | no | `'deny-overrides'` |
| `rules` | `jsonb` | `json` | `text` | no | — |
| `targets` | `jsonb` | `json` | `text` | yes | — |
| `created_by` | `text` | `varchar(191)` | `text` | yes | — |
| `updated_by` | `text` | `varchar(191)` | `text` | yes | — |
| `created_at` | `timestamptz` | `datetime(3)` | `integer` (ms) | no | now |
| `updated_at` | `timestamptz` | `datetime(3)` | `integer` (ms) | no | now, `$onUpdate` |

In every table here, "now" on MySQL is `UTC_TIMESTAMP(3)`, an expression
default that needs MySQL 8.0.13; up to 6.0.0 it was `CURRENT_TIMESTAMP(3)`, see
§5.4.

Constraints: `pk_iam_policies` on `id`; `ch_iam_policies_name_not_blank`;
`ch_iam_policies_version_positive` (`version >= 1`). Postgres alone carries
`idx_iam_policies_rules_gin`, a GIN index for containment search over `rules`.
SQLite alone carries `ch_iam_policies_algorithm_valid`, because it has no enum
type — the other two encode the closed set in the column type.

**There is deliberately no unique index on `name`.** The schema comment says why
(`pg.schema.ts`): nothing in the engine resolves a policy by name, `id` is
the key everywhere, so uniqueness bought a label nobody reads at the cost of
making Postgres the one adapter where a second policy with a duplicate name is
impossible. Every adapter must accept a duplicate name. The same reasoning removes
the `(name, scope)` unique index from `iam_roles`.

### 2.2 `iam_roles`

`pg.schema.ts`.

| Column | Postgres | MySQL | SQLite | Null | Default |
| --- | --- | --- | --- | --- | --- |
| `id` | `text` | `varchar(191)` | `text` | no | — (PK) |
| `name` | `text` | `varchar(191)` | `text` | no | — |
| `description` | `text` | `varchar(1024)` | `text` | yes | — |
| `permissions` | `jsonb` | `json` | `text` | no | — |
| `inherits` | `jsonb` | `json` | `text` | no | `'[]'` |
| `scope` | `text` | `varchar(191)` | `text` | yes | — |
| `metadata` | `jsonb` | `json` | `text` | yes | — |
| `created_by` / `updated_by` | `text` | `varchar(191)` | `text` | yes | — |
| `created_at` / `updated_at` | `timestamptz` | `datetime(3)` | `integer` (ms) | no | now |

Constraints: `pk_iam_roles`; `idx_iam_roles_scope` (partial,
`WHERE scope IS NOT NULL`, on Postgres and SQLite; unfiltered on MySQL, which
has no partial indexes); `ch_iam_roles_name_not_blank`;
`ch_iam_roles_scope_not_blank` (NULL or non-whitespace). Postgres alone carries
`idx_iam_roles_permissions_gin`.

`inherits` needs its default spelled three ways: `sql`'[]'::jsonb`` on Postgres,
`sql`('[]')`` on MySQL (an expression default is the only form MySQL accepts for
a JSON column, 8.0.13+), and the literal `'[]'` on SQLite. Without that default,
`inherits` would be the one column an insert has to supply on MySQL and nowhere
else — exactly the class of divergence the parity test's "requires the same
columns on insert" clause catches.

### 2.3 `iam_assignments`

Subject-to-role grants. `pg.schema.ts`. A NULL `scope` is a global
(unscoped) grant; NULL `starts_at`/`expires_at` means unbounded in that
direction, so a row with both NULL behaves exactly as every assignment did
before those columns existed.

| Column | Postgres | MySQL | SQLite | Null | Default |
| --- | --- | --- | --- | --- | --- |
| `id` | `text` | `varchar(191)` | `text` | no | uuidv7 (client-side `$defaultFn`) |
| `subject_id` | `text` | `varchar(191)` | `text` | no | — |
| `role_id` | `text` | `varchar(191)` | `text` | no | — |
| `scope` | `text` | `varchar(191)` | `text` | yes | — |
| `starts_at` | `timestamptz` (custom type) | `datetime(3)` | `integer` (ms) | yes | — |
| `expires_at` | `timestamptz` (custom type) | `datetime(3)` | `integer` (ms) | yes | — |
| `attributes` | `jsonb` | `json` | `text` | yes | — |
| `created_by` / `updated_by` | `text` | `varchar(191)` | `text` | yes | — |
| `created_at` / `updated_at` | `timestamptz` | `datetime(3)` | `integer` (ms) | no | now |

Constraints on every dialect:

- `pk_iam_assignments` on `id`.
- `fk_iam_assignments_role` → `iam_roles(id)`, `ON DELETE CASCADE`. The adapter
  does the same work itself, since SQLite checks a foreign key only on a
  connection that turns the checks on: `deleteRole` deletes the role's grants
  before the role and again after it, and `assignRole` and `assignRoleMany` look
  the role up before they write and again after, and take back a grant whose
  role went meanwhile (`src/shared/assignment-target.ts`). An orphan grant would
  go to everyone who held it as soon as a role is recreated under the same id.
  Where the key is checked, it also refuses such a grant at the write. The constraint cannot reach the other
  place a role id is written down — `iam_roles.inherits` is a JSON array, not a
  referencing column — so `deleteRole` sweeps those edges itself
  (`iamRoleWithoutInherit`), on every adapter but http, which leaves it to the
  server. Drizzle and Prisma read every role once, then write `inherits` alone,
  and only where the row still holds the value they read: Drizzle compares the
  text the column holds, read with the row, so a JSON string holding the list
  matches too, and Prisma uses `updateMany` and `inherits: { equals }`, or the
  row's `updatedAt` on SQLite, where that compares the text. A `saveRole` made
  meanwhile keeps what it saved, and a role deleted meanwhile stays deleted. A row that changed is read
  again and written from what it holds now, five times at most; then
  `deleteRole` reports it, with `rowId: "roles:<id>"`, and rejects. Drizzle
  reports a row read again unchanged after a write that missed it at once,
  since that row cannot be compared. Up to 6.0.0
  Prisma upserted each role whole as read, so every field a save meanwhile had
  changed went back, a permission's scope or conditions included, and a role
  another admin had deleted meanwhile was stored again. Drizzle set `inherits`
  over whatever the row held, so an inherit taken away meanwhile came back. On
  both, any error stopped the rewrite, and the roles after that row kept their
  edge.
- `uq_iam_assignments_subject_role_scope` — see the NULL note below. SQLite has a
  second one, `uq_iam_assignments_subject_role_global`.
- `idx_iam_assignments_subject`, `idx_iam_assignments_role`,
  `idx_iam_assignments_subject_scope`, `idx_iam_assignments_expires_at`.
- `ch_iam_assignments_subject_not_blank`, `ch_iam_assignments_scope_not_blank`,
  `ch_iam_assignments_starts_before_expires`
  (`starts_at IS NULL OR expires_at IS NULL OR starts_at < expires_at`).

**The unique index has to collapse NULLs, and the three dialects spell that
differently.** SQL unique indexes treat NULLs as distinct, so a plain
`UNIQUE (subject_id, role_id, scope)` does not stop two identical *unscoped*
grants. Postgres uses `NULLS NOT DISTINCT` (`.nullsNotDistinct()`,
`pg.schema.ts`). MySQL has no such clause and indexes the coalesced value,
`(coalesce(scope, ''))` (`mysql.schema.ts`). The schema gives that expression in
two pieces, split at its comma: drizzle-kit 0.31 splits the parts of a MySQL
unique index at every comma, so the one piece 6.0.0 gave came out quoted as two
column names, and MySQL refused the first migration (ERROR 1064). drizzle-kit
compares an index by its parts joined at commas, so a migration generated over a
6.0.0 snapshot leaves the index alone. A migration that adds the index to a
table that already exists still comes out wrong, so that line is written by
hand, as the MySQL upgrade on the Drizzle page does. `drizzle-kit push` cannot
read the index back: MySQL reports the expression part with no column name, and
push stops with `Expected string, received null` once the table has the index,
as on 6.0.0. So MySQL takes `generate` and `migrate`. SQLite uses two partial
indexes (`sqlite.schema.ts`): `uq_iam_assignments_subject_role_scope` covers the rows with
a scope, `uq_iam_assignments_subject_role_global` the rows without one. All three
mean the same thing, and all three are load-bearing: the adapter's insert-or-skip
depends on the database catching the duplicate, not on a read that raced.

`idx_iam_assignments_subject_scope` and `idx_iam_assignments_expires_at` are
partial (`WHERE ... IS NOT NULL`) on Postgres and SQLite and unfiltered on
MySQL, which has no partial indexes. The composite is still needed there: the
scoped-subject lookup wants it rather than a subject scan plus a filter.

### 2.4 `iam_subject_attrs`

One row per subject, holding the ABAC attribute bag. `pg.schema.ts`.

| Column | Postgres | MySQL | SQLite | Null | Default |
| --- | --- | --- | --- | --- | --- |
| `subject_id` | `text` | `varchar(191)` | `text` | no | — (PK) |
| `data` | `jsonb` | `json` | `text` | **no** | — |
| `created_by` / `updated_by` | `text` | `varchar(191)` | `text` | yes | — |
| `created_at` / `updated_at` | `timestamptz` | `datetime(3)` | `integer` (ms) | no | now |

Constraints: `pk_iam_subject_attrs` on `subject_id`;
`ch_iam_subject_attrs_subject_not_blank`. No index beyond the primary key — every
read of this table is a lookup by `subject_id`.

`data` being `NOT NULL` on all three is what licenses the read path to treat a
`null` as corruption rather than as "no attributes" — see §6.3.

### 2.5 Postgres DDL, verbatim

`src/test/pg-e2e-schema.sql` is the mirror the parity test checks against
`pg.schema.ts`, and the whole file is a runnable migration. Below is its
`iam_assignments` table alone. Its foreign key names `iam_roles`, so this excerpt
does not run on an empty database: run the whole file.

```sql
DO $$ BEGIN
  CREATE TYPE iam_combine_algorithm AS ENUM ('deny-overrides', 'allow-overrides', 'first-match', 'highest-priority');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS iam_assignments (
  id         text NOT NULL,
  subject_id text NOT NULL,
  role_id    text NOT NULL,
  scope      text,
  starts_at  timestamptz,
  expires_at timestamptz,
  attributes jsonb,
  created_by text,
  updated_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT pk_iam_assignments PRIMARY KEY (id),
  CONSTRAINT fk_iam_assignments_role FOREIGN KEY (role_id) REFERENCES iam_roles (id) ON DELETE CASCADE,
  CONSTRAINT uq_iam_assignments_subject_role_scope UNIQUE NULLS NOT DISTINCT (subject_id, role_id, scope),
  CONSTRAINT ch_iam_assignments_subject_not_blank CHECK (subject_id ~ '[^[:space:]]'),
  CONSTRAINT ch_iam_assignments_scope_not_blank CHECK (scope IS NULL OR scope ~ '[^[:space:]]'),
  CONSTRAINT ch_iam_assignments_starts_before_expires
    CHECK (starts_at IS NULL OR expires_at IS NULL OR starts_at < expires_at)
);
```

For MySQL and SQLite, point `drizzle-kit generate` at the shipped schema module
rather than hand-writing DDL — the unique indexes over a NULL scope and the MySQL
expression default for `inherits` are easy to get wrong by hand.

---

## 3. Setup

### 3.1 Postgres

```ts
import { and, eq, isNull, or } from 'drizzle-orm'
import { drizzle } from 'drizzle-orm/node-postgres'
import { Pool } from 'pg'
import { IamDrizzleAdapter } from '@gentleduck/iam/adapters/drizzle'
import { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from '@gentleduck/iam/adapters/drizzle/pg'
import { IamEngine } from '@gentleduck/iam'

const pool = new Pool({ connectionString: process.env.DATABASE_URL })

const adapter = new IamDrizzleAdapter<Action, Resource, Role, Scope>({
  db: drizzle(pool),
  tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
  ops: { and, eq, isNull, or },
  // dialect defaults to 'pg', json defaults to 'native' - both correct here
  onPolicyError: (err, ctx) => logger.error({ adapter: ctx.adapter, rowId: ctx.rowId }, err.message),
})

const engine = new IamEngine({ adapter })
```

`ops` takes drizzle's own operators, passed straight through. That has been true
only since commit `1e67893b`: `ops.eq` used to be declared
`(col: unknown, val: unknown) => unknown`, and under `strictFunctionTypes` an
`unknown` *parameter* is the narrowest thing a caller can satisfy, not the
widest — so drizzle's real `eq`, whose parameters are `Column`/`SQLWrapper`, was
not assignable to it. The wiring the adapter's own `@example` showed did not
compile against the library it adapts, and every caller wrote a re-widening
wrapper with two casts in it. `ops.eq` is now `BinaryOperator` and `ops.isNull`
is `(col: SQLWrapper) => SQL`, both drizzle's types.
`src/adapters/drizzle/__tests__/ops-wiring-types.test.ts` is a `tsc`-checked
type test that keeps it that way; a regression there is a compile error in that
file, which is where a caller would hit it too.

### 3.2 MySQL

```ts
import { and, eq, isNull, or } from 'drizzle-orm'
import { drizzle } from 'drizzle-orm/mysql2'
import mysql from 'mysql2/promise'
import { IamDrizzleAdapter, type IamDrizzle } from '@gentleduck/iam/adapters/drizzle'
import { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from '@gentleduck/iam/adapters/drizzle/mysql'

const pool = mysql.createPool(process.env.DATABASE_URL!)

const adapter = new IamDrizzleAdapter<Action, Resource, Role, Scope, IamDrizzle.AnyDrizzleDb, 'mysql'>({
  db: drizzle(pool),
  dialect: 'mysql',            // REQUIRED - see below
  tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
  ops: { and, eq, isNull, or },
})
```

`dialect` defaults to `'pg'` (`index.ts`), and nothing inspects `db` to
detect the dialect for you. Omitting `dialect: 'mysql'` sends
`onConflictDoUpdate()` and `onConflictDoNothing()` to a MySQL insert builder that
has neither, so every method that inserts fails at runtime: `savePolicy`,
`saveRole`, `setSubjectAttributes`, `assignRole` and `assignRoleMany`.
`revokeRoleMany` and `updateAssignmentScope` fail too, because they ask for a
`returning()` MySQL has not got. `deleteRole` fails as well, but only after it
has removed the role and its grants: its sweep of `inherits` casts the column as
Postgres does, which MySQL refuses, so the edges that name the role stay until
`deleteRole` runs again with `dialect: 'mysql'` set. `deletePolicy` and
`revokeRole` keep working, so the misconfiguration surfaces as "writes fail,
single revokes succeed" rather than as a dead adapter. Without the dialect the
adapter also does not compare subject ids again (§5.5). The sixth type parameter
(`'mysql'`) only narrows `IConfig`'s table types; the branch the adapter takes is
the runtime `dialect` field.

**MySQL writes are not atomic upserts.** `savePolicy`, `saveRole` and
`setSubjectAttributes` read the row first and then branch to an INSERT or an
UPDATE, because MySQL's `ON DUPLICATE KEY UPDATE` fires on *any* unique index
and could overwrite a different row. Two writers saving the same id at once can
therefore both read "absent", and the one that loses the race fails with the
driver's duplicate-key error while the other's row stands. Postgres and SQLite
issue one `ON CONFLICT` statement and both callers succeed. Retry a write that
fails this way; the row it wanted is already there. Measured on a real engine
for both chains in `drizzle-sqlite-real-engine.test.ts`.

### 3.3 SQLite

```ts
import { and, eq, isNull, or } from 'drizzle-orm'
import Database from 'better-sqlite3'
import { drizzle } from 'drizzle-orm/better-sqlite3'
import { IamDrizzleAdapter, type IamDrizzle } from '@gentleduck/iam/adapters/drizzle'
import { iamAssignments, iamPolicies, iamRoles, iamSubjectAttrs } from '@gentleduck/iam/adapters/drizzle/sqlite'

const adapter = new IamDrizzleAdapter<Action, Resource, Role, Scope, IamDrizzle.AnyDrizzleDb, 'sqlite'>({
  db: drizzle(new Database('iam.db')),
  dialect: 'sqlite',
  json: 'string',              // REQUIRED - every payload column is TEXT
  tables: { assignments: iamAssignments, attrs: iamSubjectAttrs, policies: iamPolicies, roles: iamRoles },
  ops: { and, eq, isNull, or },
})
```

`json: 'string'` is not optional on the shipped SQLite schema. Its `rules`,
`targets`, `permissions`, `inherits`, `metadata`, `attributes` and `data`
columns are all TEXT typed `$type<string>()`, and `'native'` mode hands the
driver a live object. The requirement is stated in the schema docblock
(`sqlite.schema.ts`) and checked nowhere: the constructor (`index.ts`)
reads `config.json ?? 'native'` without looking at `dialect` or at the tables,
`IConfig`'s `json` field is independent of its `TType` parameter, and the
`tables` type is `SQLiteTableWithColumns<any>`, whose columns are `any`. No
test in the suite pins the combination either. The object reaches the driver
unexamined, so whatever your SQLite driver does with a non-scalar bind parameter
is the whole of the diagnosis you get.

`dialect: 'sqlite'` and `dialect: 'pg'` take identical code paths today: the
four runtime branches in the adapter are all `!== 'mysql'` /
`=== 'mysql'` tests in `index.ts`. Pass `'sqlite'` anyway; it is what makes the
config type match the tables and it is the field a future divergence would
branch on.

### 3.4 Prisma

```ts
import { PrismaPg } from '@prisma/adapter-pg'
import { PrismaClient } from '@prisma/client'
import { IamPrismaAdapter } from '@gentleduck/iam/adapters/prisma'

// Prisma calls its own database driver an adapter too. On Prisma 6, `new PrismaClient()` is enough.
const prisma = new PrismaClient({ adapter: new PrismaPg({ connectionString: process.env.DATABASE_URL }) })
const adapter = new IamPrismaAdapter<Action, Resource, Role, Scope>(prisma)
```

One argument, no options object. That is itself load-bearing: the adapter has
nowhere to wire an `onPolicyError`, which is why every corrupt-row report it
makes goes to `console.warn` (§8.3).

---

## 4. `IamDrizzle.IConfig`

`src/adapters/drizzle/index.ts`.

| Field | Type | Default | Effect |
| --- | --- | --- | --- |
| `db` | `TDb extends AnyDrizzleDb` | — | Anything with `select`/`insert`/`update`/`delete`. A structural interface, not a union, so `db.select()` type-checks on a generic `TDb`. |
| `tables` | `{ policies, roles, assignments, attrs }` | — | Drizzle table objects. Column *property* names are the contract (§2). |
| `ops.eq` | `BinaryOperator` | — | Required. |
| `ops.and` | `(...c) => SQL \| undefined` | — | Required. |
| `ops.isNull` | `(col: SQLWrapper) => SQL` | absent | Optional, but every `updateAssignmentScope` throws `IAM_ENGINE_INVALID_CONFIG` (`field: 'ops.isNull'`) without it. |
| `ops.or` | `(...c) => SQL \| undefined` | absent | Optional. Collapses `revokeRoleMany` into one `DELETE`. |
| `dialect` | `'pg' \| 'mysql' \| 'sqlite'` | `'pg'` | Only `'mysql'` changes behaviour. |
| `json` | `'native' \| 'string'` | `'native'` | Write encoding. The read path accepts both, so switching is migration-safe. |
| `onPolicyError` | `(err, { adapter, rowId }) => void` | `console.warn` | Fires for a malformed row, before any throw. A policy or role list read stops at the first one. |

The config is read by name, so one built from a class with getters or from
`Object.create(defaults)` keeps every option, here and across `withClient`. An
option the adapter does not know, a `dialect` or `json` it does not name, and a
missing `db`, `tables` or `ops` throw `IAM_ENGINE_INVALID_CONFIG` at
construction; an unknown option names the nearest known one in `meta.nearest`.

### The two optional operators are gates, not decorations

Without `or` a batch revoke is slower. Without `isNull` no grant can be moved.
Neither shows at construction otherwise, which is why the adapter warns there
(`warnMissingOps`, `index.ts`):

```
[@gentleduck/iam:drizzle] running on a degraded path; ops is missing
`isNull` - updateAssignmentScope() throws, since it cannot tell an unscoped (NULL) grant from a scoped one;
`or` - revokeRoleMany() issues one DELETE per row instead of one statement.
Pass them through from drizzle-orm: `ops: { eq, and, isNull, or }`.
```

Neither can be derived. `eq(col, null)` is not `IS NULL` in SQL, and there is no
way to synthesise an `OR` builder from `eq` and `and`. Without `isNull`, every
`updateAssignmentScope`, scoped or not, throws `IAM_ENGINE_INVALID_CONFIG`
(`field: 'ops.isNull'`) and writes nothing. Up to 6.0.0 it returned `false`, which
the engine read as "no such grant": it wrote nothing and sent no event, and
`admin.moveRoleScopes` still counted the row as applied. A batch grant refused
after its insert also needs `isNull` to delete an unscoped grant of a table
without an `id`. Pass `isNull`.

The warning set is **module-level**, not per-instance
(`warnedMissingOps`, `index.ts`). `withClient` re-constructs the adapter for
every transaction, so a per-instance flag would turn one misconfiguration into
one warning per transaction — which is how a startup diagnostic becomes log
noise operators filter out.

Note that the compliance mocks in `drizzle.test.ts` supply all four operators
deliberately. Omitting them there did not make those paths fail, it made them
never run, so the whole matrix certified the degraded branch while the shipped
one was dark outside the Docker e2e tier.

---

## 5. Dialect divergence

### 5.1 The comparison table

| Concern | Postgres | MySQL | SQLite | Adapter behaviour |
| --- | --- | --- | --- | --- |
| JSON columns | `jsonb` | `json` | `TEXT` | `json: 'native'` for pg/mysql, `json: 'string'` for sqlite. Read path accepts both shapes on all three. |
| Upsert | `onConflictDoUpdate({ target })` | select-then-branch | `onConflictDoUpdate({ target })` | `_upsert`, `index.ts` |
| Insert-or-skip | `.values().onConflictDoNothing()` | `.values().onDuplicateKeyUpdate()`, setting each column to itself | `.values().onConflictDoNothing()` | `_insertOrSkip`, `index.ts` |
| `RETURNING` | yes | **no** | yes | `assignRoleMany` / `revokeRoleMany` return `null` on MySQL |
| Unique over NULL scope | `NULLS NOT DISTINCT` | `(coalesce(scope,''))` index | two partial indexes | schema, not adapter |
| Partial indexes | yes | **no** | yes | MySQL indexes are unfiltered |
| Enum for `algorithm` | `pgEnum` | `mysqlEnum` | `text` + CHECK | SQLite-only CHECK, allow-listed in the parity test |
| GIN on JSON | yes | no | no | pg-only indexes, allow-listed |
| CHECK constraints | enforced | 8.0.16+ only | enforced | below 8.0.16 MySQL parses and ignores them |
| Timestamp precision | `timestamptz` (µs) | `datetime(3)` (ms) | `integer` epoch ms | see §5.4 |
| `infinity` timestamps | yes | no | no | custom column type, pg only |
| Identifier length | unbounded `text` | `varchar(191)` | unbounded `text` | a longer value is refused before the write, see §5.5 |
| Id comparison | role and policy ids and scopes exact; subject ids as the column compares | `utf8mb4_0900_bin`, MySQL 8.0.17+; every id exact | as on Postgres | the adapter compares again in JavaScript, see §5.5 |

### 5.2 Why MySQL upserts by hand

MySQL has no `ON CONFLICT`, and its `onDuplicateKeyUpdate` fires on *any*
unique-index violation rather than only the one you named. A blanket
`onDuplicateKeyUpdate` would therefore let a row with a fresh `id` that
collides on some *other* unique index silently overwrite that unrelated row —
id included — where the `target`-scoped `onConflictDoUpdate` on pg/sqlite
throws, because the conflict is not on the column it was told to expect. So on
MySQL the adapter probes by `target` first and issues a plain `UPDATE` or a
plain `INSERT` (`index.ts`), and a genuine secondary-index collision
surfaces as a thrown duplicate-entry error, matching the fail-closed behaviour
of the other two. The probe is `_selectExact(..., 'refuse')`: while another
spelling of the id is stored, the save throws `reason: 'collides'` instead of
saving over that row or storing one next to it (§5.5).

On the shipped schemas that collision cannot arise: `iam_policies` and
`iam_roles` carry a primary key and no other unique index (§2.1). What the
branch protects today is a consumer table that declares a secondary unique index
of its own, which `config.tables` allows — and the shipped schemas regaining one,
which would bring the silent-overwrite behaviour back with no change to the
adapter.

Consequence for the caller: the MySQL upsert is a read-then-write, so two
concurrent `saveRole` calls for the same new id can both see nothing and both
insert. The primary key rejects the loser — loudly, which is the right failure —
but it is a failure a pg/sqlite deployment does not see.

### 5.3 `RETURNING`, and what `null` means

`assignRoleMany` and `revokeRoleMany` report *which input rows this statement
actually changed*, by reading the rows back off the same write via `RETURNING`
and matching them against the request with `creditWrites`
(`src/core/batch/batch.ts`). MySQL has no `RETURNING` on either statement, so
both methods return `null` there.

`null` is not "nothing was written". Both suites pin this
(`drizzle.test.ts`, `mysql dialect` block): the grants land, and `null` says the
driver cannot name which of them were new, so the engine leaves `changed` off
the outcome rather than guessing. Finding out would cost a second round trip for
an answer nobody asked for.

Crediting is per statement, so two batch rows asking for the same grant credit
one index, the first. A subsuming revoke (a row with no `scope`, which revokes
the role everywhere) is credited before the scoped rows, whichever comes first
in the batch, so it credits itself rather than the narrower row it already
covers. Up to 6.0.0 a scoped row listed before it took the credit. A grant that
`RETURNING` names in another spelling of its subject, role or scope, as a
`citext`, `collate nocase` or `uuid` column hands it back, is credited by the
column's own comparison. A large batch is split into statements, 250 grants to
a revoke and as many rows to an insert as the dialect's bound-parameter limit
allows (32,766 on SQLite, 65,535 on Postgres and MySQL), and each is credited
on its own.

### 5.4 Timestamps

Three storage shapes reach `epochMs` (`index.ts`), which normalises them:
`Date` → `getTime()`, string → `new Date(...)`, and a non-finite number passed
through as itself. `_isActive` (`index.ts`) then answers
`[startsAt, expiresAt)` — inclusive lower bound, exclusive upper, pinned to the
millisecond by the fake-clock cases in
`drizzle-assignment-expiry-attributes.test.ts`.

A bound that does not read (`boundMs`) throws `IAM_DRIZZLE_TIMESTAMP_UNREADABLE`,
so the read fails and the check is denied, on every dialect. Up to 6.0.0 it read
as "row inactive", which lifted a ban as well as an allow, and for good. A
hand-written forever does it: `'infinity'` or INT64 max in a SQLite `integer`
column, a zone-less text that a `datetime` column of your own cannot place, or
a MySQL zero date. Write a real date or `NULL`. On Postgres the schema reads a
`timestamptz` only as DateStyle `ISO` prints it, the default, and refuses
`German`, `Postgres` and `SQL` text the same way: those name the zone, and one
name can stand for several zones. Up to 6.0.0 `new Date` read that text, so
`SQL` under DMY swapped the day and the month and a grant that had ended read
as live.

A write refuses a bound before the year 1 or from the year 10000 with
`IAM_ASSIGN_WINDOW_INVALID_DATE`, since no dialect keeps one, and so a bound with
milliseconds on a window column of your own that keeps whole seconds, such as
drizzle's `integer({ mode: 'timestamp' })`, a Postgres `timestamp(0)` or a MySQL
`datetime` with no fraction, which would move it by up to 999 ms. That refusal
names the step the column keeps in `meta.unitMs`: `1000` for whole seconds, `100`
for `datetime(1)`, `10` for `datetime(2)`. The adapter reads it from the column:
drizzle's `timestamp` mode, or a fraction in its SQL type, and on MySQL a
`datetime` or `timestamp` with none.

On MySQL `created_at` and `updated_at` default to `UTC_TIMESTAMP(3)`, since
drizzle writes and reads a `datetime` as UTC. Up to 6.0.0 they defaulted to
`CURRENT_TIMESTAMP(3)`, the session's local time, so on a host not on UTC a
row's `created_at` was off by the zone while the `updated_at` drizzle sets was
not. Regenerate the migration to set the new default; rows written before keep
the time they got.

The precision differences are real but rarely load-bearing: `datetime(3)` and
SQLite's epoch-ms columns both hold milliseconds, and the engine compares in
milliseconds. Postgres's microseconds round-trip fine and are simply finer than
anything the adapter reads.

**`infinity` is the divergence that matters.** Postgres spells "never expires"
as `expires_at = 'infinity'`, and node-postgres parses it to the JS number, not
a `Date`. Drizzle's own `timestamp()` maps every driver value through
`new Date(...)`, and `new Date('infinity')` is an Invalid Date —
indistinguishable from a genuinely corrupt column, which the adapter refuses as
unreadable. A grant written to mean *always* would fail every read of its
subject: a wrong DENY on the exact value an operator writes to prevent one. So
the pg schema declares a `customType` (`pg.schema.ts`) that keeps
`±Infinity` as numbers; the SQL type is unchanged, so this is not a migration.
The comparisons then give all four spellings the right answer with no special
case: `now < -Infinity` is false, so a `-infinity` start has always begun;
`now >= Infinity` is false, so an `infinity` expiry never lapses.

`boundMs` uses `Number.isNaN`, not `!Number.isFinite`, for exactly this reason
(`index.ts`): only an *unreadable* bound is refused. `±Infinity` is readable.

MySQL and SQLite have no infinity value. On those dialects, "never expires" is
`NULL`, which the same code already handles.

### 5.5 What a MySQL deployment must do differently

- Every identifier column is `varchar(191)`. The adapter refuses a subject id,
  role id, policy id, scope, actor, name or description longer than its column
  before it writes, with `IAM_ENGINE_PARAM_INVALID` and `reason: 'too-long'`
  (`_assertFits`, `index.ts`). It counts code points, as MySQL does, and reads
  the limit from the column's SQL type, so `text` columns, which pg and sqlite
  ship, have none. On pg a policy or role id over 2,692 bytes of UTF-8, the
  largest btree key, is refused too, and so is a role scope, which `idx_iam_roles_scope` indexes
  (`shared/store-limits.ts`). A grant whose subject id, role id and scope pass
  2,667 bytes together is refused with `name: 'subjectId, roleId, scope'`
  (`iamAssertPgGrantKeyFits`), since one entry of the grant's unique index holds
  all three; Prisma on Postgres and CockroachDB runs the same check. `assertWritableId`
  and `assertWritableRow` run the same checks for `import`, before its first
  write.
  Before 6.1.0 the grant insert was `INSERT IGNORE`, which kept the first 191
  characters instead, and MySQL cuts trailing spaces past the limit even in
  strict mode. 191 is the usual `utf8mb4` index-length ceiling; widen it only if
  your index limits allow.
- Every id and scope column uses `utf8mb4_0900_bin`, which needs MySQL 8.0.17.
  MySQL's default, `utf8mb4_0900_ai_ci`, ignores case and accents, so before
  6.1.0 `ALICE` read the grants of `alice` and saving `ADMIN` overwrote `admin`.
  A database whose default is `utf8mb4_unicode_ci` or `utf8mb4_general_ci`
  ignores trailing spaces too, so there `alice ` did the same, and a trailing
  space is enough for the lockout below.
  `utf8mb4_bin` is not enough: it ignores trailing spaces. On MySQL the adapter
  also keeps only rows whose ids are exactly the ones asked for (`_selectExact`,
  `_subjectAssignmentRows`, `isGrantAt`, all behind `_exactIds`), so a table not
  yet migrated cannot hand one subject another's rows. `_selectExact` takes what
  to do with a row of another spelling. `'skip'` leaves it out, for `getRole`,
  `getPolicy` and `_roleIsStored`. `'refuse-alone'` throws
  `IAM_ENGINE_PARAM_INVALID` with `reason: 'collides'` when no exact row is
  stored, for the attribute read, whose empty bag would pass a deny on
  `suspended`. `'refuse'` throws whenever one is stored, for the upsert,
  `deletePolicy` and `deleteRole`: their `WHERE` compares as the column does, so
  it would reach that row too, and a delete would leave the edges that name it.
  Half of a surrogate pair is not another spelling: MySQL keeps it as U+FFFD, so
  for `'refuse'` the row kept as `r\uFFFD` is the row of `r\uD800`
  (`iamIsSameStoredId`), as it is for Prisma's `_findExact`.
  `updateAssignmentScope` reads both scopes the same way (`_grantAt`, §7.5) and
  refuses a grant of another spelling at either one. Revokes are not checked:
  until the migration runs, `revokeRole` and `revokeRoleMany` remove the grants
  of every spelling, and a revoke of a role that a deny targets, such as
  `banned`, gives access, so revoking the ban of `ALICE` lifts the ban of
  `alice` too. Run the migration before you rely on a revoke by one spelling.
  The exact read has no `LIMIT 1`, so a table
  of your own without the key still finds the exact row among other spellings.
  The migration is on the Drizzle page, under "Upgrading MySQL to exact ids". A
  number column of your own still matches: `iamIsExactId` compares it as its
  decimal text.
- Role ids, policy ids and scopes are compared exactly on every dialect,
  whatever the column, as the engine compares them (`_selectExact`,
  `_findAssignment`). On a `citext`, `collate nocase` or `uuid` column of your
  own, a grant at `ORG-1` while the same grant is stored at `org-1` is refused
  with `IAM_ENGINE_PARAM_INVALID` and `reason: 'collides'`, and a row the
  database stored in another spelling, as a `uuid` column stores `ABC` in lower
  case, is deleted again and the write refused the same way. Up to 6.0.0 such a
  grant was stored folded and reported done, while a check at the scope written
  never saw it, so a ban did nothing. A policy or role stored only under another
  case reads as absent, and a save or delete under another case is refused. So
  give a `uuid` column lower-case ids.
- Subject ids are compared again on MySQL only. On pg and sqlite the adapter
  takes a subject's rows as the database answers them: the shipped `text`
  columns compare exactly, and a `citext`, `collate nocase` or integer column of
  your own decides which subject a row belongs to, for reads and writes alike.
  Comparing again in JavaScript there would make a read miss the row that
  `onConflictDoUpdate` then overwrites, so a write under another case would
  replace a bag holding `suspended: true`.
- On MySQL, until the migration runs, the `'refuse-alone'` read can lock a
  subject out. Every check reads the subject's attributes, so a subject with no
  bag of its own is denied every check, RBAC-only ones too, while a bag is stored
  under another spelling of its id, and its own `setSubjectAttributes` is refused
  by the same read. Where people choose their ids, another user can cause that by
  having a bag stored under such an id. Reading that bag as the subject's is the
  bug 6.1.0 fixes, and reading none could skip a deny, so the refusal stays, and
  the migration is what ends it: run it before the upgrade or in the same deploy.
  Deleting the other bag is no safe way around it: the app may store it again,
  and until then a deny that tests it no longer applies to the other subject.
- After the migration a bag belongs only to the id it is stored under. 6.0.0
  wrote the attributes of two subjects whose ids differ only in case or accents
  to one bag, so it may hold a `suspended` the app set for the other subject,
  and after the migration that flag no longer applies to that subject. The app
  sets both bags again from its own records right after the migration, deny
  attributes first, as step 1 of "Upgrading MySQL to exact ids" on the Drizzle
  page says.
- `description` is `varchar(1024)`, where pg and sqlite are unbounded text.
- The shipped schema needs 8.0.17, so its CHECKs are enforced. On a table of
  your own on MySQL below 8.0.16, every `ch_*` CHECK is parsed and ignored, so the
  database stores what it would otherwise reject. On `iam_assignments` the adapter
  still refuses an empty scope (`iamAssertAssignableScope`; a scope of only spaces
  passes) and `startsAt >= expiresAt` (`iamAssertValidAssignWindow`). A blank
  *subject id* has no adapter-side guard, so on MySQL below 8.0.16 nothing rejects
  one. A direct SQL write or a migration import bypasses both guards.
- `assignRoleMany` / `revokeRoleMany` return `null`, so the engine reports
  `ok: true` per row with no `changed` field.
- The upsert races as described in §5.2.

### 5.6 What a SQLite deployment must do differently

- Set `json: 'string'`. Nothing checks it for you.
- The `algorithm` column is plain `text` with a CHECK, so a hand-written
  migration that omits `ch_iam_policies_algorithm_valid` will store an invalid
  algorithm. It is caught on read — `_safeParsePolicy` refuses the row and the
  read throws — which is a much more expensive place to find out.

---

## 6. The read path

### 6.1 A bad row is refused, policy or role

Every adapter in the package does this, and it is the single most important
thing to know about operating these tables.

```ts
// src/adapters/drizzle/index.ts - _safeParsePolicy
this._reportPolicyError(new Error(`Invalid policy "${row.id}": ${issues}`), row.id)
throw iamUnreadablePolicy('drizzle', row.id, issues)
```

That is `IAM_UNREADABLE_POLICY`, with `{ adapter: 'drizzle', policyId, detail }`
in `meta`, where `detail` is what the validator said. `_safeParseRole` does the
same with `IAM_UNREADABLE_ROLE` and `{ adapter, roleId, detail }`.

One unreadable row therefore fails **every** read of its table and the engine
denies everything until it is repaired. That cost is the point. A dropped policy
may have been the rule saying NO, and under `policyCombine: 'and'` even an
allow-only policy votes deny when none of its rules match — so there is no
subset of policies an adapter can safely drop without knowing a combine mode it
cannot see.

A dropped role looks harmless, because a role only grants. It is not: a deny can
select on a role's *id*, through `targets.roles` or a `subject.roles contains`
condition, and dropping the row takes that id, or the ids it inherits, out of
what the subject holds. The deny stops applying while the grants from the
subject's other roles stand. Until 5.11.0 the adapters did drop it.

`getPolicy` and `getRole` on a corrupt row throw rather than returning `null`.
`null` is the answer for a row that is not there, and a corrupt row must not be
able to impersonate a deleted one.

Both halves of the parse are covered: a JSON column that will not parse, and a
column that parses into the wrong shape. The second is the nastier one —
`rules: '[]'` stored as a raw string reads loosely like a policy with no rules,
which under `deny-overrides` is a policy that denies nothing.

### 6.2 Row shape: absent keys, not `undefined` ones

`_safeParseRole` omits `description`, `inherits`, `scope` and `metadata` rather
than setting them to `undefined`:

```ts
...iamOmitNullishField('description', row.description),
...(Array.isArray(inherits) && inherits.length === 0 ? {} : { inherits }),
```

A key holding `undefined` is still a key: `Object.keys` lists it,
`JSON.stringify` drops it, and `toEqual` ignores it — so "does this role have a
description" got three different answers depending which one the consumer asked,
and a role saved as `{id, name, permissions}` read back from Postgres with seven
keys and from memory with three. An empty `inherits` is dropped because that is
what the column's `'[]'` default produces for a role saved without one. Anything
else, *including a value that is not an array*, is passed straight to
`parseRoleRow` to refuse — a corrupt column must not be normalised away.

Prisma's `toRole` (`prisma/index.ts`) applies the identical rule, and
`prisma.test.ts` pins the round trip: a role saved as three keys comes back as
exactly those three.

### 6.3 Subject attributes: corruption is not emptiness

`getSubjectAttributes` returns `{}` only when there is **no row**. A row that
exists and holds anything other than a JSON object of scalars, arrays of scalars
and flat records of scalars throws `IAM_ATTRIBUTES_CORRUPT` (`{ adapter, subjectId, reason }`). `reason` is
`'parse-failed'` when the text is not JSON, or gives a key twice in one object, and `'not-object'` otherwise.
On Drizzle every JSON column read as text goes through `readJsonColumn`, which refuses text that gives a key
twice (`iamDuplicateJsonKey`, `shared/rows.ts`), so a policy or role row holding one is unreadable.
A grant's bag that does not read, for that or any other reason, throws the same `IAM_ATTRIBUTES_CORRUPT`
from `getSubjectScopedRoles`, so the engine denies the subject; up to 6.0.0 it was dropped and the grant kept,
which a deny on the grant's `suspended` missed. `JSON.parse` keeps the later of two equal keys, where SQLite's
`json_extract` and `json_set` act on the first.

There is deliberately no `data === null → {}` short circuit (`index.ts`).
`data` is `NOT NULL` in all three shipped schemas, so a row that exists cannot
carry an absent value — a `null` arriving here is `'null'::jsonb`, a stored
value, and the shape an import or a hand-written migration produces from a
missing field. Answering `{}` for it read as "this subject has no attributes"
and silently retired every deny rule that tests one; Prisma's adapter threw on
the identical row. Arrays, numbers, booleans and strings are refused the same
way. The error never carries the column value — that is pinned by a test, because
errors reach operator logs.

`setSubjectAttributes` reads-merges-writes. A corrupt existing bag is reported
through `onPolicyError` (drizzle) or `console.warn` (prisma), and then the write
is refused with `IAM_ATTRIBUTES_CORRUPT` and writes nothing, unless the bag is an
object whose only fault is some keys that do not read, such as a nested value
6.0.0 stored, and the call names every such key. That call repairs the bag and
keeps every key that reads (`iamRepairableAttributes`). A bag that does not
parse, or is no object, is repaired by hand. Up to 6.0.0 the write merged onto
`{}`, so a write of any key dropped what the bag held, a `suspended` among it,
and the subject was let in.

A read that fails for another reason, such as a dropped connection, rejects and
nothing is written too, because merging onto `{}` would replace the subject's
whole bag with the keys in this call. The redis adapter draws the same line
([`adapters-runtime.md`](./adapters-runtime.md) §6.4). On drizzle's
`withReplicas` the read goes to `$primary`, as every read a write depends on
does. On Postgres with a `jsonb` column and `json: 'native'`, the drizzle merge
runs in the upsert itself (`data || the new keys`), so a write racing this one,
a subject's first bag included, keeps its keys. On MySQL, SQLite and Prisma it
is a read and then a write, and a write landing between them is lost; run such
writes in a serializable transaction of your own where they can race.

Both adapters run `iamAssertAttributesParam` first, so a non-object `attrs`
throws `IAM_ATTRIBUTES_INVALID` before anything is written. Before that guard
existed, `setSubjectAttributes(id, 'abc')` spread into per-character keys and
wrote `{0:'a',1:'b',2:'c'}` on the two SQL adapters while the other four threw.
The guard also refuses a bag the read would refuse or give back as other values:
one that is not plain data (`'not-plain'`), a value nested deeper than a flat
record of scalars, `undefined`, a `Date` or a list with a hole (`'not-storable'`),
and `NaN` or `Infinity` (`'not-finite'`), which JSON keeps as `null`. Up to 6.0.0
a nested value was written, the next write read the bag as corrupt and merged
onto `{}`, and a deny attribute written before it, such as `suspended`, was gone.
Drizzle's `assignRole` and `assignRoleMany` run the same guard on a grant's
`attributes`.

### 6.4 Per-grant assignment attributes

`iam_assignments.attributes` is surfaced onto each `IScopedRole` from
`getSubjectScopedRoles`. Corruption there drops **just the field**, reported and
not thrown (`_parseAssignmentAttributes`, `index.ts`) — unlike subject
attributes, a bad value here should not fail the whole role list. A clean row
for the same subject is unaffected. The key is omitted entirely when the column
is NULL, and an empty object `{}` is surfaced as `{}` rather than treated as
absent.

`row.id ?? row.subjectId` is used as the report's `rowId`, for a table of your own
that has no `id`.

---

### 6.5 Text that is not well-formed

node-postgres, mysql2, `node:sqlite` and better-sqlite3 each write half of a
UTF-16 surrogate pair on its own, such as `'\uD800'`, to a text column as U+FFFD
(bytes `EF BF BD`), and send a lookup by such text the same way. So `x\uD800`, `x\uDBFF` and `x\uFFFD` are one `subject_id`, one `role_id`
or one `scope` to the database, and each reads what was written for the others.
`bun:sqlite` writes such a half as its three WTF-8 bytes, `ED A0 80` to
`ED BF BF`, which every SQLite driver reads back as three U+FFFD, so a row 6.0.0
wrote through it lists under an id no bind of that id reaches.
A JSON column is another matter: Postgres `jsonb` refuses the escape
`JSON.stringify` writes (`22P02`), MySQL `JSON` refuses it
(`ER_INVALID_JSON_TEXT`), and SQLite keeps it in its text.

In 6.0.0 that let a check for `x\uD800` read the roles, scoped roles and
attributes of `x\uFFFD`, and allow what they allow. Two policies whose ids
differ only in such a half were one row, so saving the second replaced the first,
deny or not. On SQLite, a policy that targets `r\uD800` kept that text in its
JSON, while the role and its grants were kept as `r\uFFFD`, so the deny reached
none of the role's holders. On Postgres and MySQL that policy failed at save.

The adapters do not refuse such text themselves. The engine does, for every
adapter, as the core-engine reference says: a check for such a subject id
denies with `IAM_VALIDATION_FAILED` before the adapter is asked, `engine.admin`
refuses it on a grant and on `setAttributes`, and a load refuses a stored row
with such text where a store compares it, so every check denies until the row
is saved again. A write refuses a row with such text anywhere in it, keys
included, and with U+0000: the engine's `savePolicy`, `saveRole` and `import`,
and each adapter's own `savePolicy` and `saveRole`, through
`iamAssertSavablePolicy` and `iamAssertSavableRole` (`assertStorableRow`, in
`src/shared/storable.ts`). A description with such text, refused by `jsonb` or
`JSON` at the write, stopped a 6.0.0 import at that row, with the allows before
it written and the denies after it not. The same check refuses a `version`
outside an `integer` column or below 1, a blank `name` or role `scope`, which the
schemas' checks refuse, and `NaN` or `Infinity`, which JSON keeps as `null`.
That check does not know a schema's column sizes. The Drizzle adapter's own
`_assertFits` refuses an id, a scope, an actor, a name or a description longer
than its column, 191 characters on MySQL and 1,024 for a description, with
`reason: 'too-long'` before a save, a grant, a scope move or
`setSubjectAttributes` writes. On MySQL a save also refuses a `JSON` column
nested deeper than the 100 levels MySQL keeps, with `LIMIT_EXCEEDED` at the
column, and a save, a grant's `attributes` and `setSubjectAttributes` refuse a
number with more than 15 significant digits, or one that needs a power of ten
past 10^22 either way, unless it is a whole number below 2^63
(`iamKeepsJsonNumber`, `shared/store-limits.ts`). A whole number from 2^63 up
to 1e21, which JavaScript writes with no exponent, is refused whatever its
digits; up to 6.0.0 one whose digits end in zeros, such as 1e20, passed.
Within those bounds a double parse is one correctly rounded step; past them no
run has shown MySQL or Prisma keep the number, so it fails closed. `setSubjectAttributes` checks the
merged bag too, since it writes stored numbers again. MySQL's JSON parser kept
1 - 2^-53 as 1, so a deny on `lt 1` let the subject through. Prisma refuses the
same numbers on every provider, since its query engine parses `Json` before the
database and rounds some 17-digit doubles to a neighbour. Prisma refuses the same on MySQL, or on a provider its client does not
name, with 191 characters for every text value, in `assertWritableRow`, which
`import` asks before its first write with the import's actor; its own saves
leave that to MySQL.
Revokes and deletes still take such ids. The
database looks them up as U+FFFD, so `revokeRole('x\uD800', ...)` also takes the
grant away from `x\uFFFD`. `deleteRole('r\uD800')` deletes the role kept as
`r\uFFFD`, and the `inherits` edges that name it in either form go with it, as
`deleteRole('r\uFFFD')` takes an edge 6.0.0 kept as `r\ud800` in SQLite's JSON.
6.0.0 left those edges, so a role saved again as `r\uFFFD` was inherited again.
On SQLite `revokeRole`, `revokeRoleMany`, `deleteRole`, `deletePolicy` and
`updateAssignmentScope` (both scopes) by an id that holds U+FFFD or is not well-formed also reach each row whose bytes read
back as that id, or were written from it (`_asListed`, `wtf8.ts`): one more
read of `hex()` of the column, only for such an id. A call whose `WHERE` then
reaches two stored forms of one id is refused before it writes
(`_assertOneForm`, `iamRefuseOtherSpelling`); for a move, over the rows at both
scopes together. `deleteRole` also takes an
`inherits` edge holding a half that reads back as the id, while no role is
stored under that edge's bytes (`_edgeKeptAs`), so a run after a failed sweep
takes it and an edge to another role bun:sqlite wrote stays. `revokeRoleMany` credits a returned row whose ids read back
as the asked ones would (`readsBackAs`), so a grant kept as U+FFFD, or as
`bun:sqlite` wrote it, reports `changed: true`.
Calling the adapter directly skips these checks.

A 6.0.0 store can hold grants and attributes written under such a subject id,
which the U+FFFD form of the id now reads, and grants in a scope written that
way, which a request in the original scope missed. The engine now refuses such
a request. Stop every 6.0.0 process that writes to these tables before you look,
since it can write such a row again. To find them, look for U+FFFD in the id
and scope columns:

```sql
-- Postgres
SELECT subject_id, role_id, scope FROM iam_assignments
WHERE strpos(subject_id || role_id || coalesce(scope, ''), U&'\FFFD') > 0;
SELECT subject_id FROM iam_subject_attrs WHERE strpos(subject_id, U&'\FFFD') > 0;
SELECT id FROM iam_policies WHERE strpos(id, U&'\FFFD') > 0;
SELECT id FROM iam_roles WHERE strpos(id || coalesce(scope, ''), U&'\FFFD') > 0;

-- MySQL, on the bytes, so no collation can stand in for U+FFFD
SELECT subject_id, role_id, scope FROM iam_assignments
WHERE LOCATE(UNHEX('EFBFBD'), CAST(CONCAT(subject_id, role_id, COALESCE(scope, '')) AS BINARY)) > 0;

-- SQLite; the GLOB finds what bun:sqlite wrote
SELECT subject_id, role_id, scope FROM iam_assignments
WHERE instr(subject_id || role_id || coalesce(scope, ''), char(65533)) > 0
   OR hex(subject_id || role_id || coalesce(scope, '')) GLOB '*ED[AB]*';
```

Run the same test on `iam_subject_attrs`, `iam_policies` and `iam_roles` for
MySQL and SQLite, the GLOB included. The GLOB can also list a row without such
bytes, where the hex digits of two characters line up; look at its `hex()` to
tell. A U+FFFD that your own ids hold on purpose is fine. One that came from
half of a pair names a subject, role or scope that the request still sends the
original way, so give its grants to a well-formed id and revoke the old ones. On
SQLite, also look for the escape in the JSON columns, which a load now refuses
when it is in a target, a scope, an `inherits` edge or a condition.
`JSON.stringify` writes only half of a pair as an escape that starts `\ud`:

```sql
SELECT id FROM iam_policies WHERE targets LIKE '%\ud%' OR rules LIKE '%\ud%';
SELECT id FROM iam_roles WHERE inherits LIKE '%\ud%' OR permissions LIKE '%\ud%';
```

### 6.6 U+0000, and a leading U+FEFF or U+FFFE

Two SQLite drivers hand back another text than they were given. Node's
`node:sqlite` binds a text whole but reads a text column back only up to its
first U+0000, so in 6.0.0 a grant at `acme\u0000x` read back as one at `acme`
and was honored there. `bun:sqlite` drops a U+FEFF or U+FFFE at the start of a
text it binds, swapping the bytes of the rest for U+FFFE, so a check for
`\uFEFFbob` read the grants and attributes of `bob` with no write. It keeps
one past the start. better-sqlite3 keeps all of them, and Postgres refuses
U+0000.

`assertWellFormedId` (`src/shared/well-formed.ts`) refuses U+0000, and a U+FEFF
or U+FFFE at the start, in an id or a scope, through `isKeepableText`, with a
message of its own. It runs for a
grant, the target of a move, `setAttributes`, `getAttributes` and the load of a
subject, and the drizzle adapter's `_assertGrantFits` runs it for its own
`assignRole` and `assignRoleMany`. `assertStorableRow` refuses a U+FEFF or
U+FFFE at the start of a policy's or role's `id` and a role's `scope`, the text a SQL store
keeps in a column of its own. Revokes, deletes and the scope a move starts from
are lookups that skip it, so a grant 6.0.0 stored is revoked by its exact text.
On `node:sqlite`, read that text with `cast(scope as blob)`:

```sql
SELECT subject_id, role_id, hex(scope) FROM iam_assignments WHERE instr(cast(scope AS blob), x'00') > 0;
```

## 7. Writes

### 7.1 Guards that run before any SQL

| Guard | Applies to | Refuses |
| --- | --- | --- |
| `iamSavablePolicyCopy` / `iamSavableRoleCopy` | `savePolicy`, `saveRole` | anything the read path would later refuse, checked on the copy that is serialized, a copy that lost a key the row shows, such as a getter of a class, a row no copy can be made of, and a value JSON cannot write, such as a `bigint` in `metadata` |
| `iamAssertAssignableScope` | `assignRole`, `revokeRole`, `updateAssignmentScope` (both ends), both batch methods | `''` always; `'*'` on a grant (not on a lookup) |
| `iamAssertValidAssignWindow` | drizzle `assignRole`, `assignRoleMany` | `startsAt >= expiresAt`, and any `Invalid Date` |
| `iamAssertNoAssignOptions` | **prisma** `assignRole` | `startsAt`, `expiresAt`, `attributes` |
| `iamAssertAttributesParam` | `setSubjectAttributes`, and drizzle `assignRole` and `assignRoleMany` for a grant's `attributes` | a payload that is not a plain object, one carrying a `__proto__` key, and a value no store keeps as it is: nested past a flat record of scalars, `undefined`, a `Date`, a list with a hole, `NaN` or `Infinity` |

`''` is refused because five of the six adapters accepted it and produced five
different outcomes. `'*'` is refused on a grant because a scoped assignment is
matched *literally* — `assignRole(u, r, '*')` beside a role declared
`scope: '*'` is the obvious move and does not mean the same thing; the row lands,
the call reports success, and the grant answers only a request whose own scope is
the string `"*"`. Lookups are exempt so an operator can still delete `'*'` rows
written before the guard existed.

`updateAssignmentScope` was the one write path this guard did not cover, on all
four adapters that implement it. It took `''` and `'*'` as the destination and
answered `true`, so the operator was told the grant had moved while it sat under
a scope no request can name — a silently dead grant, and a row the adapter's own
`assignRole` refuses. The engine's admin layer already guarded both ends, so the
hole was reachable only by driving an adapter directly, which the compliance
suite and every published adapter constructor do.

Batch guards run over the **whole** batch before the first write. A batch with
one bad row is refused entirely rather than half-applied — a partially-applied
revocation is the worse of the two outcomes.

### 7.2 `assignRole`

Insert-or-skip. An exact repeat of a held `(subject, role, scope)` is a no-op,
matching every other adapter. On drizzle a grant the subject holds, active or
with its start still ahead, keeps its window and its attributes: a call with the
same `startsAt`, `expiresAt` and `attributes` is a no-op, and one that asks for
anything else throws `IAM_ASSIGN_GRANT_HELD`, names the fields in `meta.fields`,
and writes nothing. An option the call leaves out asks for none. Only a grant
whose end has passed is deleted first, so the new grant takes its place. Up to
6.0.0 the insert skipped the held row and reported success, so a grant cut short
kept granting, and a grant not yet started was deleted and written again with
whatever window the next call named. A table that has no `startsAt`,
`expiresAt` or `attributes` column refuses a grant that asks for one, and so
does a grant with `attributes` and no scope, with
`IAM_ASSIGN_OPTIONS_UNSUPPORTED` before any write; up to 6.0.0 the value was
dropped.

An unknown `roleId` is refused three ways. The adapter looks the role up before
it writes (`_roleIsStored`), since SQLite checks a foreign key only on a
connection that turns the checks on, and again after (`_refuseIfRoleGone`): a
role deleted in between is refused with `IAM_ROLE_NOT_FOUND`, and its grants go.
Where the key is checked, `fk_iam_assignments_role` refuses the insert too, and
`_refusingUnknownRole` (`index.ts`) translates the driver error into
`IAM_ROLE_NOT_FOUND`, keeping it as `cause`: drizzle buries the constraint on
`.cause` under a `Failed query: <sql>` message, so without the translation an
operator sees the statement and never the reason. `iamIsForeignKeyViolation`
walks the cause chain and matches on the constraint text (portable across all
three drivers) plus Postgres's SQLSTATE `23503`.

`opts.actor` is written to `created_by` **by spread**, so an insert against a
table that predates the column names no such column unless an actor is supplied.

An admin write over HTTP names an actor when `authorize` returns a string, or
when `getMutationActor` maps its answer to one; see `server.md` §7.6. Until
both were wired these columns were null for every request-driven write, and
`admin.import` left them null even when the caller named an actor.

### 7.3 `assignRoleMany` and the column list

Checks every row against the grants held before its first write, as
`assignRole` does, so a refusal leaves the batch unwritten, and two rows of one
grant that ask for different windows are refused the same way. It clears the
rows whose end has passed, then runs one multi-row insert per chunk (§5.3). A
role deleted while the batch runs makes it throw `IAM_ROLE_NOT_FOUND`: on
Postgres and SQLite the rows it wrote are deleted first, and on MySQL, which
names no rows it wrote, the grants of the other roles stay.

The batch runs in one transaction of the adapter's own on Postgres and MySQL, a
savepoint inside one of yours (`_atomically`), so a check sees all of it or
none. Inside it each role is read with a lock, `FOR SHARE` on Postgres and
`FOR UPDATE` on MySQL, so a `deleteRole` made meanwhile waits for the commit and
takes the batch's grants with it; the roles are read again after the commit
(`_refuseIfRoleGone`). Where no transaction opens, on SQLite, whose
better-sqlite3 and `bun:sqlite` drivers refuse an async callback, and on a
driver that opens none, such as neon-http and the Postgres proxy, a batch in
more than one statement that gives one subject more than one role is refused
before any write with `IAM_ENGINE_BATCH_NOT_ATOMIC`, and on MySQL so is any batch
of more than one row. On a transaction of yours, through `withClient(tx)`, it
runs. One subtlety worth stating: a multi-row insert builds its
column list from the value objects, so if *any* row names an actor, **every** row
carries `createdBy` — `null` where it has none (`index.ts`). Otherwise no row
carries the column at all.

### 7.4 `revokeRoleMany`

With `ops.or`, one `DELETE` for each 250 rows whose `WHERE` is an OR of the
per-triple conditions. Without it, one `DELETE` per row — same rows removed,
more statements. It runs in one transaction as `assignRoleMany` does (§7.3), with
the same refusal where none opens. `engine.admin.revokeRole` goes through it with
one row, so its event carries `changed` on Postgres and SQLite. A row with
no `scope` revokes the role in every scope; a scoped row revokes only its own,
and `''` is a scope like any other, distinct from the unscoped row's `NULL` (and
refused by the scope guard anyway).

### 7.5 `updateAssignmentScope`

Moves a grant to a different scope with one `UPDATE`, preserving the row's `id`
and `created_at` instead of delete + create. Returning `false` means "no such
grant", judged by the write, so a move that a revoke raced answers `false` too,
and the engine then writes nothing. Only for an adapter that has no
`updateAssignmentScope` at all does the engine move a grant itself, as a grant at
the new scope and then a revoke at the old one.

Drizzle (`index.ts`):

1. Without `ops.isNull`, throw `IAM_ENGINE_INVALID_CONFIG` (`field: 'ops.isNull'`)
   — the unscoped case needs `IS NULL`. Up to 6.0.0 this returned `false`.
2. On Postgres and MySQL, open a transaction (a savepoint inside one of yours)
   whose reads lock the rows they find (`FOR UPDATE`). SQLite, and a driver whose
   `transaction` refuses, such as neon-http, open none: run the move inside
   `engine.withTransaction` there to make it atomic.
3. Select the source row. Absent → `false`. A move to no scope of a grant that
   holds attributes throws `IAM_ASSIGN_OPTIONS_UNSUPPORTED`, since no read returns
   them.
4. Unless both scopes are the same, select the rows at the target. A held one,
   active or with its start still ahead, with the same `startsAt`, `expiresAt`
   and `attributes` as the source → delete the *source*, keep the target and
   return `true`. A held one that differs → throw `IAM_ASSIGN_GRANT_HELD`, naming
   the fields, and write nothing. A row whose end has passed → delete it by its
   `id` and go on. Up to 6.0.0 the held target took the moved grant's place
   whatever its window, so a ban ending tonight moved onto a grant that never
   ends became that grant.
5. Otherwise `UPDATE ... SET scope = ?`, plus `updated_by` when an actor is named;
   `false` when it touched no row.

At the same scope, step 4 would find the source row itself as the target, so it
is skipped. Before 6.1.0 it was not, and a move to the scope the grant already
had deleted the grant, on every dialect.

A scope column that ignores case finds the source row at the target of a move
from `org-1` to `ORG-1` as well: `citext`, `collate nocase` and a MySQL table
not yet migrated all do. That MySQL table also takes `orgé` for `orge`, and
`org-1 ` with a trailing space for `org-1` where its collation pads, as
`utf8mb4_unicode_ci` and `utf8mb4_general_ci` do. Before 6.1.0 step 4 took it
for a grant already held there, and the move deleted the grant. So step 4 now
tells the rows there from the source row by the grant each one stores: its
subject, role and scope as the row holds them. That is the key
`uq_iam_assignments_subject_role_scope` holds and, on the shipped tables, the
row its `id` names (`isSameStoredGrant`). When the target holds the source row,
the column takes the two scopes for one, nothing there is a conflict, and step 5
moves every row the column puts at the source. That target read has no `LIMIT 1`
on any dialect, so it finds the source row among the rows of a table of your own
without the key. The shipped SQLite key indexes `scope` itself, so it takes the
column's `collate nocase` and holds the grant under one case only. A SQLite
table of your own with a key over `coalesce(scope, '')` instead, as before
5.10.0, can hold it under both cases, since SQLite compares that expression as
bytes. A move between the two cases then fails on that key and writes nothing.

On MySQL both selects read every row the `WHERE` matches, without `LIMIT 1`
(`_grantAt`), and only a row of exactly this grant counts. A row of another
spelling at either scope throws `IAM_ENGINE_PARAM_INVALID` with
`reason: 'collides'` before anything is written, since the `DELETE` and the
`UPDATE` compare as the columns do and would move or delete that grant too. The
source row found at the target does not count. With only another spelling's
grant at the source, the answer is `false`. Half of a surrogate pair in
`fromScope` is not another spelling: MySQL keeps it as U+FFFD, so a move from
`org\uD800` moves the grant kept at `org\uFFFD` (`_grantAt` matches
`'as-kept'`), as Prisma's `updateAssignmentScope` does.

Prisma (`prisma/index.ts`) has no time windows. When the target scope already
holds the grant, it deletes the *source* row and keeps the row at the target, so
the subject holds the grant at every step; otherwise it moves the source row,
with `findMany`/`deleteMany`/`updateMany`. Up to 6.0.0 it deleted the target row
first and then updated the source, so a crash or a check between the two found
the grant at neither scope, and a revoke of the source between them took the
subject's last grant. A call with a stale `fromScope` returns `false` before it
writes anything. An older correction still holds: the target read once guarded
the source row with `NOT: { scope: fromScope }`, and on a nullable column that
is three-valued logic: moving `org-1` to global asked for
`scope IS NULL AND NOT (scope = 'org-1')`, whose second half is `NULL` for
exactly the rows the first half selected. The global row was never deleted, the
update left two of them, and which reading Prisma emitted for `NOT` had varied
across client versions. The clause is gone; the two scopes are compared in
JavaScript, where `null` compares the way it reads. The e2e suite runs both
readings of `NOT` so it stays that way. The rows at the target are also told
from the source rows by the grant each one stores, as for Drizzle: a column that
ignores case, accents or trailing spaces finds the source row there for a move
from `org-1` to `ORG-1`, `orge` to `orgé` or `org-1` to `org-1 `, and then
nothing at the target is in the way and the row moves. Before 6.1.0 the delete
took it and the move returned `false`.

### 7.6 Provenance

`created_by` answers "who first put this here" and must not move on a later
edit; `updated_by` answers "who touched it last" and must. `provenance(actor)`
(`index.ts`, `prisma/index.ts`) returns two disjoint records and the
upsert spreads one into `create`/`insert` and the other into `update`/`set`.
Getting this backwards silently rewrites who authored a policy every time
somebody edits it. Both are spread rather than written as `null`, so a table
predating the columns is untouched unless the caller actually names an actor.

`actor` is the one `IAssignOptions` field an adapter may drop without throwing.
Dropping `expiresAt` changes what the store will *answer*; dropping `actor`
changes nothing about a future authorization decision, because the engine emits
it on the `role.assigned` / `role.revoked` mutation event whether or not a column
exists (`src/shared/assign-options.ts`).

---

## 8. Prisma

### 8.1 What you declare

Copy the four models from `src/adapters/prisma/schema.prisma` in the repository
into your own schema; the npm package does not contain that file. The adapter looks for the delegates `accessPolicy`, `accessRole`,
`accessAssignment` and `accessSubjectAttr` — model names, not table names; the
`@@map`s point them at the same `iam_*` tables the drizzle schemas use.

```prisma
model AccessAssignment {
  id        String     @id @default(cuid())
  subjectId String     @map("subject_id")
  roleId    String     @map("role_id")
  scope     String?
  role      AccessRole @relation(fields: [roleId], references: [id], onDelete: Cascade)
  createdBy String?    @map("created_by")
  updatedBy String?    @map("updated_by")
  createdAt DateTime   @default(now()) @map("created_at")
  updatedAt DateTime   @updatedAt @map("updated_at")

  @@unique([subjectId, roleId, scope])
  @@index([subjectId])
  @@index([roleId])
  @@index([subjectId, scope])
  @@map("iam_assignments")
}
```

On MySQL and SQLite two lines of the four models change. Neither has arrays, so
`inherits` becomes `Json`. And `@@unique([subjectId, roleId, scope])` goes, for
the reason in §8.2. SQL Server cannot hold the models: Prisma has no `Json` type
there.

The client is typed **structurally** against `IamPrisma.ILike`
(`prisma/index.ts`), not imported from `@prisma/client`. That keeps the
generated client — which every project generates differently — out of this
package's dependency graph, and it is also why a transaction handle is accepted
wherever the base client is. `ILike` declares its calls as methods: a generated
client takes narrower arguments than the adapter's own types say, and TypeScript
refuses that of a function property. The key in `upsert` may be `undefined`,
because Prisma types it so. `prisma-client-type.test.ts` holds a cut-down
generated client against it.

### 8.2 The migration you must write by hand

`scope` is nullable, SQL unique indexes do not collapse NULLs, and Prisma can
express neither `NULLS NOT DISTINCT` nor a `coalesce` index. So
`@@unique([subjectId, roleId, scope])` does **not** prevent duplicate *unscoped*
grants, and you have to write the index by hand. Create the migration with
`prisma migrate dev --create-only`, put the lines for your database at its end,
and apply it with `prisma migrate dev`:

```sql
-- Postgres 15+: replace the index Prisma generated
DROP INDEX "iam_assignments_subject_id_role_id_scope_key";
CREATE UNIQUE INDEX "iam_assignments_subject_id_role_id_scope_key"
  ON "iam_assignments" ("subject_id", "role_id", "scope") NULLS NOT DISTINCT;

-- MySQL 8.0.17+, with no `@@unique` in the model: ids and scopes compared byte for byte, then the index
SET FOREIGN_KEY_CHECKS = 0;
ALTER TABLE `iam_policies` MODIFY `id` VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL;
ALTER TABLE `iam_roles`
  MODIFY `id` VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
  MODIFY `scope` VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL;
ALTER TABLE `iam_assignments`
  MODIFY `id` VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
  MODIFY `subject_id` VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
  MODIFY `role_id` VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
  MODIFY `scope` VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL;
ALTER TABLE `iam_subject_attrs` MODIFY `subject_id` VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL;
SET FOREIGN_KEY_CHECKS = 1;
CREATE UNIQUE INDEX `iam_assignments_subject_id_role_id_scope_key`
  ON `iam_assignments` (`subject_id`, `role_id`, (coalesce(`scope`, '')));

-- SQLite, with no `@@unique` in the model
CREATE UNIQUE INDEX "iam_assignments_subject_id_role_id_scope_key"
  ON "iam_assignments" ("subject_id", "role_id", coalesce("scope", ''));
```

On Postgres, Prisma sees no difference between this index and its own, so
`@@unique` stays. On MySQL and SQLite it does not recognise an index on an
expression. With `@@unique` in the model, every later `prisma migrate dev` tries
to create the plain index again, under a name that is taken. The adapter never
addresses a row by that key, so it does not miss it.

On MySQL the same migration sets the id and scope columns to
`utf8mb4_0900_bin` before it creates that index. Prisma creates MySQL tables in
`utf8mb4_unicode_ci`, which ignores case, accents and trailing spaces, so the
database answers `ALICE` and `alice ` with the rows of `alice`, and Prisma cannot
set a column's collation in the schema. The Prisma page has the SQL, and the
steps for a database that already holds rows.

The adapter has no dialect to branch on, so it compares ids on every database
(`_findExact`, `grantsOf`, `iamIsExactId`). A grant row is this grant only when
its subject, role and scope are all exactly the ones asked for
(`grantSpelledOtherIn`), as `isGrantAt` checks for Drizzle on MySQL. A row of
another spelling is skipped
by the grant reads and read as none by `getRole`, `getPolicy` and
`_roleIsStored`. The attribute read, the two upserts, `deletePolicy`,
`deleteRole` and `updateAssignmentScope` refuse it with
`IAM_ENGINE_PARAM_INVALID` and `reason: 'collides'`, for the reasons §5.5 gives
for Drizzle, so on MySQL tables not yet migrated a bag stored under another
spelling locks a subject out here too, as §5.5 says. `revokeRole` stays one
`deleteMany`, which reaches every spelling. The shipped columns on Postgres and
SQLite compare exactly, so there the check never fires; a `citext` column of
your own would make it. On such a column a bag stored under another spelling
locks a subject out as well, and no migration of the library ends that: only a
column that compares exactly does.

This is not hygiene. `assignRole` is a read-then-write — the composite key
includes a nullable column, so `upsert` cannot address the row — and a read
cannot make a write atomic. The index is what actually decides the outcome. The
e2e suite measures it: twenty concurrent identical unscoped grants left **three**
rows under the plain index and leave exactly one under `NULLS NOT DISTINCT`.

The adapter keeps the read as its fast path and treats the `P2002` a racing
writer causes as success (`isUniqueConstraintViolation`, `prisma/index.ts`) —
the row the caller asked for exists, which is the whole of what `assignRole`
promises. Twenty concurrent identical *scoped* grants used to produce nine
rejections. Do not replace the read-then-write with a bare `create`: without the
read, every repeat grant costs a round trip and a caught error.

Inside a transaction of yours (a client with no `$transaction`, the `tx` that
`engine.withTransaction` hands the adapter) the read after a `P2002` cannot
tell: Postgres has ended the transaction at the error, and MySQL reads only its
snapshot. There the call throws `IAM_ASSIGN_GRANT_RACED` (`meta: { adapter:
'prisma' }`, status 409) with the `P2002` as `cause`, and the app runs the
transaction again. 6.0.0 threw a raw driver error here on Postgres, and on MySQL
a misleading `IAM_ENGINE_PARAM_INVALID` with `reason: 'collides'`.

### 8.3 An unreadable role row on Prisma

`src/adapters/prisma/__tests__/prisma-unreadable-role.test.ts` pins this. The row
is **refused, and named**, as on every other adapter (§6.1):

- `listRoles` warns for the first bad row and throws `IAM_UNREADABLE_ROLE`; the
  readable rows are not returned without it.
- `getRole` warns and throws the same, rather than answering `null`.
- The warning is
  `[@gentleduck/iam:prisma] unreadable role row "broken": <issues from validateRole>` —
  the actual validation issues, not just "it was bad".
- A fully readable catalog produces no warning at all.

Reporting is `console.warn` and not `onPolicyError` for a structural reason:
this adapter takes no options object, so there is nowhere to wire a handler
without changing its constructor.

### 8.4 How Prisma differs from Drizzle

| | Drizzle | Prisma |
| --- | --- | --- |
| `getSubjectGrantBoundary` | yes | **no** |
| `assignRoleMany` | yes, one insert per chunk | yes, per row in one `$transaction`; row by row where `$transaction` refuses an interactive one, taking back the rows written when a row is refused |
| `revokeRoleMany` | yes | **no** (engine loops, and refuses one subject with many roles outside a transaction) |
| Batch with no transaction to open | refused with `IAM_ENGINE_BATCH_NOT_ATOMIC` when it is more than one statement for one subject with many roles, or more than one row on MySQL | refused with `IAM_ENGINE_BATCH_NOT_ATOMIC` when it gives one subject many roles |
| `updateAssignmentScope` | yes (needs `ops.isNull`) | yes |
| `withClient` | yes | yes |
| Temporal grants (`startsAt`/`expiresAt`) | stored and enforced | **refused at the write** |
| Per-grant `attributes` | stored, surfaced on `IScopedRole` | **refused at the write** |
| Corrupt-row reporting | `onPolicyError`, falling back to `console.warn` | `console.warn` only |
| Deletes | `DELETE ... WHERE id = ?` | `deleteMany`, never `delete` |
| Unknown role on assign | looked up before and after the write, and the FK translated from the driver error | looked up before and after the write, and the FK translated from `P2003`; a grant written for a role deleted meanwhile is taken away |
| JSON encoding | `json: 'native' \| 'string'` | Prisma's own `Json` handling; never a string |
| Ids compared again in JavaScript | role and policy ids and scopes on every dialect, subject ids on MySQL only | on every database |

Prisma ends an interactive transaction after 5 seconds by default, and the
adapter passes no `timeout`, so an `assignRoleMany` that takes longer fails whole,
and runs out of time again when it is retried. Split such a batch, or run it
inside a `prisma.$transaction` of your own with a longer `timeout`, through
`engine.withTransaction`, so the adapter writes on your transaction, under your
limit.

The support matrix is declared once in
`src/adapters/__compliance__/optional-support.ts` and checked against the real
prototypes by `optional-method-matrix.test.ts`, so a method that disappears
turns a row red instead of turning asserting tests into skipped ones.

Three of these deserve a sentence each.

**Temporal grants.** `schema.prisma` has no `starts_at`/`expires_at`/
`attributes` columns, deliberately, and `assignRole` calls
`iamAssertNoAssignOptions` so those options **throw** rather than being dropped
silently. A break-glass grant issued with `expiresAt` against an adapter that
discards it is permanent while the batch API still reports
`ok: true, applied: 1`. If you need time-boxed or attributed grants, use the
drizzle adapter.

**`deleteMany`.** Prisma's `delete` raises `P2025` when nothing matches, so
deleting a row that is already gone threw on Prisma and no-opped on the other
five adapters. `deletePolicy` and `deleteRole` use `deleteMany` so an idempotent
admin retry does not depend on the backend.

**`P2003` translation.** The relation was always declared, so the database
always refused a grant naming an unstored role — but Prisma leaked
``Foreign key constraint failed on the field: `roleId` `` straight from the
driver where the other five raise the shared refusal. A caller cannot branch on
that sentence, and it names a column of a schema the operator did not
necessarily write. Prisma's error *code* is matched rather than its message text,
because the code does not move with the server's locale.

**Prisma hands back already-parsed JSON.** A `rules` column that arrives as a
*string* — the shape a TEXT column migrated in from another adapter produces —
is refused, not parsed. `'[]'` read loosely looks like a policy with no rules,
which under `deny-overrides` denies nothing.

---

## 9. Transactions

Both SQL adapters implement `withClient(client)`, which is the whole of the
adapter's side of the transaction contract: re-make this adapter against the
opaque driver handle, keeping every other config field. That handle is never
inspected by the engine — it goes straight to the adapter, which is the only
layer that knows what a drizzle db or a Prisma `tx` actually is.

```ts
let perms: ReturnType<typeof engine.withTransaction> | undefined
try {
  const pending = await db.transaction(async (tx) => {
    perms = engine.withTransaction(tx)
    await perms.admin.assignRole(userId, 'admin', orgId)
    await tx.insert(members).values({ userId, orgId })
    return perms.pending
  })
  await pending.flush()   // invalidate and broadcast only after the commit
} catch (err) {
  perms?.pending.discard()   // on one SQLite connection, a row the rollback undid may be cached here
  engine.cache.invalidate()   // the COMMIT may have landed: clear every cache, here and on the peers
  throw err
}
```

A failed `COMMIT` is an unknown outcome, not a rollback: the writes may have
landed, and the callback never hands back `pending`, so the `catch` clears every
cache and publishes `{ kind: 'all' }`. better-sqlite3 and `bun:sqlite` run a
transaction synchronously and cannot hold this async callback: better-sqlite3
throws `Transaction function cannot return a promise` and the writes go on
outside the transaction, and `bun:sqlite` commits each write at once. Prisma's D1
adapter, and a drizzle `sqlite-proxy` that keeps no connection per transaction,
take a transaction and roll nothing back. On those drivers write through
`engine.admin` without a transaction.

On one connection shared by the process, as one SQLite connection behind a
proxy, an open transaction takes in every statement the process sends, from
other requests too: its rollback undoes their writes, a ban that already
resolved included, `discard()` cannot mend that, and their reads see its middle
state. Give each transaction a connection of its own, make other statements wait
while one is open, or do not use `withTransaction` there.

The README's "Transactions" section agrees with this one. Three points it makes
that this layer is responsible for:

1. **`withTransaction` throws without `withClient`.** Memory, file, redis and
   http do not implement it — they have no transaction to join — and the engine
   refuses rather than silently leaving the writes outside yours
   (`engine.ts`). Drizzle and Prisma are the two that do.
2. **Reads on the bound view run against transaction-local caches**, which start
   empty and which every `perms.admin` write clears, so a read after such a write
   sees the transaction's own uncommitted grants. A row you write with `tx` yourself
   after a read is not seen. The shared engine keeps answering from its warm caches,
   which the transaction never pollutes.
3. **Cache invalidations do not fire inside a transaction**, including the
   `config.invalidator` fleet broadcast. They buffer in `pending`, de-duplicated,
   and fire on `flush()`. A rolled-back grant therefore never evicts another
   node's cache for a write that did not happen. `pending.discard()` drops the
   buffer explicitly. On one SQLite connection the shared engine reads on the
   transaction's connection too, so it may cache a row the rollback undid; call
   `discard()` on rollback there, which also clears that engine's caches for what
   the transaction wrote, and tells no peer.

What the adapter layer adds:

- `withClient` returns a **new** adapter; the original keeps writing to its own
  client. Both suites assert the negative half — that the write lands on the
  rebound client and *nowhere near* the original — because a `return this` mutant
  satisfies "a function exists" and still commits inside a rolled-back
  transaction (`with-client.test.ts`, `prisma-with-client.test.ts`).
- The rest of the drizzle config crosses the rebind: `json: 'string'` in
  particular, or a rebound adapter would write a different encoding into the same
  columns mid-transaction.
- Reads go to the rebound client too, not only writes.
- `withClient` re-runs the constructor, which re-runs `warnMissingOps` — hence
  the module-level warning set (§4).
- Given a `db` from drizzle's `withReplicas`, the adapter runs every write method
  on `db.$primary`, with each read the write depends on: the bag
  `setSubjectAttributes` merges into, the grant `assignRole` finds or replaces,
  the role checks before a grant, and the rows a scope move or `deleteRole`
  reads (`_writer`). Up to 6.0.0 those reads went to a replica, so a write could
  merge onto a bag that lacked the suspension written a moment before. Every
  other read follows drizzle's routing, the engine's included, so a check right
  after a revoke can read the grant from a replica that has not caught up, and
  cache that answer. Give the adapter `db.$primary` unless that is acceptable.

A drizzle transaction handle exposes the same `select`/`insert`/`update`/
`delete` builders as the db it came from; a Prisma interactive-transaction `tx`
exposes the same delegates as the base client minus `$transaction` itself. In
both cases every read and write the adapter makes joins the caller's transaction
unchanged.

---

## 10. Gotchas

- **`json: 'native'` against the SQLite schema.** Nothing checks the
  combination. Set `json: 'string'`.
- **Forgetting `dialect: 'mysql'`.** Every method that inserts fails at runtime
  on a builder method MySQL does not have, and so do `revokeRoleMany` and
  `updateAssignmentScope`. `deleteRole` fails after it removed the role and its
  grants, and leaves the `inherits` edges until it runs again with the dialect
  set. `deletePolicy` and `revokeRole` keep working, so the symptom is lopsided
  rather than total.
- **Reading `assignRoleMany`'s `null` as "nothing written".** It means "the
  driver cannot say which rows were new" — MySQL, always.
- **Expecting `getSubjectRoles` to return everything.** It returns *unscoped*
  grants only, on both adapters. Scoped grants come from
  `getSubjectScopedRoles`. A caller that treats the first as "every role"
  under-reports.
- **Expecting `getSubjectAttributes` to answer `{}` for a corrupt row.** It
  throws. Corruption is not emptiness, and the ABAC bag is where a deny rule
  reads its inputs.
- **One corrupt policy row denies everything.** By design. Repair or delete the
  row; `onPolicyError` names it before anything throws.
- **Prisma without the `NULLS NOT DISTINCT` migration** accumulates duplicate
  unscoped grants under concurrency. The reads still answer one role and the
  revoke still clears all of them, so the damage is table growth rather than a
  wrong decision — but the fix is a migration, not a code change.
- **Passing `startsAt`/`expiresAt`/`attributes` to Prisma's `assignRole`**
  throws. That is the fix, not the bug: silently dropping an expiry made
  break-glass grants permanent.
- **`scope: ''` and `scope: '*'`** are refused on a grant. Omit the scope for a
  global assignment.
- **A MySQL `saveRole` race** on the same new id fails on the primary key, where
  pg/sqlite's target-scoped upsert would have merged. Loud, but dialect-specific.

## See also

- [`adapters-runtime.md`](./adapters-runtime.md) — the memory, file, http and
  redis adapters, and the shared compliance suite every adapter here is run
  against.
- [`core-schema.md`](./core-schema.md) — `validatePolicy` / `validateRole` /
  `parsePolicyRow` / `parseRoleRow`, the validators the read and write paths call.
- [`core-rbac.md`](./core-rbac.md) — scoped-role enrichment and how a stored
  `scope` is matched at request time.
- [`../../README.md`](../../README.md) — install, quick start, and the
  Transactions section this document agrees with.
