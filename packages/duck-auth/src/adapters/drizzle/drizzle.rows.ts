import { type Column, eq, isNull, type SQL, sql } from 'drizzle-orm'
import { fromJsonColumn, parseActingAs } from '~/adapters/drizzle/drizzle.stored-json'
import { AuthError } from '~/core/errors'
import type { Identities } from '~/core/identities/identities.types'
import { patchOrNone } from '~/core/patch'
import type { Sessions } from '~/core/sessions/sessions.types'
import type { TenantContext } from '~/core/tenant/tenant.types'

/** An identity row read whole, with its logins attached. Drizzle types the `profile` column by the
 *  schema and nothing at runtime can prove an arbitrary `Profile`, so this is the one place in the
 *  adapters where that is taken at its word. */
export function rowWithLinks<Profile extends Identities.ProfileMetadataBase>(
  row: Omit<Identities.Me, 'providers'>,
  providers: Identities.ProviderLink[] = [],
): Identities.Me<Profile> {
  return { ...row, providers } as Identities.Me<Profile>
}

/** A join repeats the identity once per login, so the rows fold by id and the logins gather under each.
 *  A caller that read one row destructures the first. Order is the join's; a caller matching its input
 *  back against the answer goes by id. */
export function rowsWithLinks<Profile extends Identities.ProfileMetadataBase>(
  rows: { identity: Omit<Identities.Me, 'providers'>; link: Identities.ProviderLink | null }[],
): Identities.Me<Profile>[] {
  const byId = new Map<string, Identities.Me<Profile>>()
  for (const row of rows) {
    const seen = byId.get(row.identity.id)
    const me = seen ?? rowWithLinks<Profile>(row.identity)
    if (!seen) byId.set(row.identity.id, me)
    if (row.link) me.providers.push(row.link)
  }

  return [...byId.values()]
}

/** The named tenant's rows, the rows with no tenant when none is named, and every row for `ALL_TENANTS`. */
export function inTenant(column: Column, ctx: TenantContext | undefined): SQL | undefined {
  if (ctx?.allTenants) return undefined
  return ctx?.tenantId === undefined ? isNull(column) : eq(column, ctx.tenantId)
}

/** A shallow merge the way `json_set` takes it, matching the object spread the memory adapter runs.
 *  WARN: not `json_patch`/`json_merge_patch`, because RFC 7396 drops a key whose value is null. */
export function jsonMerged(doc: SQL, patch: object, literal: (json: string) => SQL): SQL | undefined {
  const kept = patchOrNone(patch)
  if (!kept) return undefined

  // Backslash before quote, or a key ending in one escapes the closing quote and the path no longer parses:
  // sqlite and mysql answer a raw driver error where pg and the memory adapter store the key.
  const args = Object.entries(kept).flatMap(([key, value]) => [
    sql`${`$."${key.replace(/["\\]/g, '\\$&')}"`}`,
    literal(JSON.stringify(value)),
  ])

  return sql`json_set(${doc}, ${sql.join(args, sql`, `)})`
}

/** The rows of `realIdentityId`'s impersonations, from a query that selected `acting_as` raw as `storedActingAs`.
 *  SECURITY: each row is read on its own and one whose window cannot be read is skipped, since no request can use
 *  it either: read by the column's own codec, it failed the whole query, and a sign-out ended nothing. */
export function actingRowsOf<Row extends { storedActingAs: unknown }>(
  rows: Row[],
  realIdentityId: string,
): (Omit<Row, 'storedActingAs'> & { actingAs: Sessions.ActingAs })[] {
  const acting: (Omit<Row, 'storedActingAs'> & { actingAs: Sessions.ActingAs })[] = []
  for (const { storedActingAs, ...row } of rows) {
    let actingAs: Sessions.ActingAs | null
    try {
      actingAs = parseActingAs(fromJsonColumn(storedActingAs))
    } catch (err) {
      if (err instanceof AuthError && err.code === 'AUTH_SESSION_REVOKED') continue
      throw err
    }
    if (actingAs?.realIdentityId === realIdentityId) acting.push({ ...row, actingAs })
  }
  return acting
}
