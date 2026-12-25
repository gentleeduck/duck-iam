import { throwIamError } from '../core/errors'

/**
 * The route parameter that names the resource, as text. A catch-all route (`/files/*id` in Express 5, `[...id]` in Next)
 * hands over the list of path segments it matched, whatever the types say.
 * SECURITY: for a route parameter only. A query parameter or a body field that is sent twice is a list too, and as
 * `42/1` nobody denies the post 42 in it. The engine refuses a list.
 * SECURITY: a rule on the id has to see the path the handler opens. `path.join` opens `public/../private` as `private`
 * and `path.resolve` opens `/private` from the root, so an id with an empty, `.` or `..` segment, or with a `\`, is
 * refused. A router that decodes `%2F` inside a `:id` hands over such a path as well.
 */
export function resourceIdOf(param: string | string[] | undefined): string | undefined {
  const id = Array.isArray(param) ? param.join('/') : param
  if (typeof id === 'string' && !namesOnePath(id)) {
    throwIamError('IAM_VALIDATION_FAILED', {
      kind: 'request',
      issues: ['resource.id: a path with an empty, `.` or `..` segment, or with a `\\`, is refused'],
    })
  }
  return id
}

/** Whether `id` names a path one way only: no `\`, and no empty, `.` or `..` segment between its slashes. */
function namesOnePath(id: string): boolean {
  if (id.includes('\\')) return false
  if (!id.includes('/')) return id !== '.' && id !== '..'
  return id.split('/').every((segment) => segment !== '' && segment !== '.' && segment !== '..')
}

/** Express 5 and Nest name every wildcard: `*rest`, `{*path}`, or `*path9` for a `*` Nest renamed mid-path. */
const NAMED_WILDCARD = /\*([A-Za-z_$][\w$]*)/g

/** The wildcard names of each route template seen, worked out once: a template is one of the app's own routes. */
const wildcardNames = new Map<string, readonly string[]>()

function namedWildcardsOf(template: string): readonly string[] {
  let names = wildcardNames.get(template)
  if (names === undefined) {
    names = [...template.matchAll(NAMED_WILDCARD)].map((m) => m[1] as string)
    wildcardNames.set(template, names)
  }
  return names
}

/**
 * The path the one wildcard of a route template matched, for a guard whose route names no `:id`: Express 5's and
 * Nest's named wildcard (`/files/*rest`, `/files/{*path}`, `/files/*path9/meta`), or Express 4's unnamed `*`
 * (`params[0]`). `undefined` for a template with no `*`, and for a wildcard that matched nothing, as `/files/` gives.
 * SECURITY: read only as `params.id`, such a route was checked with no id, so a deny on `secret.txt` never fired. A
 * template whose wildcard cannot be told apart, two of them, or an Express 4 one beside an unnamed group or inside a
 * named one such as `:rest(*)`, is refused rather than checked with no id. So is a path {@link resourceIdOf} refuses.
 * @throws `IAM_VALIDATION_FAILED` for such a template.
 */
export function wildcardIdOf(
  template: unknown,
  params: Readonly<Record<string, unknown>> | undefined,
): string | undefined {
  if (typeof template !== 'string' || !template.includes('*')) return undefined
  const names = namedWildcardsOf(template)
  const numbered = params === undefined ? [] : Object.keys(params).filter((key) => /^\d+$/.test(key))
  let value: unknown
  if (names.length === 1 && numbered.length === 0) value = params?.[names[0] as string]
  else if (names.length === 0 && numbered.length === 1 && numbered[0] === '0' && !template.includes('(')) {
    value = params?.['0']
    // Express 4's catch-all `*` matches the path from its start, `/` included.
    if (template[0] === '*' && typeof value === 'string' && value[0] === '/') value = value.slice(1)
  } else {
    throwIamError('IAM_VALIDATION_FAILED', {
      kind: 'request',
      issues: [
        `resource.id: the route ${JSON.stringify(template)} matches a path through a wildcard the guard cannot read; ` +
          'name one wildcard, or name it id, or pass getResourceId',
      ],
    })
  }
  if (value === undefined || value === '' || (Array.isArray(value) && value.length === 0)) return undefined
  if (typeof value !== 'string' && !(Array.isArray(value) && value.every((part) => typeof part === 'string'))) {
    throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: ['resource.id: a wildcard that is not text'] })
  }
  return resourceIdOf(value as string | string[])
}
