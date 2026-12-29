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

/**
 * How a route template hands over the path that one of its parts matched across segments. `key` is the parameter
 * that holds it, or `null` when no part of the route spans segments. `numbered` says which numbered parameters
 * Express 4 adds: `'wildcard'` for its unnamed `*` (`params[0]`), `'groups'` for unnamed groups that stay in one
 * segment, `'none'` for none. `false` is a template whose id the guard cannot read.
 */
interface ITemplateReading {
  readonly key: string | null
  readonly numbered: 'none' | 'wildcard' | 'groups'
  /** Express 4's catch-all `*`, which matches the path from its start, `/` included. */
  readonly catchAll: boolean
  /** The parameters every match of the template sets: those not in an optional part, numbered ones included. */
  readonly required: readonly string[]
}

type TemplateReading = ITemplateReading | false

/** How each route template seen reads, worked out once: a template is one of the app's own routes. */
const templateReadings = new Map<string, TemplateReading>()

/** Past this many templates a reading is no longer kept, so a stream of odd templates cannot grow the cache. */
const MAX_TEMPLATE_READINGS = 1024

/** The escapes outside a character class that cannot match a `/`. */
const NO_SLASH_ESCAPES = 'dwsbBnrtfv.-()[]{}*+?^$|\\'

/**
 * Whether a parameter's own pattern, such as Hono's `{.+}` or Express 4's `(\d+)`, can match a `/` and so cover more
 * than one segment. It errs towards yes: a pattern it cannot judge counts as one that can.
 */
export function iamPatternMayMatchSlash(pattern: string): boolean {
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i] as string
    if (c === '/' || c === '.') return true
    if (c === '\\') {
      const next = pattern[++i]
      if (next === undefined || !NO_SLASH_ESCAPES.includes(next)) return true
    } else if (c === '[') {
      const close = classEndOf(pattern, i)
      if (close === -1 || classMayMatchSlash(pattern.slice(i + 1, close))) return true
      i = close
    }
  }
  return false
}

/** The index of the `]` that closes the character class opened at `open`, or -1. */
function classEndOf(pattern: string, open: number): number {
  for (let i = open + 1; i < pattern.length; i++) {
    if (pattern[i] === '\\') i++
    else if (pattern[i] === ']') return i
  }
  return -1
}

/** Whether a character class body, without its brackets, can match a `/`. */
function classMayMatchSlash(body: string): boolean {
  const negated = body[0] === '^'
  let holdsSlash = false
  let i = negated ? 1 : 0
  while (i < body.length) {
    const low = classAtomAt(body, i)
    if (low === undefined) return true
    i += low.length
    if (body[i] === '-' && i + 1 < body.length) {
      const high = classAtomAt(body, i + 1)
      if (high === undefined || low.char === '' || high.char === '') return true
      if (low.char <= '/' && '/' <= high.char) holdsSlash = true
      i += 1 + high.length
    } else if (low.char === '/') {
      holdsSlash = true
    }
  }
  return negated ? !holdsSlash : holdsSlash
}

/** The control characters a class escape such as `\n` stands for. */
const CLASS_CONTROL_ESCAPES: Readonly<Record<string, string>> = { b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' }

/**
 * The character a class atom at `i` stands for, `''` for a shorthand that holds no `/` (`\d`, `\w`, `\s`), and how
 * many characters it takes. `undefined` for an escape that may stand for a `/`, such as `\D`, `\x2f` or `\u002f`.
 */
function classAtomAt(body: string, i: number): { char: string; length: number } | undefined {
  const c = body[i] as string
  if (c !== '\\') return { char: c, length: 1 }
  const next = body[i + 1]
  if (next === undefined) return undefined
  if (next === 'd' || next === 'w' || next === 's') return { char: '', length: 2 }
  const control = CLASS_CONTROL_ESCAPES[next]
  if (control !== undefined) return { char: control, length: 2 }
  return /[A-Za-z0-9]/.test(next) ? undefined : { char: next, length: 2 }
}

/** The identifier that starts at `at`, or `''`. */
function nameAt(template: string, at: number): string {
  let end = at
  while (end < template.length && /[\w$]/.test(template[end] as string)) end++
  return /^[A-Za-z_$]/.test(template[at] ?? '') ? template.slice(at, end) : ''
}

/** Reads a route template as Express 4, Express 5, Nest and Fastify write it. See {@link ITemplateReading}. */
function readTemplate(template: string): TemplateReading {
  let key: string | null = null
  let spans = 0
  let groups = 0
  let star = false
  let catchAll = false
  // Express 5 writes an optional part in braces, and Express 4 numbers its unnamed `*` and groups in order.
  let optional = 0
  let numbers = 0
  const required: string[] = []
  for (let i = 0; i < template.length; i++) {
    const c = template[i]
    if (c === '\\') {
      i++
    } else if (c === '{') {
      optional++
    } else if (c === '}') {
      optional--
    } else if (c === ':') {
      const name = nameAt(template, i + 1)
      if (name === '') continue
      let end = i + 1 + name.length
      if (template[end] === '(') {
        const close = template.indexOf(')', end)
        const pattern = close === -1 ? '' : template.slice(end + 1, close)
        // A pattern with a group or a `*` in it is one the guard cannot tell apart from the route around it.
        if (close === -1 || pattern.includes('(') || pattern.includes('*')) return false
        if (iamPatternMayMatchSlash(pattern)) {
          spans++
          key = name
        }
        end = close + 1
      }
      // Express 4's `:path*` and Fastify's `:path+` repeat a parameter across segments.
      if (template[end] === '*' || template[end] === '+') return false
      if (optional === 0 && template[end] !== '?') required.push(name)
      i = end - 1
    } else if (c === '(') {
      const close = template.indexOf(')', i)
      const pattern = close === -1 ? '' : template.slice(i + 1, close)
      if (close === -1 || pattern.includes('(')) return false
      // An unnamed group that spans segments covers the file's path under a number the guard cannot place.
      if (iamPatternMayMatchSlash(pattern.replace(/^\?(?:[:=!]|<[=!])/, ''))) return false
      if (pattern[0] !== '?') {
        groups++
        if (optional === 0 && template[close + 1] !== '?') required.push(String(numbers))
        numbers++
      }
      i = close
    } else if (c === '*') {
      const name = nameAt(template, i + 1)
      const end = i + 1 + name.length
      const before = template[i - 1]
      const after = template[end]
      // SECURITY: a wildcard must fill whole segments. With text attached, as `/files/report-*` or `/files/*.pdf`, it
      // matches only part of the file's name, which no rule names.
      const opens = i === 0 || before === '/' || (before === '{' && (i === 1 || template[i - 2] === '/'))
      const closes =
        after === undefined ||
        after === '/' ||
        (after === '}' && (end + 1 === template.length || template[end + 1] === '/'))
      if (!opens || !closes) return false
      spans++
      if (name === '') {
        star = true
        key = '0'
        catchAll = i === 0
        if (optional === 0) required.push(String(numbers))
        numbers++
      } else {
        key = name
        if (optional === 0) required.push(name)
      }
      i = end - 1
    }
  }
  if (spans > 1 || (star && groups > 0)) return false
  if (spans === 0) return { catchAll: false, key: null, numbered: groups > 0 ? 'groups' : 'none', required }
  return { catchAll, key, numbered: star ? 'wildcard' : 'none', required }
}

function readingOfString(template: string): TemplateReading {
  let reading = templateReadings.get(template)
  if (reading === undefined) {
    reading = readTemplate(template)
    if (templateReadings.size < MAX_TEMPLATE_READINGS) templateReadings.set(template, reading)
  }
  return reading
}

/**
 * Reads the template of the route that matched. A list of routes, as `app.get(['/files/*rest', '/docs/*rest'])`
 * gives, reads only when every entry hands its path over under the same name. Express 4 numbers its wildcards across
 * the whole list, so a list with numbered ones does not read. A RegExp route, or anything else, does not read.
 */
function readingOfTemplate(template: unknown): TemplateReading {
  if (typeof template === 'string') return readingOfString(template)
  if (!Array.isArray(template) || template.length === 0) return false
  let first: ITemplateReading | undefined
  for (let i = 0; i < template.length; i++) {
    const entry: unknown = template[i]
    const reading = typeof entry === 'string' ? readingOfString(entry) : false
    if (reading === false) return false
    if (first === undefined) first = reading
    else if (reading.key !== first.key || reading.numbered !== first.numbered || reading.catchAll !== first.catchAll) {
      return false
    }
    if (reading.numbered !== 'none' && template.length > 1) return false
  }
  return first ?? false
}

/** Whether a parameter name is one of the numbers Express 4 gives an unnamed `*` or group. */
function isNumbered(key: string): boolean {
  if (key.length === 0) return false
  for (let i = 0; i < key.length; i++) {
    const code = key.charCodeAt(i)
    if (code < 48 || code > 57) return false
  }
  return true
}

function describeTemplate(template: unknown): string {
  if (typeof template === 'string' || Array.isArray(template)) return JSON.stringify(template)
  return template instanceof RegExp ? String(template) : `of type ${typeof template}`
}

function unreadable(issue: string): never {
  return throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: [`resource.id: ${issue}`] })
}

/** The id a wildcard's value names: a list is joined, and the bare directory, `''` or `[]`, names none. */
function wildcardValueId(value: unknown): string | undefined {
  if (value === undefined || value === '' || (Array.isArray(value) && value.length === 0)) return undefined
  if (typeof value !== 'string' && !(Array.isArray(value) && value.every((part) => typeof part === 'string'))) {
    unreadable('a wildcard that is not text')
  }
  return resourceIdOf(value as string | string[])
}

/**
 * The path the one part of a route that spans segments matched, for a guard whose route names no `:id`: Express 5's
 * and Nest's named wildcard (`/files/*rest`, `/files/{*path}`, `/files/*path9/meta`), Express 4's unnamed `*`
 * (`params[0]`), or a parameter whose own pattern spans segments (Express 4's or Fastify's `/files/:path(.+)`).
 * `undefined` for a route where nothing spans segments, and for a wildcard that matched nothing, as `/files/` gives.
 * With no route, as `app.use` gives, it reads a lone list, which only a wildcard hands over, and refuses any other
 * parameter: with no template, `app.use('/orgs/:org')` cannot be told from `app.use('/files/:path(.+)')` or a RegExp
 * mount with a named group, which cover the file's path.
 * SECURITY: read only as `params.id`, such a route was checked with no id, so a deny on `secret.txt` never fired. A
 * route whose id cannot be read is refused rather than checked with no id: two parts that span segments, a wildcard
 * with text attached, an unnamed group that spans segments, a list of routes that hand the path over in different
 * ways, a RegExp route, a numbered or list parameter the template does not account for, and a path
 * {@link resourceIdOf} refuses.
 * @param template - The matched route's template: `undefined` when no route matched.
 * @throws `IAM_VALIDATION_FAILED` for such a route.
 */
export function wildcardIdOf(
  template: unknown,
  params: Readonly<Record<string, unknown>> | undefined,
): string | undefined {
  const reading = template === undefined ? undefined : readingOfTemplate(template)
  if (reading === false) {
    unreadable(`the route ${describeTemplate(template)} matches a path the guard cannot read the id from; ${HINT}`)
  }
  let list: string | undefined
  if (params !== undefined) {
    for (const key in params) {
      if (!Object.hasOwn(params, key) || key === reading?.key || params[key] === undefined) continue
      if (!placeable(reading, key, Array.isArray(params[key]), list)) {
        unreadable(`the route hands over ${JSON.stringify(key)}, which the guard cannot place; ${PLACE_HINT}`)
      }
      if (Array.isArray(params[key])) list = key
    }
  }
  if (reading === undefined) return list === undefined ? undefined : wildcardValueId(params?.[list])
  if (reading.key === null) return undefined
  const value = params?.[reading.key]
  return wildcardValueId(reading.catchAll && typeof value === 'string' && value[0] === '/' ? value.slice(1) : value)
}

const HINT = 'name the parameter id, or pass getResourceId'

/**
 * The hint for a parameter the guard cannot place.
 * SECURITY: not "name the parameter id": on a mount parameter, as `app.use('/orgs/:orgId/files')`, that made the guard
 * check the org id as the file id.
 */
const PLACE_HINT = 'pass getResourceId'

/**
 * Whether the route's own template names the `id` parameter: `:id` or `*id` in a path, every path of a list, or an
 * `(?<id>` group in a RegExp.
 */
function templateNamesId(template: unknown): boolean {
  if (typeof template === 'string') return NAMES_ID.test(template)
  if (template instanceof RegExp) return template.source.includes('(?<id>')
  return Array.isArray(template) && template.length > 0 && template.every(templateNamesId)
}

/** `:id`, `*id` or `:"id"`, not part of a longer name such as `:identity`. */
const NAMES_ID = /[:*]"?id(?![\w$])/

/**
 * The id of the Express route running the guard, whose parameters hold `id`. A route that names `:id` or `*id` reads
 * it, and so does one under a parent's `:id` that names no part of the path spanning segments, as `router.get('/meta')`
 * under `/posts/:id`.
 * SECURITY: the handler may open another part of the path than the `id`, and the guard cannot tell which names the
 * resource, so it refuses. Under `Router({ mergeParams: true })` the `id` may be a parent's, merged into a route that
 * names a part of its own, as `router.get('/*rest')` under `/orgs/:id/files`: read first, the org id was checked as the
 * file id, and the client picks it. A route that names `:id` beside a part that spans segments, as `/:id/*rest`, is
 * refused too, and so is a RegExp route with another group beside its `id`.
 * @throws `IAM_VALIDATION_FAILED` for such a route, or for a path {@link resourceIdOf} refuses.
 */
export function routeParamIdOf(template: unknown, params: Readonly<Record<string, unknown>>): string | undefined {
  const id = params.id as string | string[] | undefined
  const namesId = template !== undefined && templateNamesId(template)
  if (namesId && !holdsParams(params, 'id')) return resourceIdOf(id)
  const reading = template === undefined ? false : readingOfTemplate(template)
  if (reading === false) {
    unreadable(
      `the route ${describeTemplate(template)} matches a path the guard cannot read the id from; ` +
        (namesId ? PLACE_HINT : HINT),
    )
  }
  if (reading.key === null || (namesId && reading.key === 'id')) return resourceIdOf(id)
  return unreadable(
    namesId
      ? `the route ${describeTemplate(template)} names :id beside a part of the path that spans segments, and the ` +
          `guard cannot tell which names the resource; ${PLACE_HINT}`
      : `the route ${describeTemplate(template)} names a part of the path beside an id it does not name, as a ` +
          `parent's :id merged by mergeParams, and the guard cannot tell which names the resource; ${PLACE_HINT}`,
  )
}

/** Whether `params` holds a parameter that is set, other than `except`. Nothing is copied. */
function holdsParams(params: Readonly<Record<string, unknown>> | undefined, except?: string): boolean {
  if (params === undefined) return false
  for (const key in params) if (key !== except && Object.hasOwn(params, key) && params[key] !== undefined) return true
  return false
}

/**
 * Whether `params` holds every parameter a match of `template` sets: those outside an optional part, and for a RegExp
 * route its named groups. For a list of routes, those of one of them. `false` for a template that cannot be read.
 * SECURITY: Express leaves `req.route` set by a route that ran before and called `next`, and replaces `req.params`
 * with what the next layer matched. A route whose parameters are not all there is not the one now running, as for a
 * guard both on a route and mounted with `app.use`, which the stale route holds too.
 */
export function iamTemplateParamsHeld(
  template: unknown,
  params: Readonly<Record<string, unknown>> | undefined,
): boolean {
  if (Array.isArray(template)) {
    for (let i = 0; i < template.length; i++) if (iamTemplateParamsHeld(template[i], params)) return true
    return false
  }
  if (template instanceof RegExp) return regExpParamsHeld(template.source, params)
  const reading = typeof template === 'string' ? readingOfString(template) : false
  if (reading === false) return false
  for (let i = 0; i < reading.required.length; i++) {
    if (params === undefined || !Object.hasOwn(params, reading.required[i] as string)) return false
  }
  return true
}

/**
 * Whether the part of a route that spans segments, when it is optional and matched nothing, is absent because the
 * request went to the route's own path: `req.path` is the template with its optional parts left out, each literal
 * segment the same in any case and each parameter its value. `true` for a template with no such part, or where it
 * matched something.
 * SECURITY: a guard both on `app.get('/files{/*rest}')` and mounted with `app.use('/files')` sees that route left set
 * on the mount's request, with no `rest`, so the mount passed for the route's bare directory with no id while the
 * handler below it opened a file. A list of routes, which cannot say which one matched, is refused.
 * @param path - Express's `req.path`.
 */
export function iamOptionalSpanHeld(
  template: unknown,
  params: Readonly<Record<string, unknown>> | undefined,
  path: unknown,
): boolean {
  const reading = readingOfTemplate(template)
  if (reading === false || reading.key === null) return true
  const value = params?.[reading.key]
  const matched = value !== undefined && value !== '' && !(Array.isArray(value) && value.length === 0)
  if (matched || reading.required.includes(reading.key)) return true
  return typeof template === 'string' && typeof path === 'string' && liesAtBase(template, path, params)
}

/** Whether `path` is `template` with its optional parts, `{...}` and a `:name?` segment, left out. */
function liesAtBase(template: string, path: string, params: Readonly<Record<string, unknown>> | undefined): boolean {
  const base = template
    .replace(/\{[^{}]*\}/g, '')
    .split('/')
    .filter((segment) => segment !== '' && !segment.endsWith('?'))
  if (path[0] !== '/') return false
  const parts = path === '/' ? [] : path.slice(1).split('/')
  if (parts.length !== base.length) return false
  for (let i = 0; i < base.length; i++) {
    const segment = base[i] as string
    const part = parts[i] as string
    if (segment[0] === ':') {
      const name = nameAt(segment, 1)
      if (name === '' || name.length + 1 !== segment.length || params?.[name] !== decodedOrRaw(part)) return false
    } else if (/[(*:{}\\]/.test(segment) || segment.toLowerCase() !== part.toLowerCase()) {
      return false
    }
  }
  return true
}

/** `part` decoded as Express decodes a parameter, or as it is where it does not decode. */
function decodedOrRaw(part: string): string {
  try {
    return decodeURIComponent(part)
  } catch {
    return part
  }
}

/** Whether `params` holds each named group of a RegExp route's `source`, and its first unnamed one as `0`. */
function regExpParamsHeld(source: string, params: Readonly<Record<string, unknown>> | undefined): boolean {
  let unnamed = false
  for (let i = 0; i < source.length; i++) {
    const c = source[i]
    if (c === '\\') {
      i++
    } else if (c === '[') {
      const close = classEndOf(source, i)
      if (close === -1) return false
      i = close
    } else if (c === '(') {
      if (source[i + 1] !== '?') {
        unnamed = true
      } else if (source[i + 2] === '<' && source[i + 3] !== '=' && source[i + 3] !== '!') {
        const name = nameAt(source, i + 3)
        if (name === '' || params === undefined || !Object.hasOwn(params, name)) return false
      }
    }
  }
  return !unnamed || (params !== undefined && Object.hasOwn(params, '0'))
}

/**
 * Whether a parameter other than the one the reading names can be left unread. On a route, a named parameter that is
 * not a list stays in one segment, and a numbered one is an unnamed group that does too. With no route, only a first
 * list can: it is the wildcard's, and the one {@link wildcardIdOf} reads.
 */
function placeable(
  reading: ITemplateReading | undefined,
  key: string,
  isList: boolean,
  list: string | undefined,
): boolean {
  if (reading === undefined) return isList && list === undefined
  return isNumbered(key) ? reading.numbered === 'groups' : !isList
}

/**
 * The `[id]` segment of a Next route, as `params.id`, or `[...id]` joined.
 * SECURITY: beside a catch-all segment that matched something, as `[id]/[...rest]`, the handler may open the rest of the
 * path rather than the `id`, and the guard cannot tell which names the resource, so the request is refused.
 * @throws `IAM_VALIDATION_FAILED` for such a route, or for a path {@link resourceIdOf} refuses.
 */
export function iamNextParamIdOf(params: Readonly<Record<string, unknown>>): string | undefined {
  for (const key in params) {
    const value = params[key]
    if (key !== 'id' && Object.hasOwn(params, key) && Array.isArray(value) && value.length > 0) {
      unreadable(
        `the route names [id] beside the catch-all ${JSON.stringify(key)}, and the guard cannot tell which names the ` +
          `resource; ${PLACE_HINT}`,
      )
    }
  }
  return resourceIdOf(params.id as string | string[] | undefined)
}

/**
 * The path a catch-all segment matched, for Next, which hands it over as a list under the folder's own name:
 * `[...path]` as `params.path`. `undefined` when no parameter is a list.
 * SECURITY: read only as `params.id`, `[...path]` was checked with no id. Two lists cannot be told apart: refused.
 * @throws `IAM_VALIDATION_FAILED` for two lists, or for a path {@link resourceIdOf} refuses.
 */
export function catchAllIdOf(params: Readonly<Record<string, unknown>> | undefined): string | undefined {
  let list: string | undefined
  if (params !== undefined) {
    for (const key in params) {
      if (!Object.hasOwn(params, key) || !Array.isArray(params[key])) continue
      if (list !== undefined) unreadable(`two catch-all segments, which the guard cannot tell apart; ${HINT}`)
      list = key
    }
  }
  return list === undefined ? undefined : wildcardValueId(params?.[list])
}
