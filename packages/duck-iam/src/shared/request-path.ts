import { IAM_RESERVED_REFUSAL } from './reserved'

/**
 * The body of `iamNormalizePathname` (`src/server/generic`), which documents it: decodes once, as routers do, then
 * collapses slashes and dot segments.
 */
export function normalizePathname(pathname: string): string {
  let decoded = pathname
  try {
    decoded = decodeURIComponent(pathname)
  } catch {
    // Malformed percent-escape: keep the raw form so matching still runs.
  }
  const collapsed = decoded.replace(/\/{2,}/g, '/')
  const out: string[] = []
  for (const segment of collapsed.split('/')) {
    if (segment === '' || segment === '.') continue
    if (segment === '..') {
      out.pop()
      continue
    }
    out.push(segment)
  }
  const joined = `/${out.join('/')}`
  return joined !== '/' && collapsed.endsWith('/') ? `${joined}/` : joined
}

/**
 * The body of `iamPathIsAmbiguous` (`src/server/generic`), which documents it: whether a raw path segment could be read
 * one way here and another way by the router serving the request.
 */
export function pathIsAmbiguous(raw: string): boolean {
  for (const segment of raw.split('/')) {
    if (segment === '.' || segment === '..') return true
    // INFO: a literal `\` too: the WHATWG URL parser turns it into `/` before resolving dot segments.
    if (segment.includes('\\')) return true
    if (!segment.includes('%')) continue
    let decoded: string
    try {
      decoded = decodeURIComponent(segment)
    } catch {
      // A malformed escape is decoded by nobody here and by something
      // downstream - which is the definition of ambiguous.
      return true
    }
    if (decoded === '.' || decoded === '..') return true
    // `%` again means double-encoded: a router that decodes twice sees a
    // different path than a router that decodes once.
    if (/[/\\%\0]/.test(decoded)) return true
  }
  return false
}

/** The resource a path names, as `iamDefaultResource` gives it. */
export interface IPathResource {
  type: string
  id: string | undefined
  attributes: Record<string, never>
}

/**
 * `{ type, id }` from the segments of a path that follow its first `skip` ones: `iamDefaultResource` (`src/server/generic`)
 * is this with `skip` 0. The Hono middleware skips its mount point, so it reads the path below it without copying it.
 * SECURITY: an ambiguous or still-encoded path gets the refusal token, which the engine refuses outright. The skipped
 * segments are checked with the rest, since a mount point does not make an ambiguous path safe.
 * INFO: a caller that skips segments must have matched each one to a non-empty segment of `pathname`. Once the path
 * passes the ambiguity check, decoding it adds no `/` and resolves no dot segment, so those are its first normalized
 * segments.
 */
export function resourceOfPath(pathname: string | undefined, skip: number): IPathResource {
  // SECURITY: a request with no path to read is refused. Read as `/`, it was the type `root`, so a user who may read
  // the home page passed for whatever the request named.
  if (typeof pathname !== 'string') return { attributes: {}, id: undefined, type: IAM_RESERVED_REFUSAL }
  const raw = pathname
  if (pathIsAmbiguous(raw)) {
    return { attributes: {}, id: undefined, type: IAM_RESERVED_REFUSAL }
  }
  const parts = normalizePathname(raw).split('/').filter(Boolean)
  if (parts.some((segment) => segment.includes('%'))) {
    return { attributes: {}, id: undefined, type: IAM_RESERVED_REFUSAL }
  }
  // SECURITY: the empty path below a mount point is the mount's own index page, as `/admin` under `app.use('/admin/*')`.
  // Read as `root`, the home page's type, a grant on one area's index opened every other area's, so it is refused.
  return { attributes: {}, id: parts[skip + 1], type: parts[skip] ?? (skip === 0 ? 'root' : IAM_RESERVED_REFUSAL) }
}
