import React from 'react'
import { toErrorMessage } from '../../core/errors/normalize'
import type { IamPrimitives } from '../../core/types'
import { iamNarrowAttributes } from '../../shared/attributes'
import { safeParseJson } from './format'
import type { IamIDevtoolsEngine } from './types'

const EMPTY_DRAFT = '{}'

/**
 * Shared state behind the Subjects panel (v1 and v2): reads one subject's attributes, and writes them and its role
 * assignments through `engine.admin`.
 * NOTE: everything here belongs to `subjectId`. Another id drops it, and the id stays while a request is on its way,
 * because `saveAttrs` would write one subject's attributes to the other.
 */
export function useIamSubjectsPanel(engine: IamIDevtoolsEngine) {
  const [subjectId, setId] = React.useState('')
  const [attrs, setAttrs] = React.useState<IamPrimitives.Attributes | null>(null)
  const [attrsDraft, setAttrsDraft] = React.useState(EMPTY_DRAFT)
  const [roleId, setRoleId] = React.useState('')
  const [scope, setScope] = React.useState('')
  const [busy, setBusy] = React.useState(false)
  const [error, setError] = React.useState<string | null>(null)
  const [status, setStatus] = React.useState<string | null>(null)

  const setSubjectId = (id: string) => {
    if (busy) return
    setId(id)
    setAttrs(null)
    setAttrsDraft(EMPTY_DRAFT)
    setError(null)
    setStatus(null)
  }

  /** Every request shares this frame: clear both messages, run, report. */
  async function attempt(what: () => Promise<string>) {
    setError(null)
    setStatus(null)
    setBusy(true)
    try {
      setStatus(await what())
    } catch (err) {
      setError(toErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  /** Puts what is stored on screen and into the JSON box; returns the number of attributes. */
  async function read(): Promise<number> {
    const stored = await engine.admin.getAttributes(subjectId)
    setAttrs(stored)
    setAttrsDraft(JSON.stringify(stored, null, 2))
    return Object.keys(stored).length
  }

  const load = () => {
    if (!subjectId) return setError('subject id required')
    return attempt(async () => `loaded ${await read()} attributes`)
  }

  const saveAttrs = () => {
    const parsed = safeParseJson(attrsDraft)
    if (parsed.error) return setError(`attributes JSON: ${parsed.error}`)
    // Narrow first: `setAttributes` writes whatever it is given, and this came from a textarea.
    const attributes = parsed.value === undefined ? {} : iamNarrowAttributes(parsed.value)
    if (attributes === null) return setError('attributes JSON: expected an object of scalar values')
    // SECURITY: only the keys whose value differs from what was loaded. The box holds every key it loaded, so a save
    // of the whole box wrote those back over what another writer stored since: a ban set after the load was lifted by
    // a save meant to change the team. A box nothing was loaded into is written whole.
    const changed = attrs === null ? attributes : changedSince(attrs, attributes)
    return attempt(async () => {
      if (attrs !== null && Object.keys(changed).length === 0) {
        await read()
        return 'no attribute changed'
      }
      await engine.admin.setAttributes(subjectId, changed)
      // Saving merges, so a key that is no longer in the JSON is still stored.
      await read()
      return 'attributes saved'
    })
  }

  const assign = () => {
    if (!roleId) return setError('role id required')
    return attempt(async () => {
      await engine.admin.assignRole(subjectId, roleId, scope || undefined)
      return `assigned ${roleId}${scope ? ` @ ${scope}` : ''}`
    })
  }

  const revoke = () => {
    if (!roleId) return setError('role id required')
    return attempt(async () => {
      await engine.admin.revokeRole(subjectId, roleId, scope || undefined)
      return `revoked ${roleId}${scope ? ` @ ${scope}` : ''}`
    })
  }

  return {
    assign,
    attrs,
    attrsDraft,
    busy,
    error,
    load,
    revoke,
    roleId,
    saveAttrs,
    scope,
    setAttrsDraft,
    setRoleId,
    setScope,
    setSubjectId,
    status,
    subjectId,
  }
}

/** The entries of `next` whose value differs from the one `loaded` holds for that key, a list compared by its items. */
function changedSince(loaded: IamPrimitives.Attributes, next: IamPrimitives.Attributes): IamPrimitives.Attributes {
  const out: IamPrimitives.Attributes = {}
  for (const [key, value] of Object.entries(next)) {
    if (Object.hasOwn(loaded, key) && sameValue(loaded[key], value)) continue
    // As `iamNarrowAttributes` stores a key: `out[key] = value` runs the inherited setter for `__proto__`.
    Object.defineProperty(out, key, { configurable: true, enumerable: true, value, writable: true })
  }
  return out
}

function sameValue(a: unknown, b: unknown): boolean {
  if (!Array.isArray(a) || !Array.isArray(b)) return Object.is(a, b)
  return a.length === b.length && a.every((item, i) => Object.is(item, b[i]))
}
