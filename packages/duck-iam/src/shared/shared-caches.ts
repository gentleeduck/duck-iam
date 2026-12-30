/**
 * One registry of the process-wide caches, shared by every copy of this package a process loads: the ESM and the
 * CommonJS build, or two versions. Each copy keeps caches of its own, so a flush from one copy has to reach the rest.
 * NOTE: a copy from before 6.1.0 does not register, and keeps its caches.
 */

/** Clears one copy's cache. */
type Clear = () => void

const REGISTRY = Symbol.for('@gentleduck/iam:shared-caches')

/** This copy's own, should the shared one be unusable: then a flush reaches this copy alone. */
const ownClears = new Set<Clear>()

/** The registry on `globalThis`, made on first use by whichever copy comes first. */
function registry(): Set<Clear> {
  const found: unknown = Reflect.get(globalThis, REGISTRY)
  if (found instanceof Set) return found
  if (found !== undefined) return ownClears
  const made = new Set<Clear>()
  const defined = Reflect.defineProperty(globalThis, REGISTRY, { value: made })
  return defined ? made : ownClears
}

/** Registers `clear` with the flush every copy of this package runs. */
export function iamRegisterSharedCache(clear: Clear): void {
  ownClears.add(clear)
  registry().add(clear)
}

/**
 * Runs every registered clear, of every copy. One that throws is reported, and the rest still run.
 * NOTE: this copy's own run too, should the registry have lost them.
 */
export function iamClearSharedCaches(): void {
  const clears = new Set([...registry(), ...ownClears])
  for (const clear of clears) {
    try {
      clear()
    } catch (err) {
      console.error('[@gentleduck/iam:engine] a shared cache could not be cleared:', err)
    }
  }
}
