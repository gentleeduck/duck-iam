/**
 * Values filed under action or resource patterns, found again by what the patterns match.
 * PERF: a value can only match `'*'`, itself, or a prefix of some length in use. A check looks in those places alone,
 * so more patterns cost it nothing, and in a loop, so it allocates no list.
 */
export class PatternMap<T> {
  private _all: T | undefined
  private readonly _exact = new Map<string, T>()
  /** By the pattern without its `*`. */
  private readonly _byPrefix = new Map<string, T>()
  /** Every length a prefix has, once. */
  private readonly _prefixLengths: number[] = []
  private readonly _separators: ':' | ':.'
  /**
   * How many places {@link at} has to look in: `'*'`, the value itself, then one per prefix length. `0` while nothing is
   * filed. It depends on the patterns alone, never on the value.
   */
  places = 0

  /** @param separators - What comes before the `*` of a prefix pattern: `':'` for actions, `':.'` for resources. */
  constructor(separators: ':' | ':.') {
    this._separators = separators
  }

  /** The value filed under `pattern`, made by `create` the first time. */
  getOrAdd(pattern: string, create: () => T): T {
    if (pattern === '*') {
      this._all ??= create()
      this.places = 2 + this._prefixLengths.length
      return this._all
    }
    const isPrefix = pattern.endsWith('*') && this._separators.includes(pattern.charAt(pattern.length - 2))
    const key = isPrefix ? pattern.slice(0, -1) : pattern
    const filed = isPrefix ? this._byPrefix : this._exact
    const known = filed.get(key)
    if (known !== undefined) return known
    const added = create()
    filed.set(key, added)
    if (isPrefix && !this._prefixLengths.includes(key.length)) this._prefixLengths.push(key.length)
    this.places = 2 + this._prefixLengths.length
    return added
  }

  /**
   * What one place holds for `value`. All places together hold what `matchesAction` or `matchesResource` would pick
   * by trying every pattern, each once.
   */
  at(place: number, value: string): T | undefined {
    if (place === 0) return this._all
    if (place === 1) return this._exact.get(value)
    const length = this._prefixLengths[place - 2]
    if (length === undefined || value.length < length) return undefined
    // PERF: only cut where a prefix can end.
    return this._separators.includes(value.charAt(length - 1)) ? this._byPrefix.get(value.slice(0, length)) : undefined
  }
}
