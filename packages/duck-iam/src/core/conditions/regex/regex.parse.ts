/** One part of a pattern and how often it may repeat. */
export interface Part {
  /**
   * `char` reads one character. `backref` reads a text the pattern has read before. `edge` (`^`, `$`, `\b`), `ahead` and
   * `behind` read nothing.
   */
  readonly kind: 'char' | 'backref' | 'edge' | 'ahead' | 'behind' | 'group'
  /** The part as written, without its quantifier and without the modifiers of the groups around it. */
  readonly source: string
  readonly min: number
  readonly max: number
  /** What a group or a lookaround holds, else empty. */
  readonly branches: Branches
}

/** The sequences between the `|` of a pattern or a group. */
export type Branches = readonly (readonly Part[])[]

const GROUP = /\((?:\?(?:(<?)[=!]|<[^>]*>|([a-z-]*):))?/y
const ESCAPE = /\\(?:x[\da-fA-F]{2}|u[\da-fA-F]{4}|c[a-zA-Z]|0[0-7]{0,2}|[1-9]\d*|[^c])/y
const NAMED_BACKREF = /\\k<[^>]*>/y
const CLASS = /\[(?:\\[\s\S]|[^\]\\])*\]/y
const QUANTIFIER = /(?:([*+?])|\{(\d+)(,?)(\d*)\})\??/y

/**
 * Reads a pattern into its parts, the way `new RegExp(pattern)` does.
 * NOTE: a pattern that does not compile is read as well. A bracket without a partner is passed over.
 */
export function parseRegex(pattern: string): Branches {
  // SECURITY: without a named group `\k<(a+)+>` is plain text around a group. With one it does not compile.
  const named = /\(\?<[^=!]/.test(pattern.replace(/\\[\s\S]|\[(?:\\[\s\S]|[^\]\\])*\]/g, '_'))
  let at = 0

  const take = (rule: RegExp): RegExpExecArray | null => {
    rule.lastIndex = at
    const found = rule.exec(pattern)
    if (found !== null) at = rule.lastIndex
    return found
  }

  const readBranches = (inGroup: boolean): Branches => {
    const branches: Part[][] = [[]]
    while (at < pattern.length) {
      const char = pattern[at]
      if (char !== '|' && char !== ')') {
        branches.at(-1)?.push(readPart())
        continue
      }
      at++
      if (char === '|') branches.push([])
      else if (inGroup) break
    }
    return branches
  }

  const readPart = (): Part => {
    const start = at
    const body = readBody()
    return { ...body, source: pattern.slice(start, at), ...readQuantifier() }
  }

  const readBody = (): Pick<Part, 'kind' | 'branches'> => {
    const group = take(GROUP)
    if (group !== null) {
      const [, behind] = group
      const branches = readBranches(true)
      return { branches, kind: behind === undefined ? 'group' : behind === '' ? 'ahead' : 'behind' }
    }
    if (named && take(NAMED_BACKREF) !== null) return { branches: [], kind: 'backref' }
    const escaped = take(ESCAPE)?.[0]
    if (escaped !== undefined) {
      return { branches: [], kind: /^\\[bB]/.test(escaped) ? 'edge' : /^\\[1-9]/.test(escaped) ? 'backref' : 'char' }
    }
    const char = pattern[at]
    if (take(CLASS) === null) at++
    return { branches: [], kind: char === '^' || char === '$' ? 'edge' : 'char' }
  }

  const readQuantifier = (): Pick<Part, 'min' | 'max'> => {
    const [, sign, least, comma, most] = take(QUANTIFIER) ?? []
    if (sign !== undefined) return { max: sign === '?' ? 1 : Infinity, min: sign === '+' ? 1 : 0 }
    if (least === undefined) return { max: 1, min: 1 }
    return { max: comma === '' ? Number(least) : most === '' ? Infinity : Number(most), min: Number(least) }
  }

  return readBranches(false)
}

/**
 * Every flag that a modifier such as `(?i:` or `(?-m:` names in a pattern.
 * SECURITY: Node 24 and 25 lose a modifier in some places and apply it in others, so where it stands tells nothing.
 */
export function modifiersOf(branches: Branches): ReadonlySet<string> {
  const flags = partsOf(branches).flatMap(({ kind, source }) =>
    kind === 'group' ? [...(/^\(\?([a-z-]*):/.exec(source)?.[1] ?? '')] : [],
  )
  return new Set(flags.filter((flag) => flag !== '-'))
}

/** Every part of a pattern, however deep. What a group holds comes before the group. */
export function partsOf(branches: Branches): Part[] {
  return branches.flat().flatMap((part) => [...partsOf(part.branches), part])
}

/** Whether a part can be passed without reading a character. */
export function canBeEmpty(part: Part): boolean {
  if (part.min === 0) return true
  if (part.kind === 'group') return part.branches.some((branch) => branch.every(canBeEmpty))
  return part.kind !== 'char'
}
