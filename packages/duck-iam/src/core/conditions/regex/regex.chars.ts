import { canBeEmpty, modifiersOf, type Part, parseRegex } from './regex.parse'

/** A set of characters, one bit for each sample. Two sets share a character when they share a bit. */
export type Chars = bigint

export const ANY_CHAR: Chars = -1n
const NO_CHAR: Chars = 0n

/** Answers which characters a part can read as its whole text, its own quantifier left out. */
export interface CharsOf {
  (part: Part): Chars
  /** The most ranges of characters that V8 can hold for a class, in any reading of it. `Infinity` if it is unknown. */
  readonly rangesOf: (part: Part) => number
}

/** What the engine answers about one part, in every reading of it. */
interface Reading {
  readonly chars: Chars
  readonly ranges: number
}

const UNKNOWN: Reading = { chars: ANY_CHAR, ranges: Infinity }

/** Every character at which `\d`, `\w`, `\s`, `.` or an escape like `\t` starts or stops reading. */
const CLASS_EDGES =
  '\b\t\n\v\f\r\x0e !0:A[_`a{\xa0\xa1\u1680\u1681\u2000\u200b\u2028\u202a\u202f\u2030\u205f\u2060\u3000\u3001\ufeff\uff00'

/** A character written as `\x61`, `\u0061`, `\cA` or `\141`, and in a class also as `\c1` or `\c_`. */
const CODED_CHAR = /\\(?:x([\da-fA-F]{2})|u([\da-fA-F]{4})|c(\w)|([0-3][0-7]{0,2}|[4-7][0-7]?))/g

/**
 * Gets ready to answer which characters the parts of `pattern` can read.
 * SECURITY: the regex engine is only asked about parts of one character. Asked about a group like `((|)(|)(|)...)` it
 * can be busy for hours.
 */
export function charReader(pattern: string): CharsOf {
  const samples = samplesOf(pattern)
  // SECURITY: Node 24 and 25 lose the `i` of `(?i:` in some places and apply it to parts outside in others. So every part
  // is read with and without each flag that a modifier names, and can read what any of these readings can.
  const modifiers = modifiersOf(parseRegex(pattern))
  const flags = ['']
  for (const flag of ['i', 's']) if (modifiers.has(flag)) flags.push(...flags.map((others) => others + flag))
  const known = new Map<string, Reading>()

  const read = (part: Part): Reading => {
    let reading = known.get(part.source)
    if (reading === undefined) {
      reading = askEngine(part.source, samples, flags)
      known.set(part.source, reading)
    }
    return reading
  }

  const charsOf = (part: Part): Chars => {
    if (part.kind === 'backref') return ANY_CHAR
    if (part.kind === 'group') return union(part.branches.map(charsOfBranch))
    return part.kind === 'char' ? read(part).chars : NO_CHAR
  }

  /** One part reads the character, and all others are passed without reading. */
  const charsOfBranch = (branch: readonly Part[]): Chars => {
    const needed = branch.filter((part) => !canBeEmpty(part))
    if (needed.length > 1 || needed.some((part) => part.min > 1)) return NO_CHAR
    return union((needed.length === 1 ? needed : branch).map(charsOf))
  }

  return Object.assign(charsOf, { rangesOf: (part: Part): number => (part.kind === 'char' ? read(part).ranges : 0) })
}

function union(sets: readonly Chars[]): Chars {
  return sets.reduce((all, chars) => all | chars, NO_CHAR)
}

function askEngine(source: string, samples: readonly string[], flags: readonly string[]): Reading {
  let chars = NO_CHAR
  let ranges = 0
  for (const flag of flags) {
    // SECURITY: a part that does not compile alone counts as one that reads everything. So does one that ignores the
    // case of a letter outside ASCII, since the samples can miss its other case.
    if (flag.includes('i') && /[\x80-\uffff]|\\[xu\d]/.test(source)) return UNKNOWN
    let part: RegExp
    try {
      part = new RegExp(`^(?:${source})$`, flag)
    } catch {
      return UNKNOWN
    }
    const reads = BigInt(`0b${samples.map((sample) => Number(part.test(sample))).join('')}`)
    chars |= reads
    ranges = Math.max(ranges, rangesIn(reads))
  }
  return { chars, ranges }
}

/** The runs of samples in a set. The samples are in order, so each run is one range of characters. */
function rangesIn(chars: Chars): number {
  let ranges = 0
  // The last sample of each run is the one whose next sample is not in the set.
  for (let lasts = chars & ~(chars >> 1n); lasts !== 0n; lasts &= lasts - 1n) ranges++
  return ranges
}

/**
 * One character for every stretch of characters that no part of the pattern can tell apart, in order.
 * A part starts and stops reading at a character that the pattern spells out, or at one of {@link CLASS_EDGES}.
 */
function samplesOf(pattern: string): string[] {
  const spelledOut = Array.from(pattern.matchAll(CODED_CHAR), ([, hex2, hex4, control, octal]) => {
    if (control !== undefined) return String.fromCharCode(control.charCodeAt(0) % 32)
    return String.fromCharCode(
      octal === undefined ? Number.parseInt(hex2 ?? hex4 ?? '0', 16) : Number.parseInt(octal, 8),
    )
  }).join('')
  const starts = new Set(['\0', ...CLASS_EDGES])
  const text = pattern + spelledOut
  // `(?i:` reads both cases of a letter.
  for (const char of (text + text.toLowerCase() + text.toUpperCase()).split('')) {
    starts.add(char).add(String.fromCharCode(char.charCodeAt(0) + 1))
  }
  return [...starts].sort()
}
