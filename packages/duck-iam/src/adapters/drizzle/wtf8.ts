/**
 * Text bun:sqlite wrote for half of a UTF-16 surrogate pair. It binds such a half as its three-byte WTF-8 form, `ED A0
 * 80` to `ED BF BF`, which is not UTF-8, where every other driver binds U+FFFD. Every SQLite driver reads those bytes
 * back as three U+FFFD, so a row 6.0.0 wrote that way lists under an id no bind of that id reaches.
 */

/** A `GLOB` over `hex(column)` that holds for every text with such a half, and for a few without, which a read sorts out. */
export const HALF_IN_HEX_GLOB = '*ED[AB]*'

const LONE_HALF = /[\uD800-\uDFFF]/gu
const decoder = new TextDecoder()

/** The bytes a `hex()` of SQLite spells. */
function bytesOf(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length >> 1)
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return bytes
}

/** The text a SQLite driver reads back from the bytes `hex` spells: each byte that is not UTF-8 as U+FFFD. */
export function readBackFromHex(hex: string): string {
  return decoder.decode(bytesOf(hex))
}

/** The text bun:sqlite was given for the bytes `hex` spells: each WTF-8 half read as that half. */
export function writtenFromHex(hex: string): string {
  const bytes = bytesOf(hex)
  let out = ''
  let from = 0
  for (let i = 0; i + 2 < bytes.length; i++) {
    const b1 = bytes[i + 1] as number
    const b2 = bytes[i + 2] as number
    if (bytes[i] !== 0xed || b1 < 0xa0 || b1 > 0xbf || b2 < 0x80 || b2 > 0xbf) continue
    out += decoder.decode(bytes.subarray(from, i)) + String.fromCharCode(0xd000 | ((b1 & 0x3f) << 6) | (b2 & 0x3f))
    from = i + 3
    i += 2
  }
  return out + decoder.decode(bytes.subarray(from))
}

const encoder = new TextEncoder()

/** The `hex()` SQLite gives for `text` as bun:sqlite writes it: UTF-8, with each lone half as its WTF-8 bytes. */
export function wtf8HexOf(text: string): string {
  let hex = ''
  for (const ch of text) {
    const unit = ch.charCodeAt(0)
    const bytes =
      ch.length === 1 && unit >= 0xd800 && unit <= 0xdfff
        ? [0xed, 0x80 | ((unit >> 6) & 0x3f), 0x80 | (unit & 0x3f)]
        : encoder.encode(ch)
    for (const byte of bytes) hex += byte.toString(16).toUpperCase().padStart(2, '0')
  }
  return hex
}

/** `text` as a SQLite driver reads it back after bun:sqlite wrote it: each lone half as three U+FFFD. */
export function readBackFromWtf8(text: string): string {
  return text.replace(LONE_HALF, '\uFFFD\uFFFD\uFFFD')
}
