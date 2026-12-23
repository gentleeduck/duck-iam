/**
 * RFC 9562 UUIDv7, the id the three drizzle schemas give an assignment row that names none.
 * INFO: in place of the `uuid` package. Its 14.x ships ES modules alone, which `require()` cannot load on Node 18, 19
 * and 21, on Node 20 before 20.19 or on Node 22 before 22.12, and it reads `globalThis.crypto`, which Node 18 has only
 * when started with `--experimental-global-webcrypto`.
 *
 * Layout, most significant bits first: 48 bits of Unix milliseconds, the version 7, a 12-bit counter (`rand_a`), the
 * variant `10`, and 62 random bits (`rand_b`). The counter is RFC 9562's method 1. It starts each millisecond at a
 * random value below 2048 and counts up, so the ids one copy of this module makes sort in the order it made them. A
 * process that loads both the CommonJS and the ESM build holds two copies, and two ids they make in the same
 * millisecond can sort out of order.
 */

/** Fills `bytes` with crypto-strength random values. */
type RandomFill = (bytes: Uint8Array<ArrayBuffer>) => void

/** Set by the build: `true` in the CommonJS build and `false` in the ESM one. Unset under Vitest. */
declare const __IAM_CJS__: boolean | undefined

/** @internal Test seam: a generator over the given clock and random source, with a counter of its own. */
export function iamCreateUuidV7(now: () => number, fill: RandomFill): () => string {
  // Bytes 0-1 seed the counter, 2-9 are `rand_b`.
  const random = new Uint8Array(10)
  const view = new DataView(random.buffer)
  let lastMs = Number.NEGATIVE_INFINITY
  let counter = 0
  return () => {
    fill(random)
    const ms = now()
    if (ms > lastMs) {
      lastMs = ms
      counter = view.getUint16(0) & 0x7ff
    } else if (counter < 0xfff) {
      // The same millisecond, or a clock that went back: count on from the last id, so the order holds.
      counter += 1
    } else {
      // 4096 ids in one millisecond: take the next one, as RFC 9562 allows, rather than repeat or reorder.
      lastMs += 1
      counter = view.getUint16(0) & 0x7ff
    }
    const time = lastMs.toString(16).padStart(12, '0')
    const version = (0x7000 | counter).toString(16)
    const variant = (0x8000 | (view.getUint16(2) & 0x3fff)).toString(16)
    const tail = view.getUint32(4).toString(16).padStart(8, '0') + view.getUint16(8).toString(16).padStart(4, '0')
    return `${time.slice(0, 8)}-${time.slice(8)}-${version}-${variant}-${tail}`
  }
}

/**
 * Crypto-strength bytes from `globalThis.crypto`, which Node 19+, Bun, Deno, workers and browsers have. Node 18 has it
 * only when started with `--experimental-global-webcrypto`, so there the CommonJS build takes them from Node's `crypto`
 * module.
 * SECURITY: with neither, it throws. Nothing falls back to `Math.random`, whose ids another process could guess.
 */
function fillRandom(bytes: Uint8Array<ArrayBuffer>): void {
  const webCrypto: Crypto | undefined = globalThis.crypto
  if (typeof webCrypto?.getRandomValues === 'function') {
    webCrypto.getRandomValues(bytes)
    return
  }
  const nodeFill = nodeRandomFill()
  if (nodeFill === undefined) {
    throw new Error(
      '[@gentleduck/iam:drizzle] no globalThis.crypto to make an assignment id with. On Node 18, start Node with --experimental-global-webcrypto.',
    )
  }
  nodeFill(bytes)
}

/**
 * `randomFillSync` of Node's `crypto`, in the CommonJS build alone.
 * INFO: the ESM build has `__IAM_CJS__` false, which drops this body. A `require` there makes bundlers warn, and an
 * import of `node:crypto` would keep the schemas from loading on workers and edge runtimes. The `try` makes the
 * `require` optional to a bundler that reads the CommonJS build for a browser, and the bare name keeps it so: webpack 5
 * fails a browser build on a `node:` request even inside a `try`, but only warns that it cannot find `crypto`.
 */
function nodeRandomFill(): RandomFill | undefined {
  if (typeof __IAM_CJS__ !== 'boolean' || !__IAM_CJS__) return undefined
  try {
    // biome-ignore lint/style/useNodejsImportProtocol: webpack 5 fails a browser build on `node:crypto`, see above.
    return (require('crypto') as typeof import('node:crypto')).randomFillSync
  } catch {
    return undefined
  }
}

/** A UUIDv7 string, such as `019b4a3c-5d2e-7a41-9c3f-2b7e8d1f0a64`. */
export const iamUuidV7: () => string = iamCreateUuidV7(() => Date.now(), fillRandom)
