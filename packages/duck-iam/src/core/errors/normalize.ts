/**
 * What a value reads as when it cannot be turned into text: `String()` throws for an object with no prototype, and
 * `instanceof` for a Proxy whose `getPrototypeOf` throws.
 */
const NO_TEXT = 'a value that cannot be turned into text'

/**
 * Coerces an unknown catch value into a real `Error`, for callers that need one (an `onError` hook, `Error | null`
 * state).
 * SECURITY: never throws. It runs inside a catch, and a throw from there escapes the code that was handling the error:
 * on Express 4, whose middleware promise nobody awaits, that stopped the process.
 */
export function toError(err: unknown): Error {
  try {
    return err instanceof Error ? err : new Error(String(err))
  } catch {
    return new Error(NO_TEXT)
  }
}

/**
 * A value as text for an error: itself when it is text, else JSON, so that the list `["eq"]` does not read as `eq`.
 * Never throws, as {@link toError} does not.
 */
export function toErrorText(value: unknown): string {
  if (typeof value === 'string') return value
  try {
    return JSON.stringify(value) ?? String(value)
  } catch {
    try {
      return String(value)
    } catch {
      return NO_TEXT
    }
  }
}

/**
 * A catch value's message, for callers that only log or report a string (never construct an `Error` just to read
 * `.message`).
 * Never throws, as {@link toError} does not.
 */
export function toErrorMessage(err: unknown): string {
  try {
    return err instanceof Error ? err.message : String(err)
  } catch {
    return NO_TEXT
  }
}
