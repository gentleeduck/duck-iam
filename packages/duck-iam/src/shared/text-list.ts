/**
 * What stops `list` from being read as a list of text, if anything.
 * SECURITY: text would be read one letter at a time, and an entry that is not text equals none, so a deny that names it
 * would never apply.
 */
export function textListProblem(name: string, list: unknown): string | undefined {
  if (!Array.isArray(list)) return `\`${name}\` is not an array`
  // By index, which also sees a hole.
  for (let i = 0; i < list.length; i++) if (typeof list[i] !== 'string') return `\`${name}[${i}]\` is not a string`
  return undefined
}
