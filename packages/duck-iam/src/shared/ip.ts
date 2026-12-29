/**
 * The one spelling of an IP address, as `environment.ip` carries it.
 *
 * SECURITY: a rule on `environment.ip` compares text, so one address written two ways is two addresses to it. A deny on
 * `1.2.3.4` missed the same client reported as `::ffff:1.2.3.4` by a dual-stack listener, as `1.2.3.4:5678` by a proxy
 * that keeps the port, or as IPv6 in capitals or with its zeros written out. Each is read here as the address it names:
 * a port and brackets are taken off, an IPv4 address mapped into IPv6 becomes the IPv4 address, and IPv6 is written in
 * lower case with its longest run of zero groups as `::` (RFC 5952). Text that names no address, or names one in a way
 * some reader takes otherwise, such as `01.2.3.4`, which some read as octal, gives `undefined`.
 * SECURITY: a condition on `environment.ip` written in another spelling, such as a deny on `'::ffff:10.0.0.5'`, never
 * matches the address the request now carries, so `validatePolicy` warns for one and names the spelling to write.
 * NOTE: written here rather than with `node:net`, since the integrations run on edge runtimes too.
 *
 * @param text - The address as a header or the framework reports it, trimmed, with no list around it.
 * @returns The address, or `undefined`.
 */
export function iamNormalizeIp(text: string): string | undefined {
  if (text.startsWith('[')) {
    const close = text.indexOf(']')
    if (close === -1 || !isPortSuffix(text.slice(close + 1))) return undefined
    return ipv6Text(text.slice(1, close))
  }
  const first = text.indexOf(':')
  if (first === -1) return ipv4Text(text)
  // IPv6 has two colons at least, so one colon is an IPv4 address with its port.
  if (text.indexOf(':', first + 1) === -1) {
    return isPortSuffix(text.slice(first)) ? ipv4Text(text.slice(0, first)) : undefined
  }
  return ipv6Text(text)
}

/** Whether `suffix` is nothing or `:` and a port from 0 to 65535. */
function isPortSuffix(suffix: string): boolean {
  if (suffix === '') return true
  if (!/^:\d{1,5}$/.test(suffix)) return false
  return Number(suffix.slice(1)) <= 65535
}

/** The four octets of a dotted IPv4 address, each written in decimal with no leading zero, or `undefined`. */
function ipv4Octets(text: string): number[] | undefined {
  const parts = text.split('.')
  if (parts.length !== 4) return undefined
  const octets: number[] = []
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return undefined
    const octet = Number(part)
    if (octet > 255) return undefined
    octets.push(octet)
  }
  return octets
}

function ipv4Text(text: string): string | undefined {
  return ipv4Octets(text)?.join('.')
}

/**
 * The eight groups of an IPv6 address, or `undefined`. One `::` stands for one zero group or more, and the last two
 * groups may be written as a dotted IPv4 address.
 */
function ipv6Groups(text: string): number[] | undefined {
  const halves = text.split('::')
  if (halves.length > 2) return undefined
  const head = groupsOf(halves[0] as string, halves.length === 1)
  const tail = halves.length === 2 ? groupsOf(halves[1] as string, true) : []
  if (head === undefined || tail === undefined) return undefined
  const given = head.length + tail.length
  if (halves.length === 1 ? given !== 8 : given > 7) return undefined
  return [...head, ...new Array<number>(8 - given).fill(0), ...tail]
}

/** The groups of one side of a `::`, the last of which may be an IPv4 address when `last` is set. */
function groupsOf(side: string, last: boolean): number[] | undefined {
  if (side === '') return []
  const parts = side.split(':')
  const groups: number[] = []
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i] as string
    if (last && i === parts.length - 1 && part.includes('.')) {
      const octets = ipv4Octets(part)
      if (octets === undefined) return undefined
      groups.push(
        ((octets[0] as number) << 8) | (octets[1] as number),
        ((octets[2] as number) << 8) | (octets[3] as number),
      )
      continue
    }
    if (!/^[0-9A-Fa-f]{1,4}$/.test(part)) return undefined
    groups.push(Number.parseInt(part, 16))
  }
  return groups
}

/** An IPv6 address, with an optional `%zone`, in its one spelling; an IPv4-mapped one as its IPv4 address. */
function ipv6Text(text: string): string | undefined {
  const percent = text.indexOf('%')
  const zone = percent === -1 ? undefined : text.slice(percent + 1)
  if (zone !== undefined && !/^[\w.~-]+$/.test(zone)) return undefined
  const groups = ipv6Groups(percent === -1 ? text : text.slice(0, percent))
  if (groups === undefined) return undefined
  if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
    // An IPv4 address mapped into IPv6 carries no zone.
    if (zone !== undefined) return undefined
    const high = groups[6] as number
    const low = groups[7] as number
    return `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`
  }
  // The longest run of two zero groups or more, the first of equal runs, becomes `::`.
  let runStart = -1
  let runLength = 0
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++
      continue
    }
    let end = i
    while (end < 8 && groups[end] === 0) end++
    if (end - i > runLength) {
      runStart = i
      runLength = end - i
    }
    i = end
  }
  const hex = groups.map((group) => group.toString(16))
  const written =
    runLength < 2 ? hex.join(':') : `${hex.slice(0, runStart).join(':')}::${hex.slice(runStart + runLength).join(':')}`
  return zone === undefined ? written : `${written}%${zone}`
}
