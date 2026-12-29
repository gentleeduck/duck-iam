import { describe, expect, it } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine'
import { iamExtractEnvironment } from '../index'

// SECURITY: reading forwarding headers is opt-in, since without a proxy the client sets them itself.
// These pin the normalization an app behind a real proxy gets; the default is pinned below.
describe('iamExtractEnvironment XFF normalization under trustProxy', () => {
  it('takes the leftmost IP from a multi-proxy XFF', () => {
    const env = iamExtractEnvironment(
      { headers: { 'x-forwarded-for': '1.2.3.4, 5.6.7.8, 10.0.0.1' } },
      { trustProxy: true },
    )
    expect(env.ip).toBe('1.2.3.4')
  })

  it('trims whitespace around the leftmost entry', () => {
    const env = iamExtractEnvironment({ headers: { 'x-forwarded-for': '   1.2.3.4   ' } }, { trustProxy: true })
    expect(env.ip).toBe('1.2.3.4')
  })

  it('handles single-entry XFF unchanged (most common case)', () => {
    const env = iamExtractEnvironment({ headers: { 'x-forwarded-for': '203.0.113.1' } }, { trustProxy: true })
    expect(env.ip).toBe('203.0.113.1')
  })

  it('takes the brackets off an IPv6 address', () => {
    const env = iamExtractEnvironment(
      { headers: { 'x-forwarded-for': '[2001:db8::1], 10.0.0.1' } },
      { trustProxy: true },
    )
    expect(env.ip).toBe('2001:db8::1')
  })

  it('keeps an IPv6 address written the short way', () => {
    const env = iamExtractEnvironment({ headers: { 'x-forwarded-for': '2001:db8::1' } }, { trustProxy: true })
    expect(env.ip).toBe('2001:db8::1')
  })

  it('prefers req.ip over XFF when set (framework-trusted value wins)', () => {
    const env = iamExtractEnvironment(
      { ip: '10.0.0.1', headers: { 'x-forwarded-for': '1.2.3.4' } },
      { trustProxy: true },
    )
    expect(env.ip).toBe('10.0.0.1')
  })

  it('falls back to x-real-ip when XFF is absent', () => {
    const env = iamExtractEnvironment({ headers: { 'x-real-ip': '203.0.113.1' } }, { trustProxy: true })
    expect(env.ip).toBe('203.0.113.1')
  })

  it('applies normalization to x-real-ip too', () => {
    const env = iamExtractEnvironment({ headers: { 'x-real-ip': '  1.2.3.4  , 5.6.7.8' } }, { trustProxy: true })
    expect(env.ip).toBe('1.2.3.4')
  })

  it('returns undefined when XFF + x-real-ip both empty', () => {
    const env = iamExtractEnvironment({ headers: { 'x-forwarded-for': '', 'x-real-ip': '' } }, { trustProxy: true })
    expect(env.ip).toBeUndefined()
  })

  it('returns undefined when XFF leftmost is whitespace-only', () => {
    const env = iamExtractEnvironment({ headers: { 'x-forwarded-for': '   ,1.2.3.4' } }, { trustProxy: true })
    expect(env.ip).toBeUndefined()
  })

  it('rejects oversize XFF (>4096 chars) entirely', () => {
    const big = '1.2.3.4,'.repeat(1000)
    const env = iamExtractEnvironment({ headers: { 'x-forwarded-for': big } }, { trustProxy: true })
    expect(env.ip).toBeUndefined()
  })

  it('rejects an oversize leftmost entry (>256 chars)', () => {
    const long = 'A'.repeat(257) + ',1.2.3.4'
    const env = iamExtractEnvironment({ headers: { 'x-forwarded-for': long } }, { trustProxy: true })
    expect(env.ip).toBeUndefined()
  })

  it('gives no ip for a leftmost entry that is no address', () => {
    const sized = 'A'.repeat(256) + ',1.2.3.4'
    const env = iamExtractEnvironment({ headers: { 'x-forwarded-for': sized } }, { trustProxy: true })
    expect(env.ip).toBeUndefined()
  })

  it('handles array-shaped header value (Node.js req.headers)', () => {
    const env = iamExtractEnvironment({ headers: { 'x-forwarded-for': ['1.2.3.4, 5.6.7.8'] } }, { trustProxy: true })
    expect(env.ip).toBe('1.2.3.4')
  })

  it('handles Headers instance', () => {
    const h = new Headers({ 'x-forwarded-for': '1.2.3.4, 5.6.7.8' })
    const env = iamExtractEnvironment({ headers: h }, { trustProxy: true })
    expect(env.ip).toBe('1.2.3.4')
  })

  it('returns undefined when no source provides IP', () => {
    const env = iamExtractEnvironment({}, { trustProxy: true })
    expect(env.ip).toBeUndefined()
  })
})

describe('iamExtractEnvironment does not guess the client IP', () => {
  it('ignores x-forwarded-for by default', () => {
    expect(iamExtractEnvironment({ headers: { 'x-forwarded-for': '1.2.3.4' } }).ip).toBeUndefined()
  })

  it('ignores x-real-ip by default', () => {
    expect(iamExtractEnvironment({ headers: { 'x-real-ip': '1.2.3.4' } }).ip).toBeUndefined()
  })

  it('ignores req.ip by default', () => {
    // Even the framework value: only express reports a socket peer, so honouring it would split the integrations.
    expect(iamExtractEnvironment({ ip: '10.0.0.1' }).ip).toBeUndefined()
  })

  it('still reports the user agent and a timestamp', () => {
    const env = iamExtractEnvironment({ headers: { 'user-agent': 'curl/8' } })
    expect(env.userAgent).toBe('curl/8')
    expect(typeof env.timestamp).toBe('number')
  })
})

// SECURITY: under `trustProxy` the client's own `X-Forwarded-For` became `environment.ip` whenever the framework's
// `req.ip` was undefined, as Express's is once the client has gone or on a Unix socket, so the client picked the
// address an IP rule saw. A framework that has an `ip` field has said what the address is.
describe('iamExtractEnvironment reads the forwarding headers only from a request with no ip field', () => {
  it('gives no ip when the request has an ip field that is undefined', () => {
    const env = iamExtractEnvironment(
      { headers: { 'x-forwarded-for': '6.6.6.6', 'x-real-ip': '6.6.6.6' }, ip: undefined },
      { trustProxy: true },
    )
    expect(env.ip).toBeUndefined()
  })

  it('gives no ip when an ip getter of the request answers undefined', () => {
    class ClosedRequest {
      headers = { 'x-forwarded-for': '6.6.6.6' }
      get ip(): string | undefined {
        return undefined
      }
    }
    expect(iamExtractEnvironment(new ClosedRequest(), { trustProxy: true }).ip).toBeUndefined()
  })

  it('control: a fetch Request, which has no ip field, is read from its forwarding headers', () => {
    const req = new Request('https://app.test/', { headers: { 'x-forwarded-for': '203.0.113.9, 10.0.0.1' } })
    expect(iamExtractEnvironment(req, { trustProxy: true }).ip).toBe('203.0.113.9')
  })
})

// SECURITY: a deny list on `environment.ip` compares text, so a blocked client whose address reached the app spelt
// another way, as `::ffff:1.2.3.4` from a dual-stack listener, `1.2.3.4:5678` from a proxy, or IPv6 in capitals or
// written out, was not on it.
describe('iamExtractEnvironment gives one spelling of each address', () => {
  it.each([
    ['::ffff:1.2.3.4', '1.2.3.4'],
    ['::FFFF:1.2.3.4', '1.2.3.4'],
    ['::ffff:102:304', '1.2.3.4'],
    ['1.2.3.4:5678', '1.2.3.4'],
    ['[::ffff:1.2.3.4]:443', '1.2.3.4'],
    ['[2001:db8::1]:443', '2001:db8::1'],
    ['2001:DB8::1', '2001:db8::1'],
    ['2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::1'],
    ['0:0:0:0:0:0:0:1', '::1'],
    ['::', '::'],
    ['2001:db8:0:1:1:1:1:1', '2001:db8:0:1:1:1:1:1'],
    ['2001:0:0:1:0:0:0:1', '2001:0:0:1::1'],
    ['2001:db8:0:0:1:0:0:1', '2001:db8::1:0:0:1'],
    ['1::', '1::'],
    ['::1.2.3.4', '::102:304'],
    ['fe80::1%eth0', 'fe80::1%eth0'],
  ])('reads %s as %s', (raw, normalised) => {
    expect(iamExtractEnvironment({ ip: raw }, { trustProxy: true }).ip).toBe(normalised)
    expect(iamExtractEnvironment({ headers: { 'x-forwarded-for': `${raw}, 10.0.0.1` } }, { trustProxy: true }).ip).toBe(
      normalised,
    )
  })

  it.each([
    'not-an-ip',
    '1.2.3',
    '1.2.3.4.5',
    '256.1.1.1',
    '01.2.3.4',
    '1.2.3.4:',
    '1.2.3.4:99999',
    '1.2.3.4:port',
    '2001:db8::1::2',
    '2001:db8:1:2:3:4:5:6:7',
    '12345::1',
    '[2001:db8::1',
    '[1.2.3.4]',
    '2001:db8::1]:443',
    'fe80::1%',
    ':1',
    '1:',
  ])('gives no ip for %s, which names no address one way', (raw) => {
    expect(iamExtractEnvironment({ ip: raw }, { trustProxy: true }).ip).toBeUndefined()
  })

  it('a deny written in the one spelling holds for the client however the address arrives', async () => {
    const adapter = new IamMemoryAdapter({
      assignments: { u: ['reader'] },
      policies: [
        {
          algorithm: 'deny-overrides',
          id: 'blocked-ips',
          name: 'blocked ips',
          rules: [
            {
              actions: ['*'],
              conditions: { all: [{ field: 'environment.ip', operator: 'in', value: ['1.2.3.4', '2001:db8::1'] }] },
              effect: 'deny',
              id: 'blocked',
              priority: 10,
              resources: ['*'],
            },
            {
              actions: ['*'],
              conditions: { all: [{ field: 'action', operator: 'eq', value: 'read' }] },
              effect: 'allow',
              id: 'rest',
              priority: 1,
              resources: ['*'],
            },
          ],
        },
      ],
      roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'post' }] }],
    })
    const engine = new IamEngine({ adapter, cacheTTL: 0 })
    const env = (ip: string) => iamExtractEnvironment({ ip }, { trustProxy: true })
    expect(await engine.can('u', 'read', { attributes: {}, type: 'post' }, env('::ffff:1.2.3.4'))).toBe(false)
    expect(await engine.can('u', 'read', { attributes: {}, type: 'post' }, env('1.2.3.4:5678'))).toBe(false)
    expect(await engine.can('u', 'read', { attributes: {}, type: 'post' }, env('[2001:db8::1]:443'))).toBe(false)
    expect(await engine.can('u', 'read', { attributes: {}, type: 'post' }, env('2001:DB8:0:0:0:0:0:1'))).toBe(false)
    // Control: another address is allowed.
    expect(await engine.can('u', 'read', { attributes: {}, type: 'post' }, env('::ffff:1.2.3.5'))).toBe(true)
    expect(await engine.can('u', 'read', { attributes: {}, type: 'post' }, env('[2001:db8::2]:443'))).toBe(true)
  })
})

// SECURITY: anything but the boolean `true` read as off, so `trustProxy: 'true'` from an env file gave no ip and an IP
// deny never fired, and a misspelt `trustproxy` was ignored the same way.
describe('iamExtractEnvironment refuses options it cannot read', () => {
  it.each([['true'], [1], [null]])('refuses trustProxy %j', (value) => {
    expect(() => iamExtractEnvironment({}, { trustProxy: value as never })).toThrow(
      expect.objectContaining({
        code: 'IAM_SERVER_OPTION_INVALID',
        meta: expect.objectContaining({ fn: 'iamExtractEnvironment', option: 'trustProxy', reason: 'not-a-boolean' }),
      }),
    )
  })

  it('refuses a key it does not read, naming trustProxy', () => {
    expect(() => iamExtractEnvironment({}, { trustproxy: true } as never)).toThrow(
      expect.objectContaining({
        code: 'IAM_SERVER_OPTION_INVALID',
        meta: expect.objectContaining({ option: 'trustproxy', reason: 'unknown-option' }),
      }),
    )
  })

  it('control: false and no options are taken', () => {
    expect(iamExtractEnvironment({ ip: '1.2.3.4' }, { trustProxy: false }).ip).toBeUndefined()
    expect(iamExtractEnvironment({ ip: '1.2.3.4' }).ip).toBeUndefined()
  })
})
