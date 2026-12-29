import { describe, expect, it, vi } from 'vitest'
import type { IamPrimitives } from '../../../core/types'
import { type IamHttp, IamHttpAdapter } from '../index'

describe('IamHttpAdapter direct-call input shape', () => {
  it('rejects a string attrs value before any request is made', async () => {
    const fetch = vi.fn(
      async () => ({ ok: true, status: 200, text: async () => '{}', json: async () => ({}) }) as unknown as Response,
    )
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://api.example.com',
      fetch: fetch as unknown as typeof globalThis.fetch,
    })
    await expect(
      adapter.setSubjectAttributes('user-1', 'admin=true' as unknown as IamPrimitives.Attributes),
    ).rejects.toThrow('IAM_ATTRIBUTES_INVALID')
    expect(fetch).not.toHaveBeenCalled()
  })
})

// An option the adapter does not read was ignored, so a misspelt `allowedHost` left any host allowed.
describe('IamHttpAdapter options', () => {
  it.each([
    ['allowedHost', 'allowedHosts'],
    ['timeout', 'timeoutMs'],
    ['header', 'headers'],
  ])('refuses the unknown option %s, naming the one it is nearest', (key, nearest) => {
    const config = { [key]: ['other.example'], baseUrl: 'https://iam.example.com' } as unknown as IamHttp.IConfig
    expect(() => new IamHttpAdapter(config)).toThrow(
      expect.objectContaining({
        code: 'IAM_ENGINE_INVALID_CONFIG',
        meta: expect.objectContaining({ field: key, got: 'unknown option', nearest }),
      }),
    )
  })

  it.each([
    ['null', null],
    ['an array', []],
  ])('refuses a config that is %s', (_label, config) => {
    expect(() => new IamHttpAdapter(config as unknown as IamHttp.IConfig)).toThrow(
      expect.objectContaining({
        code: 'IAM_ENGINE_INVALID_CONFIG',
        meta: expect.objectContaining({ field: 'config' }),
      }),
    )
  })

  it('reads options a class defines, so its allowedHosts is checked', () => {
    class Config {
      get baseUrl(): string {
        return 'https://iam.example.com'
      }
      get allowedHosts(): string[] {
        return ['other.example']
      }
    }
    expect(() => new IamHttpAdapter(new Config() as unknown as IamHttp.IConfig)).toThrow(
      expect.objectContaining({
        code: 'IAM_HTTP_BASE_URL_INVALID',
        meta: expect.objectContaining({ reason: 'host-not-allowed' }),
      }),
    )
  })
})

// SECURITY: the adapter spread `headers` into a plain object, which keeps only own enumerable fields. A token in a
// `Headers` object, a `Map`, a class getter or an inherited field was never sent, every check was denied, and nothing
// pointed at the headers.
describe('IamHttpAdapter headers that are not a plain object of text', () => {
  class Token {
    get Authorization(): string {
      return 'Bearer s3cret'
    }
  }
  const shapes: Array<[string, () => unknown]> = [
    ['a Headers object', () => new Headers({ Authorization: 'Bearer s3cret' })],
    ['a Map', () => new Map([['Authorization', 'Bearer s3cret']])],
    ['a class with a getter', () => new Token()],
    ['Object.create(defaults)', () => Object.create({ Authorization: 'Bearer s3cret' })],
    ['an object with a number', () => ({ 'X-Tries': 3 })],
    ['an array', () => [['Authorization', 'Bearer s3cret']]],
  ]
  const answering = () =>
    vi.fn(async () => new Response('[]', { headers: { 'content-type': 'application/json' }, status: 200 }))

  it.each(shapes)('refuses %s given as the headers, at construction', (_label, make) => {
    const fetch = answering()
    expect(
      () =>
        new IamHttpAdapter({
          baseUrl: 'https://api.example.com',
          fetch: fetch as unknown as typeof globalThis.fetch,
          headers: make() as Record<string, string>,
        }),
    ).toThrow(
      expect.objectContaining({ code: 'IAM_HTTP_OPTION_INVALID', meta: expect.objectContaining({ field: 'headers' }) }),
    )
  })

  it.each(shapes)('refuses %s that a headers function answers, before anything is sent', async (_label, make) => {
    const fetch = answering()
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://api.example.com',
      fetch: fetch as unknown as typeof globalThis.fetch,
      headers: async () => make() as Record<string, string>,
      retries: 0,
    })
    await expect(adapter.revokeRole('u', 'banned')).rejects.toThrow(
      expect.objectContaining({ code: 'IAM_HTTP_OPTION_INVALID', meta: expect.objectContaining({ field: 'headers' }) }),
    )
    expect(fetch).not.toHaveBeenCalled()
  })

  it('sends one Content-Type when the headers name their own in another case', async () => {
    const fetch = answering()
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://api.example.com',
      fetch: fetch as unknown as typeof globalThis.fetch,
      headers: { 'content-type': 'application/json; charset=utf-8' },
    })
    await adapter.listRoles()
    const sent = (fetch.mock.calls[0] as unknown as [string, RequestInit])[1].headers as Record<string, string>
    expect(Object.keys(sent).filter((name) => name.toLowerCase() === 'content-type')).toEqual(['content-type'])
  })

  it.each([
    ['a literal', () => ({ Authorization: 'Bearer s3cret' })],
    ['a null-prototype object', () => Object.assign(Object.create(null), { Authorization: 'Bearer s3cret' })],
  ])('CONTROL: sends the token of %s', async (_label, make) => {
    const fetch = answering()
    const adapter = new IamHttpAdapter({
      baseUrl: 'https://api.example.com',
      fetch: fetch as unknown as typeof globalThis.fetch,
      headers: make(),
    })
    await adapter.listRoles()
    const sent = (fetch.mock.calls[0] as unknown as [string, RequestInit])[1].headers as Record<string, string>
    expect(sent.Authorization).toBe('Bearer s3cret')
  })
})
