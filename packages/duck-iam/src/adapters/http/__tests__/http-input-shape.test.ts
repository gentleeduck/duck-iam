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
