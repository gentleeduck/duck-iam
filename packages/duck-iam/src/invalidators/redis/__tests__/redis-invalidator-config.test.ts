import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { hasIamErrorCode, metaOf } from '../../../core/errors'
import { createIamRedisInvalidator, type IamRedisInvalidator } from '../index'

// The options were read as given: a key the invalidator does not know was ignored, and a `secret` or `tenantId` of
// the wrong type was taken. A node given `tenantID`, `chanel` or `tenantId: null` moved to a channel where it heard no
// peer's revoke, and one given a number for `secret` published nothing, and healthCheck said ok on both.

const client: IamRedisInvalidator.IPubSubLike = { publish() {}, subscribe() {} }

/** The coded error `build` throws, with its detail. */
function refusal(build: () => unknown): { code: string; meta: unknown } {
  try {
    build()
  } catch (err) {
    for (const code of [
      'IAM_ENGINE_INVALID_CONFIG',
      'IAM_REDIS_INVALIDATOR_TENANT_ID_INVALID',
      'IAM_REDIS_INVALIDATOR_SECRET_EMPTY',
    ] as const) {
      if (hasIamErrorCode(err, code)) return { code, meta: (metaOf as (e: unknown, c: string) => unknown)(err, code) }
    }
    throw err
  }
  throw new Error('expected the invalidator to be refused')
}

const build = (config: unknown) => () => createIamRedisInvalidator(config as IamRedisInvalidator.IConfig)

let warn: ReturnType<typeof vi.spyOn>
beforeEach(() => {
  warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
})
afterEach(() => {
  warn.mockRestore()
})

describe('createIamRedisInvalidator refuses options it cannot use', () => {
  it.each([
    ['tenantID', 'tenantId'],
    ['chanel', 'channel'],
    ['secrets', 'secret'],
    ['onDrop', undefined],
  ])('an unknown key %s, naming the one it was likely meant as', (key, nearest) => {
    expect(refusal(build({ client, secret: 'k', [key]: 'x' }))).toEqual({
      code: 'IAM_ENGINE_INVALID_CONFIG',
      meta: {
        constraint: 'an option of createIamRedisInvalidator',
        field: key,
        got: 'unknown option',
        ...(nearest !== undefined && { nearest }),
      },
    })
  })

  it.each([
    [null, 'null'],
    ['redis', 'a string'],
    [[client], 'an array'],
  ])('options that are no object: %s', (config, got) => {
    expect(refusal(build(config))).toEqual({
      code: 'IAM_ENGINE_INVALID_CONFIG',
      meta: { constraint: 'an object of createIamRedisInvalidator options', field: 'config', got },
    })
  })

  it.each([
    [null, 'null'],
    [7, 'a number'],
    [['acme'], 'an array'],
  ])('a tenantId that is not text: %j', (tenantId, got) => {
    expect(refusal(build({ client, secret: 'k', tenantId }))).toEqual({
      code: 'IAM_REDIS_INVALIDATOR_TENANT_ID_INVALID',
      meta: { got },
    })
  })

  it.each([
    [7, 'a number'],
    [true, 'a boolean'],
    [Buffer.from('k'), 'an object'],
  ])('a secret that is not text: %s', (secret, got) => {
    expect(refusal(build({ client, secret }))).toEqual({
      code: 'IAM_ENGINE_INVALID_CONFIG',
      meta: { constraint: 'a non-empty string, or null to accept unsigned messages', field: 'secret', got },
    })
  })

  it('an empty secret, as before', () => {
    expect(refusal(build({ client, secret: '' })).code).toBe('IAM_REDIS_INVALIDATOR_SECRET_EMPTY')
  })

  it.each([
    ['', 'an empty string'],
    [7, 'a number'],
  ])('a channel that is no name: %j', (channel, got) => {
    expect(refusal(build({ channel, client, secret: 'k' }))).toEqual({
      code: 'IAM_ENGINE_INVALID_CONFIG',
      meta: { constraint: 'a non-empty string', field: 'channel', got },
    })
  })

  it.each(['onMessageDropped', 'onPublishError', 'onSubscribeError'])('a %s that is not a function', (hook) => {
    expect(refusal(build({ client, secret: 'k', [hook]: 'alert' }))).toEqual({
      code: 'IAM_ENGINE_INVALID_CONFIG',
      meta: { constraint: 'a function', field: hook, got: 'a string' },
    })
  })

  it('reads each option once, a getter a class defines included', () => {
    let reads = 0
    const published: string[] = []
    class Options {
      readonly client: IamRedisInvalidator.IPubSubLike = {
        publish: (_channel, message) => published.push(message),
        subscribe() {},
      }
      get secret(): string {
        reads++
        return 'k'
      }
    }
    const inv = createIamRedisInvalidator(new Options())
    inv.publish({ kind: 'all' })
    expect(reads).toBe(1)
    expect(JSON.parse(published[0] ?? '{}')).toHaveProperty('sig')
  })

  it('CONTROL: what the docs show is accepted, undefined and null where the type allows them', () => {
    expect(() =>
      createIamRedisInvalidator({
        acceptLegacyUnboundEnvelopes: false,
        channel: 'app:invalidate',
        client,
        onMessageDropped: () => {},
        onPublishError: () => {},
        onSubscribeError: () => {},
        secret: 'k',
        tenantId: 'acme',
      }),
    ).not.toThrow()
    expect(() =>
      createIamRedisInvalidator({ channel: undefined, client, secret: null, tenantId: undefined }),
    ).not.toThrow()
  })
})
