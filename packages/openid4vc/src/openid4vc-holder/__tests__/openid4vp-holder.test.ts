import { generateKeyPairSync } from 'node:crypto'
import { Agent, DcqlService } from '@credo-ts/core'
import { decodeJwtHeader } from '@owf/jose'
import { InMemoryWalletModule } from '../../../../../tests/InMemoryWalletModule'
import { agentDependencies } from '../../../../node/src'
import { OpenId4VcModule } from '../../OpenId4VcModule'
import { Openid4vpAuthorizationRequestError } from '..'

const responseUri = 'https://verifier.example.com/response'
const fetchMock = vi.fn(async (_url: string, _init: { body: string }) => Response.json({}))

const holder = new Agent({
  config: {},
  dependencies: { ...agentDependencies, fetch: fetchMock as never },
  modules: {
    openid4vc: new OpenId4VcModule(),
    inMemory: new InMemoryWalletModule(),
  },
})

const createJwk = (kid: string, alg: string) => ({
  ...generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' }),
  kid,
  use: 'enc',
  alg,
})

const createRequest = (keys: Array<Record<string, unknown>>, encValues = ['A128GCM']) => ({
  response_type: 'vp_token',
  response_mode: 'direct_post.jwt',
  client_id: `redirect_uri:${responseUri}`,
  response_uri: responseUri,
  nonce: 'request-nonce',
  state: 'request-state',
  dcql_query: { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['urn:eudi:pid:1'] } }] },
  client_metadata: {
    jwks: { keys },
    encrypted_response_enc_values_supported: encValues,
    vp_formats_supported: { 'dc+sd-jwt': {} },
  },
})

describe('OpenID4VP holder response encryption', () => {
  const getSentResponse = () => Object.fromEntries(new URLSearchParams(fetchMock.mock.calls[0][1].body))

  beforeAll(async () => {
    await holder.initialize()
  })

  afterAll(async () => {
    await holder.shutdown()
  })

  beforeEach(() => {
    vi.clearAllMocks()
  })

  test('encrypts to the key with a supported alg', async () => {
    const { authorizationRequestPayload } = await holder.openid4vc.holder.resolveOpenId4VpAuthorizationRequest(
      createRequest([createJwk('other', 'ECDH-ES+A256KW'), createJwk('encryption', 'ECDH-ES')])
    )
    await holder.openid4vc.holder.declineOpenId4VpAuthorizationRequest({ authorizationRequestPayload })

    expect(decodeJwtHeader({ jwt: getSentResponse().response }).header).toMatchObject({
      alg: 'ECDH-ES',
      kid: 'encryption',
    })
  })

  test.each([
    ['key', createRequest([])],
    ['alg', createRequest([createJwk('other', 'ECDH-ES+A256KW')])],
    ['enc', createRequest([createJwk('encryption', 'ECDH-ES')], ['A192GCM'])],
  ])('returns invalid_request before looking up credentials when there is no supported %s', async (_, request) => {
    const getCredentialsForRequest = vi.spyOn(DcqlService.prototype, 'getCredentialsForRequest')
    const error = await holder.openid4vc.holder.resolveOpenId4VpAuthorizationRequest(request).catch((error) => error)

    expect(error).toBeInstanceOf(Openid4vpAuthorizationRequestError)
    expect(getCredentialsForRequest).not.toHaveBeenCalled()

    // It can't be encrypted, so it is sent without encryption
    await holder.openid4vc.holder.declineOpenId4VpAuthorizationRequest({ authorizationRequestError: error })
    expect(getSentResponse()).toMatchObject({ error: 'invalid_request', state: 'request-state' })
  })
})
