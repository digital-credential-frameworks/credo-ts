import { getAgentContext } from '../../../../../../tests/helpers'
import type { AgentContext } from '../../../../../agent'
import { JsonTransformer } from '../../../../../utils/JsonTransformer'
import didKeyEd25519Fixture from '../../../__tests__/__fixtures__/didKeyEd25519.json'
import { parseDid } from '../../../domain/parse'
import { DidKey } from '../DidKey'
import { KeyDidResolver } from '../KeyDidResolver'

describe('DidResolver', () => {
  describe('KeyDidResolver', () => {
    let keyDidResolver: KeyDidResolver
    let agentContext: AgentContext

    beforeEach(() => {
      keyDidResolver = new KeyDidResolver()
      agentContext = getAgentContext()
    })

    it('should correctly resolve a did:key document', async () => {
      const fromDidSpy = vi.spyOn(DidKey, 'fromDid')
      const result = await keyDidResolver.resolve(
        agentContext,
        'did:key:z6MkmjY8GnV5i9YTDtPETC2uUAW6ejw3nk5mXF5yci5ab7th'
      )

      expect(JsonTransformer.toJSON(result)).toMatchObject({
        didDocument: didKeyEd25519Fixture,
        didDocumentMetadata: {},
        didResolutionMetadata: { contentType: 'application/did+ld+json' },
      })
      expect(result.didDocument)
      expect(fromDidSpy).toHaveBeenCalledTimes(1)
      expect(fromDidSpy).toHaveBeenCalledWith('did:key:z6MkmjY8GnV5i9YTDtPETC2uUAW6ejw3nk5mXF5yci5ab7th')
    })

    it('should return did resolution metadata with error if the did contains an unsupported multibase', async () => {
      const result = await keyDidResolver.resolve(
        agentContext,
        'did:key:asdfkmjY8GnV5i9YTDtPETC2uUAW6ejw3nk5mXF5yci5ab7th'
      )

      expect(result).toEqual({
        didDocument: null,
        didDocumentMetadata: {},
        didResolutionMetadata: {
          error: 'notFound',
          message: `resolver_error: Unable to resolve did 'did:key:asdfkmjY8GnV5i9YTDtPETC2uUAW6ejw3nk5mXF5yci5ab7th': Error: No decoder found for multibase prefix 'a'`,
        },
      })
    })

    it('should return did resolution metadata with error if the did contains an unsupported multibase', async () => {
      const result = await keyDidResolver.resolve(
        agentContext,
        'did:key:z6MkmjYasdfasfd8GnV5i9YTDtPETC2uUAW6ejw3nk5mXF5yci5ab7th'
      )

      expect(result).toEqual({
        didDocument: null,
        didDocumentMetadata: {},
        didResolutionMetadata: {
          error: 'notFound',
          message: `resolver_error: Unable to resolve did 'did:key:z6MkmjYasdfasfd8GnV5i9YTDtPETC2uUAW6ejw3nk5mXF5yci5ab7th': KeyManagementError: Unsupported multicodec public key with prefix '107'`,
        },
      })
    })

    describe('publicKeyFormat', () => {
      const did = 'did:key:z6MkmjY8GnV5i9YTDtPETC2uUAW6ejw3nk5mXF5yci5ab7th'
      const parsed = parseDid(did)

      it('resolves an Ed25519 did:key as Ed25519VerificationKey2018 when asked', async () => {
        const result = await keyDidResolver.resolve(agentContext, did, parsed, {
          publicKeyFormat: 'Ed25519VerificationKey2018',
        })

        expect(JsonTransformer.toJSON(result.didDocument)).toEqual(didKeyEd25519Fixture)
      })

      it('resolves an Ed25519 did:key as Ed25519VerificationKey2020 when asked', async () => {
        const result = await keyDidResolver.resolve(agentContext, did, parsed, {
          publicKeyFormat: 'Ed25519VerificationKey2020',
        })

        const keyId = `${did}#z6MkmjY8GnV5i9YTDtPETC2uUAW6ejw3nk5mXF5yci5ab7th`
        expect(result.didResolutionMetadata.error).toBeUndefined()
        expect(JsonTransformer.toJSON(result.didDocument)).toEqual({
          ...didKeyEd25519Fixture,
          '@context': [
            'https://www.w3.org/ns/did/v1',
            'https://w3id.org/security/suites/ed25519-2020/v1',
            'https://w3id.org/security/suites/x25519-2019/v1',
          ],
          verificationMethod: [
            {
              id: keyId,
              type: 'Ed25519VerificationKey2020',
              controller: did,
              publicKeyMultibase: 'z6MkmjY8GnV5i9YTDtPETC2uUAW6ejw3nk5mXF5yci5ab7th',
            },
          ],
        })
      })

      it('returns unsupportedPublicKeyType for a format the key can not take', async () => {
        const result = await keyDidResolver.resolve(agentContext, did, parsed, { publicKeyFormat: 'JsonWebKey2020' })

        expect(result).toEqual({
          didDocument: null,
          didDocumentMetadata: {},
          didResolutionMetadata: {
            error: 'unsupportedPublicKeyType',
            message: `The key of did '${did}' can not be expressed as 'JsonWebKey2020'. Supported formats are: Ed25519VerificationKey2018, Ed25519VerificationKey2020`,
          },
        })
      })
    })
  })
})
