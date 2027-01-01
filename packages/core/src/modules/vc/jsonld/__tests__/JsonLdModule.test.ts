import { getAgentConfig, getAgentContext } from '../../../../../tests/helpers'
import { DependencyManager } from '../../../../plugins/DependencyManager'
import { DidDocument, DidJwk, DidKey, DidResolverService } from '../../../dids'
import didKeyP256Fixture from '../../../dids/__tests__/__fixtures__/didKeyP256.json'
import { p256DidJwkEyJjcnYi0iFixture } from '../../../dids/methods/jwk/__tests__/__fixtures__/p256DidJwkEyJjcnYi0i'
import { SECURITY_ED25519_2018_CONTEXT_URL, SECURITY_ED25519_2020_CONTEXT_URL } from '../../constants'
import { W3cV2CredentialsModule } from '../../W3cV2CredentialsModule'
import { DEFAULT_CONTEXTS } from '../contexts'
import { defaultDocumentLoader } from '../documentLoader'
import { JsonLdModule } from '../JsonLdModule'
import { JsonLdModuleConfig } from '../JsonLdModuleConfig'

describe('JsonLdModule', () => {
  test('registers shared JSON-LD configuration', () => {
    const dependencyManager = new DependencyManager()
    const module = new JsonLdModule()

    module.register(dependencyManager)

    expect(dependencyManager.resolve(JsonLdModuleConfig)).toBe(module.config)
    expect(module.config.documentLoader).toBe(defaultDocumentLoader)
  })

  test('registers a custom document loader', () => {
    const documentLoader = vi.fn()
    const module = new JsonLdModule({ documentLoader })

    expect(module.config.documentLoader).toBe(documentLoader)
  })

  test('registering W3cV2CredentialsModule alongside a standalone JsonLdModule shares one configuration instance', () => {
    const dependencyManager = new DependencyManager()
    const documentLoader = vi.fn()

    dependencyManager.registerModules({
      jsonLd: new JsonLdModule({ documentLoader }),
      w3cV2Credentials: new W3cV2CredentialsModule(),
    })

    expect(dependencyManager.resolve(JsonLdModuleConfig).documentLoader).toBe(documentLoader)
  })

  test('does not mutate the supplied options', () => {
    const documentLoader = vi.fn()
    const options = { documentLoader }

    new JsonLdModule(options)

    expect(options).toEqual({ documentLoader })
  })

  test('defaultDocumentLoader resolves Ed25519 suite contexts from DEFAULT_CONTEXTS', async () => {
    const agentContext = getAgentContext({
      agentConfig: getAgentConfig('JsonLdModuleTest'),
      registerInstances: [[DidResolverService, {}]],
    })
    const documentLoader = defaultDocumentLoader(agentContext)

    await expect(documentLoader(SECURITY_ED25519_2018_CONTEXT_URL)).resolves.toEqual({
      contextUrl: null,
      documentUrl: SECURITY_ED25519_2018_CONTEXT_URL,
      document: DEFAULT_CONTEXTS[SECURITY_ED25519_2018_CONTEXT_URL],
    })
    await expect(documentLoader(SECURITY_ED25519_2020_CONTEXT_URL)).resolves.toEqual({
      contextUrl: null,
      documentUrl: SECURITY_ED25519_2020_CONTEXT_URL,
      document: DEFAULT_CONTEXTS[SECURITY_ED25519_2020_CONTEXT_URL],
    })
  })

  test('defaultDocumentLoader resolves bundled context URLs with fragments', async () => {
    const agentContext = getAgentContext({
      agentConfig: getAgentConfig('JsonLdModuleTest'),
      registerInstances: [[DidResolverService, {}]],
    })
    const documentLoader = defaultDocumentLoader(agentContext)
    const contextUrlWithFragment = `${SECURITY_ED25519_2018_CONTEXT_URL}#foo`

    await expect(documentLoader(contextUrlWithFragment)).resolves.toEqual({
      contextUrl: null,
      documentUrl: contextUrlWithFragment,
      document: DEFAULT_CONTEXTS[SECURITY_ED25519_2018_CONTEXT_URL],
    })
  })

  describe('defaultDocumentLoader remote documents', () => {
    const remoteContext = { '@context': { name: 'https://schema.org/name' } }

    const setup = (jsonLdModuleConfig = new JsonLdModule().config, didResolverService = {}) => {
      const agentContext = getAgentContext({
        agentConfig: getAgentConfig('JsonLdModuleTest'),
        registerInstances: [
          [DidResolverService, didResolverService],
          [JsonLdModuleConfig, jsonLdModuleConfig],
        ],
      })
      const fetchSpy = vi.spyOn(agentContext.config, 'fetch')
      return { agentContext, fetchSpy, documentLoader: defaultDocumentLoader(agentContext) }
    }

    const jsonResponse = (body: unknown, { url, headers }: { url?: string; headers?: Record<string, string> } = {}) => {
      const response = new Response(JSON.stringify(body), { headers })
      if (url) Object.defineProperty(response, 'url', { value: url })
      return response
    }

    test('fetches with the agent fetch and the configured size limit', async () => {
      const { documentLoader, fetchSpy } = setup(new JsonLdModule({ maxDocumentBytes: 1000 }).config)
      fetchSpy.mockResolvedValue(jsonResponse(remoteContext))

      await expect(documentLoader('https://example.com/context')).resolves.toEqual({
        contextUrl: null,
        documentUrl: 'https://example.com/context',
        document: remoteContext,
      })
      expect(fetchSpy).toHaveBeenCalledWith('https://example.com/context', {
        headers: { Accept: 'application/ld+json, application/json' },
        maxResponseBytes: 1000,
      })
    })

    test('rejects http urls unless insecure http urls are allowed', async () => {
      const { documentLoader, fetchSpy } = setup()

      await expect(documentLoader('http://example.com/context')).rejects.toThrow('Only https urls are supported')
      expect(fetchSpy).not.toHaveBeenCalled()
    })

    test('uses the redirected url as document url and rejects a redirect to http', async () => {
      const { documentLoader, fetchSpy } = setup()

      fetchSpy.mockResolvedValueOnce(jsonResponse(remoteContext, { url: 'https://example.com/moved' }))
      await expect(documentLoader('https://example.com/context')).resolves.toMatchObject({
        documentUrl: 'https://example.com/moved',
      })

      fetchSpy.mockResolvedValueOnce(jsonResponse(remoteContext, { url: 'http://169.254.169.254/' }))
      await expect(documentLoader('https://example.com/context')).rejects.toThrow('Only https urls are supported')
    })

    test('returns the context from a Link header of a json response', async () => {
      const { documentLoader, fetchSpy } = setup()
      fetchSpy.mockResolvedValue(
        jsonResponse(remoteContext, {
          headers: {
            'content-type': 'application/json',
            link: '<https://example.com/linked>; rel="http://www.w3.org/ns/json-ld#context"',
          },
        })
      )

      await expect(documentLoader('https://example.com/context')).resolves.toMatchObject({
        contextUrl: 'https://example.com/linked',
      })
    })

    test('follows an alternate Link header of a non-json response once', async () => {
      const { documentLoader, fetchSpy } = setup()
      const alternateResponse = () =>
        new Response('<html></html>', {
          headers: {
            'content-type': 'text/html',
            link: '<context.jsonld>; rel="alternate"; type="application/ld+json"',
          },
        })
      fetchSpy.mockResolvedValueOnce(alternateResponse()).mockResolvedValueOnce(jsonResponse(remoteContext))

      await expect(documentLoader('https://example.com/context')).resolves.toMatchObject({
        documentUrl: 'https://example.com/context.jsonld',
        document: remoteContext,
      })

      fetchSpy.mockResolvedValueOnce(alternateResponse()).mockResolvedValueOnce(alternateResponse())
      await expect(documentLoader('https://example.com/context')).rejects.toThrow()
      expect(fetchSpy).toHaveBeenCalledTimes(4)
    })

    describe('when remote documents are disabled', () => {
      const config = new JsonLdModule({ disableRemoteDocuments: true }).config

      test('loads additional contexts and does not fetch other documents', async () => {
        const { agentContext, fetchSpy } = setup(config)
        fetchSpy.mockResolvedValue(jsonResponse(remoteContext))
        const documentLoader = defaultDocumentLoader(agentContext, { 'https://example.com/local': remoteContext })

        await expect(documentLoader('https://example.com/local')).resolves.toMatchObject({ document: remoteContext })
        await expect(documentLoader('https://example.com/context')).rejects.toThrow(
          "Unable to load JSON-LD document 'https://example.com/context'. Fetching remote documents is disabled."
        )
        expect(fetchSpy).not.toHaveBeenCalled()
      })

      test('does not fetch the contexts of a resolved DID document', async () => {
        const didDocument = new DidDocument({
          context: ['https://www.w3.org/ns/did/v1', 'https://example.com/did-context'],
          id: 'did:example:123',
        })
        const { documentLoader, fetchSpy } = setup(config, {
          resolve: vi.fn().mockResolvedValue({ didDocument, didResolutionMetadata: {}, didDocumentMetadata: {} }),
        })
        fetchSpy.mockResolvedValue(jsonResponse(remoteContext))

        await expect(documentLoader('did:example:123')).rejects.toMatchObject({
          details: {
            cause: {
              message:
                "Unable to load JSON-LD document 'https://example.com/did-context'. Fetching remote documents is disabled.",
            },
          },
        })
        expect(fetchSpy).not.toHaveBeenCalled()
      })

      test.each([
        ['did:jwk', DidJwk.fromDid(p256DidJwkEyJjcnYi0iFixture.id), p256DidJwkEyJjcnYi0iFixture.verificationMethod[0]],
        ['did:key', DidKey.fromDid(didKeyP256Fixture.id), didKeyP256Fixture.verificationMethod[0]],
      ])('loads the JsonWebKey2020 verification method of a %s', async (_, { didDocument }, verificationMethod) => {
        const { documentLoader, fetchSpy } = setup(config, {
          resolve: vi.fn().mockResolvedValue({ didDocument, didResolutionMetadata: {}, didDocumentMetadata: {} }),
        })

        await expect(documentLoader(verificationMethod.id)).resolves.toMatchObject({ document: verificationMethod })
        expect(fetchSpy).not.toHaveBeenCalled()
      })
    })
  })
})
