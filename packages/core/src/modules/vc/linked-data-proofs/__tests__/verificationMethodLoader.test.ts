import { getAgentConfig, getAgentContext } from '../../../../../tests/helpers'
import { JsonTransformer } from '../../../../utils'
import { DidDereferencingError, DidDocument, DidKey, DidsApi } from '../../../dids'
import type { DocumentLoader } from '../../jsonld/jsonld'
import { Ed25519Signature2020 } from '../signature-suites'
import { createVerificationMethodLoader } from '../verificationMethodLoader'
import { customDocumentLoader } from './documentLoader'

const TYPE_2018 = 'Ed25519VerificationKey2018'
const TYPE_2020 = 'Ed25519VerificationKey2020'

const didKey = DidKey.fromDid('did:key:z6MkmjY8GnV5i9YTDtPETC2uUAW6ejw3nk5mXF5yci5ab7th')
const didKeyUrl = `${didKey.did}#${didKey.publicJwk.fingerprint}`

const createLoader = (dereferenceVerificationMethod: unknown, types: string[], fallback?: DocumentLoader) => {
  const agentContext = getAgentContext({
    agentConfig: getAgentConfig('VerificationMethodLoaderTest'),
    registerInstances: [[DidsApi, { dereferenceVerificationMethod } as unknown as DidsApi]],
  })
  return createVerificationMethodLoader(agentContext, fallback ?? customDocumentLoader(), types)
}

const dereferenced = (didDocument: DidDocument, id: string) => ({
  didDocument,
  verificationMethod: didDocument.getVerificationMethod(id),
  verificationMethodId: id,
})

describe('createVerificationMethodLoader', () => {
  it('loads a url that is not a DID URL with the document loader', async () => {
    const result = { documentUrl: 'https://example.com/key', document: { id: 'https://example.com/key' } }
    const fallback = vi.fn().mockResolvedValue(result)
    const dereference = vi.fn()

    await expect(createLoader(dereference, [TYPE_2020], fallback)('https://example.com/key')).resolves.toBe(result)
    expect(fallback).toHaveBeenCalledWith('https://example.com/key')
    expect(dereference).not.toHaveBeenCalled()
  })

  it('does not request a public key format when the method is of a type the suite supports', async () => {
    const dereference = vi.fn().mockResolvedValue(dereferenced(didKey.didDocument, didKeyUrl))

    const { document } = await createLoader(dereference, [TYPE_2020, TYPE_2018])(didKeyUrl)

    expect(document).toMatchObject({ id: didKeyUrl, type: TYPE_2018, controller: didKey.did })
    expect(dereference.mock.calls).toEqual([[didKeyUrl]])
  })

  it('requests the format of the suite when the method is of another type', async () => {
    const dereference = vi.fn(async (id: string, options?: { resolutionOptions?: { publicKeyFormat?: string } }) =>
      dereferenced(didKey.getDidDocument(options?.resolutionOptions), id)
    )

    const { document } = await createLoader(dereference, [TYPE_2020])(didKeyUrl)

    expect(document).toMatchObject({ id: didKeyUrl, type: TYPE_2020, controller: didKey.did })
    expect(dereference.mock.calls).toEqual([
      [didKeyUrl],
      [didKeyUrl, { resolutionOptions: { publicKeyFormat: TYPE_2020 } }],
    ])
    await expect(new Ed25519Signature2020().assertVerificationMethod(document)).resolves.toBeUndefined()
  })

  it.each(['unsupportedPublicKeyType', 'invalidPublicKeyType'])(
    'gives the method as first dereferenced when the request for the format fails with %s',
    async (code) => {
      const dereference = vi
        .fn()
        .mockResolvedValueOnce(dereferenced(didKey.didDocument, didKeyUrl))
        .mockRejectedValueOnce(new DidDereferencingError('unsupported format', code, didKeyUrl))

      const { document } = await createLoader(dereference, [TYPE_2020])(didKeyUrl)

      expect(document).toMatchObject({ id: didKeyUrl, type: TYPE_2018 })
      await expect(new Ed25519Signature2020().assertVerificationMethod(document)).rejects.toThrow()
    }
  )

  it.each([new Error('network failure'), new DidDereferencingError('resolution failed', 'notFound', didKeyUrl)])(
    'throws any other error of the request for the format: %s',
    async (error) => {
      const dereference = vi
        .fn()
        .mockResolvedValueOnce(dereferenced(didKey.didDocument, didKeyUrl))
        .mockRejectedValueOnce(error)

      await expect(createLoader(dereference, [TYPE_2020])(didKeyUrl)).rejects.toBe(error)
      expect(dereference).toHaveBeenCalledTimes(2)
    }
  )

  it('throws when the DID URL can not be dereferenced', async () => {
    const dereference = vi.fn().mockRejectedValue(new Error('notFound'))

    await expect(createLoader(dereference, [TYPE_2020])(didKeyUrl)).rejects.toThrow('notFound')
    expect(dereference).toHaveBeenCalledTimes(1)
  })

  it('gives a method with a relative id its absolute id, and keeps its other properties', async () => {
    const didDocument = JsonTransformer.fromJSON(
      {
        '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/suites/ed25519-2020/v1'],
        id: 'did:example:relative',
        verificationMethod: [
          {
            id: '#key-1',
            type: TYPE_2020,
            controller: 'did:example:relative',
            publicKeyMultibase: didKey.publicJwk.fingerprint,
            revoked: '2020-01-01T00:00:00Z',
          },
        ],
      },
      DidDocument
    )
    const id = 'did:example:relative#key-1'
    const dereference = vi.fn().mockResolvedValue(dereferenced(didDocument, id))

    const { document } = await createLoader(dereference, [TYPE_2020])(id)

    expect(document).toMatchObject({
      id,
      type: TYPE_2020,
      controller: 'did:example:relative',
      publicKeyMultibase: didKey.publicJwk.fingerprint,
    })
    await expect(new Ed25519Signature2020().assertVerificationMethod(document)).rejects.toThrow('revoked')
  })
})
