import type { AgentContext } from '../../../../agent'
import type { DidResolver } from '../../domain/DidResolver'
import type { DidResolutionOptions, DidResolutionResult, ParsedDid } from '../../types'

import { DidKey } from './DidKey'

export class KeyDidResolver implements DidResolver {
  public readonly supportedMethods = ['key']

  /**
   * No remote resolving done, did document is dynamically constructed. To not pollute the cache we don't allow caching
   */
  public readonly allowsCaching = false

  /**
   * Easier to calculate for resolving than serving the local did document. Record also doesn't
   * have a did document
   */
  public readonly allowsLocalDidRecord = false

  /**
   * The did:key method leaves the type of the verification method to the resolver: the `publicKeyFormat` resolution
   * option picks one the key can take (an Ed25519 key is an `Ed25519VerificationKey2018` by default, or an
   * `Ed25519VerificationKey2020`). Another type gives the `unsupportedPublicKeyType` error.
   * https://w3c-ccg.github.io/did-key-spec/#resolve
   */
  public async resolve(
    _agentContext: AgentContext,
    did: string,
    _parsed?: ParsedDid,
    { publicKeyFormat }: DidResolutionOptions = {}
  ): Promise<DidResolutionResult> {
    const didDocumentMetadata = {}

    try {
      const didKey = DidKey.fromDid(did)
      if (publicKeyFormat !== undefined && !didKey.publicKeyFormats.includes(publicKeyFormat)) {
        return {
          didDocument: null,
          didDocumentMetadata,
          didResolutionMetadata: {
            error: 'unsupportedPublicKeyType',
            message: `The key of did '${did}' can not be expressed as '${publicKeyFormat}'. Supported formats are: ${didKey.publicKeyFormats.join(', ')}`,
          },
        }
      }

      const didDocument = didKey.getDidDocument({ publicKeyFormat })

      return {
        didDocument,
        didDocumentMetadata,
        didResolutionMetadata: { contentType: 'application/did+ld+json' },
      }
    } catch (error) {
      return {
        didDocument: null,
        didDocumentMetadata,
        didResolutionMetadata: {
          error: 'notFound',
          message: `resolver_error: Unable to resolve did '${did}': ${error}`,
        },
      }
    }
  }
}
