import type { AgentContext } from '../../../agent/context/AgentContext'
import { isDid, JsonTransformer } from '../../../utils'
import { DidDereferencingError, type DidDocument, DidsApi, type VerificationMethod } from '../../dids'
import type { DocumentLoader } from '../jsonld/jsonld'
import jsonld from '../jsonld/jsonld'

/**
 * Frames a verification method of a DID document as a JSON-LD document of its own, with the context of the DID
 * document, as signature suites expect it. `documentLoader` is only used to load contexts.
 */
export async function frameVerificationMethod(
  {
    verificationMethod,
    verificationMethodId,
    didDocument,
  }: { verificationMethod: VerificationMethod; verificationMethodId: string; didDocument: DidDocument },
  documentLoader: DocumentLoader
) {
  return jsonld.frame(
    // The id as written in the DID document can be relative
    { ...JsonTransformer.toJSON(verificationMethod), '@context': didDocument.context, id: verificationMethodId },
    { '@context': didDocument.context, '@embed': '@never', id: verificationMethodId },
    { documentLoader }
  )
}

/**
 * Creates a loader for the verification method of a proof. A DID URL is dereferenced by the DIDs module, and any other
 * url is loaded with `documentLoader`.
 *
 * A DID method that leaves the type of its verification methods to the resolver (did:key) gives the method in the type
 * the suite requires, the first of `verificationMethodTypes`. The suite still checks the type of the loaded method.
 */
export function createVerificationMethodLoader(
  agentContext: AgentContext,
  documentLoader: DocumentLoader,
  verificationMethodTypes: string[]
): DocumentLoader {
  return async (url) => {
    if (!isDid(url)) return documentLoader(url)

    const dereferenced = await dereferenceVerificationMethodAsType(agentContext, url, verificationMethodTypes)

    return {
      contextUrl: null,
      documentUrl: url,
      document: await frameVerificationMethod(dereferenced, documentLoader),
    }
  }
}

/**
 * Whether the error says that the DID can't give its key in the requested `publicKeyFormat`, and not that the resolution
 * itself failed.
 *
 * @see https://w3c-ccg.github.io/did-key-spec/#resolve
 */
export function isUnsupportedPublicKeyFormatError(error: unknown): error is DidDereferencingError {
  return (
    error instanceof DidDereferencingError &&
    (error.code === 'unsupportedPublicKeyType' || error.code === 'invalidPublicKeyType')
  )
}

/**
 * Requests the format only when the method is of another type, as a requested format skips the cache and the local did
 * record. When the DID can't give the method in that format, the method is returned as first dereferenced. Any other error
 * is thrown.
 */
async function dereferenceVerificationMethodAsType(agentContext: AgentContext, didUrl: string, types: string[]) {
  const didsApi = agentContext.resolve(DidsApi)

  const dereferenced = await didsApi.dereferenceVerificationMethod(didUrl)
  if (types.length === 0 || types.includes(dereferenced.verificationMethod.type)) return dereferenced

  try {
    return await didsApi.dereferenceVerificationMethod(didUrl, { resolutionOptions: { publicKeyFormat: types[0] } })
  } catch (error) {
    if (!isUnsupportedPublicKeyFormatError(error)) throw error
    return dereferenced
  }
}
