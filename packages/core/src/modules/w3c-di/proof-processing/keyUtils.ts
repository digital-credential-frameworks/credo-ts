import type { AgentContext } from '../../../agent/context'
import {
  DidsApi,
  getDidDocumentKeyForVerificationMethod,
  getPublicJwkFromVerificationMethod,
  parseDid,
} from '../../dids'
import type { PublicJwk } from '../../kms'

/**
 * Resolve the public key of a verification method with its KMS key ID and backend set.
 *
 * Attempts to find the key in the DID record's key metadata.
 * Falls back to the public JWK's legacy key ID if not found.
 *
 * @param agentContext - The agent context for DID resolution and key lookup
 * @param verificationMethodId - The verification method identifier (typically a DID fragment)
 */
export async function kmsPublicJwkFromVerificationMethodId(
  agentContext: AgentContext,
  verificationMethodId: string
): Promise<PublicJwk> {
  const didApi = agentContext.dependencyManager.resolve(DidsApi)
  const [didRecord] = await didApi.getCreatedDids({ did: parseDid(verificationMethodId).did }, { limit: 1 })

  const didDocument = await didApi.resolveDidDocument(verificationMethodId)
  const verificationMethod = didDocument.getVerificationMethod(verificationMethodId)
  const publicJwk = getPublicJwkFromVerificationMethod(verificationMethod)
  const key = getDidDocumentKeyForVerificationMethod(didDocument, verificationMethod, didRecord?.keys)
  publicJwk.keyId = key?.kmsKeyId ?? publicJwk.legacyKeyId
  publicJwk.kmsBackend = key?.kmsBackend
  return publicJwk
}
