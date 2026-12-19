import { Ed25519PublicJwk } from '../../../kms'
import { getPublicJwkFromVerificationMethod } from '../../domain/key-type/keyDidMapping'
import { parseDid } from '../../domain/parse'
import {
  getEd25519VerificationKey2018,
  getEd25519VerificationKey2020,
  VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2018,
  VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2020,
  type VerificationMethod,
} from '../../domain/verificationMethod'
import { DidKey } from './DidKey'

/**
 * Returns a did:key verification method as one of the given types, or `undefined` when it cannot be.
 *
 * A did:key is nothing but its key: the did:key method leaves the type of its verification method to the
 * resolver (the `publicKeyFormat` resolution option), and Credo resolves an Ed25519 did:key with an
 * `Ed25519VerificationKey2018` method. A linked data suite that requires another type (`Ed25519Signature2020`
 * requires `Ed25519VerificationKey2020`) can use the same method, with the same id and key, in that type.
 *
 * Only a method of a did:key whose key is that did:key's own key is converted: a DID document that states its
 * method types (did:web, did:peer, ...) is taken as it is.
 */
export function getKeyDidVerificationMethodOfType(
  verificationMethod: VerificationMethod,
  types: string[]
): VerificationMethod | undefined {
  if (types.includes(verificationMethod.type)) return verificationMethod

  const [did] = verificationMethod.id.split('#')
  if (parseDid(did).method !== 'key') return undefined

  const didKey = DidKey.fromDid(did)
  let publicJwk: ReturnType<typeof getPublicJwkFromVerificationMethod>
  try {
    publicJwk = getPublicJwkFromVerificationMethod(verificationMethod)
  } catch {
    return undefined
  }
  if (publicJwk.fingerprint !== didKey.publicJwk.fingerprint) return undefined
  if (!publicJwk.is(Ed25519PublicJwk)) return undefined

  const options = { id: verificationMethod.id, controller: did, publicJwk }
  if (types.includes(VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2020)) {
    return getEd25519VerificationKey2020(options)
  }
  if (types.includes(VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2018)) {
    return getEd25519VerificationKey2018(options)
  }
  return undefined
}
