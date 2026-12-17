import { Ed25519PublicJwk, type PublicJwk } from '../../../kms'
import { RdfcCryptosuite, type RdfcCryptosuiteKeyParameters } from '../RdfcCryptosuite'

const ED25519_PARAMETERS: RdfcCryptosuiteKeyParameters = {
  hashName: 'sha-256',
  signatureAlgorithm: 'EdDSA',
  signatureLength: 64,
}

/**
 * The `eddsa-rdfc-2022` cryptosuite from VC Data Integrity EdDSA Cryptosuites v1.0, for Ed25519 keys.
 *
 * The document and the proof configuration are canonicalized with RDF Dataset Canonicalization (RDFC-1.0), so every
 * term of the document must be defined by its `@context`.
 */
export class EddsaRdfc2022Cryptosuite extends RdfcCryptosuite {
  public readonly cryptosuite = 'eddsa-rdfc-2022'
  protected readonly supportedKeys = 'Ed25519'

  protected getKeyParameters(publicJwk: PublicJwk) {
    return publicJwk.is(Ed25519PublicJwk) ? ED25519_PARAMETERS : undefined
  }
}
