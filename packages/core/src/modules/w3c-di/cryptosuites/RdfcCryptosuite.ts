import type { AgentContext } from '../../../agent/context'
import { Hasher } from '../../../crypto'
import { MultiBaseEncoder, TypedArrayEncoder } from '../../../utils'
import { DidsApi, getPublicJwkFromVerificationMethod } from '../../dids'
import { KeyManagementApi, type PublicJwk } from '../../kms'
import { isXsdDateTimeStamp } from '../proof-processing/iso8601Datetime'
import { kmsPublicJwkFromVerificationMethodId } from '../proof-processing/keyUtils'
import { canonicalizeRdfc } from '../proof-processing/rdfc'
import { W3cDataIntegrityProcessingError, W3cDataIntegrityProcessingErrorCode } from '../W3cDataIntegrityError'
import type {
  W3cDataIntegrityCryptosuiteProof,
  W3cDataIntegrityCryptosuiteProofOptions,
  W3cDataIntegrityUnsecuredDocument,
} from '../W3cDataIntegrityProof'
import type { JcsCryptosuiteKeyParameters } from './JcsCryptosuite'
import type {
  W3cDataIntegrityCryptosuite,
  W3cDataIntegrityProofVerificationInput,
  W3cDataIntegrityProofVerificationResult,
} from './types'

export type RdfcCryptosuiteKeyParameters = JcsCryptosuiteKeyParameters

/**
 * The processing shared by the RDF Dataset Canonicalization (RDFC-1.0) cryptosuites, such as `eddsa-rdfc-2022`.
 * A cryptosuite only defines the keys it supports and the hash, signature algorithm and signature length for a key.
 *
 * Unlike the JCS cryptosuites, the document and the proof configuration are JSON-LD: they are canonicalized as RDF
 * datasets, with the contexts loaded by the document loader of the JSON-LD module. The proof configuration takes the
 * `@context` of the document, and the proof itself carries no `@context`.
 */
export abstract class RdfcCryptosuite implements W3cDataIntegrityCryptosuite {
  public abstract readonly cryptosuite: string

  /**
   * The supported key types, as shown in errors.
   */
  protected abstract readonly supportedKeys: string

  private keyManagementApi: KeyManagementApi
  private agentContext: AgentContext

  public constructor(agentContext: AgentContext) {
    this.agentContext = agentContext
    this.keyManagementApi = agentContext.dependencyManager.resolve(KeyManagementApi)
  }

  /**
   * Returns the hash, signature algorithm and signature length for a key, or `undefined` if the key is not supported.
   */
  protected abstract getKeyParameters(publicJwk: PublicJwk): RdfcCryptosuiteKeyParameters | undefined

  /*
   * Spec: section 3.2.1
   * https://www.w3.org/TR/vc-di-eddsa/#create-proof-eddsa-rdfc-2022
   */
  public async createProof(
    unsecuredDocument: W3cDataIntegrityUnsecuredDocument,
    options: W3cDataIntegrityCryptosuiteProofOptions
  ): Promise<W3cDataIntegrityCryptosuiteProof> {
    const proof: W3cDataIntegrityCryptosuiteProofOptions = { ...options } // 1

    const proofConfig = await this.proofConfiguration(unsecuredDocument, options) // 2
    const transformedData = await this.transformation(unsecuredDocument, options) // 3

    // Resolved with its KMS key ID, so the DID document is only resolved once for hashing and signing.
    const publicJwk = await kmsPublicJwkFromVerificationMethodId(this.agentContext, options.verificationMethod)
    const hashData = this.hashing(transformedData, proofConfig, publicJwk) // 4
    const proofBytes = await this.proofSerialization(hashData, options, publicJwk) // 5
    const proofValue = MultiBaseEncoder.encode(proofBytes, 'base58btc') // 6

    return {
      ...proof,
      proofValue,
    } // 7
  }

  /*
   * Spec: section 3.2.2
   * https://www.w3.org/TR/vc-di-eddsa/#verify-proof-eddsa-rdfc-2022
   */
  public async verifyProof(
    input: W3cDataIntegrityProofVerificationInput
  ): Promise<W3cDataIntegrityProofVerificationResult> {
    const { unsecuredDocument: securedDocument, proof } = input
    const unsecuredDocument: W3cDataIntegrityUnsecuredDocument = { ...securedDocument } // 1
    const { proofValue, ...proofOptions } = proof // 2

    this.assertProofTypeAndCryptosuite(proofOptions, W3cDataIntegrityProcessingErrorCode.ProofVerificationError)

    const proofBytes = MultiBaseEncoder.decode(proofValue).data // 3

    const transformedData = await this.transformation(unsecuredDocument, proofOptions) // 4
    const proofConfig = await this.proofConfiguration(unsecuredDocument, proofOptions) // 5

    // Only DID verification methods are supported; others, such as HTTP key registries, would need a document loader
    const { verificationMethod } = await this.agentContext.dependencyManager
      .resolve(DidsApi)
      .dereferenceVerificationMethod(proofOptions.verificationMethod)
    const publicJwk = getPublicJwkFromVerificationMethod(verificationMethod)
    // Checked before hashing, which would otherwise reject the key with PROOF_GENERATION_ERROR.
    this.getSupportedKeyParameters(publicJwk, W3cDataIntegrityProcessingErrorCode.ProofVerificationError)
    const hashData = this.hashing(transformedData, proofConfig, publicJwk) // 6
    const verified = await this.proofVerification(hashData, proofBytes, proofOptions, publicJwk) // 7

    return {
      verified,
      verifiedDocument: verified ? unsecuredDocument : null,
    } // 8
  }

  /*
   * Spec: section 3.2.3
   * https://www.w3.org/TR/vc-di-eddsa/#transformation-eddsa-rdfc-2022
   */
  public async transformation(
    unsecuredDocument: W3cDataIntegrityUnsecuredDocument,
    options: Partial<W3cDataIntegrityCryptosuiteProofOptions>
  ) {
    this.assertProofTypeAndCryptosuite(options, W3cDataIntegrityProcessingErrorCode.ProofTransformationError) // 1

    const canonicalDocument = await canonicalizeRdfc(
      this.agentContext,
      unsecuredDocument,
      W3cDataIntegrityProcessingErrorCode.ProofTransformationError
    ) // 2
    return canonicalDocument // 3
  }

  /*
   * Spec: section 3.2.4
   * https://www.w3.org/TR/vc-di-eddsa/#hashing-eddsa-rdfc-2022
   *
   * The public key is passed as well, so a cryptosuite can pick the hash from the key.
   */
  public hashing(transformedDocument: string, canonicalProofConfig: string, publicJwk: PublicJwk) {
    const { hashName } = this.getSupportedKeyParameters(publicJwk)

    const proofConfigHash = Hasher.hash(TypedArrayEncoder.fromUtf8String(canonicalProofConfig), hashName) // 1
    const transformedDocumentHash = Hasher.hash(TypedArrayEncoder.fromUtf8String(transformedDocument), hashName) // 2

    const hashData = new Uint8Array(proofConfigHash.length + transformedDocumentHash.length) // 3
    hashData.set(proofConfigHash, 0)
    hashData.set(transformedDocumentHash, proofConfigHash.length)
    return hashData // 4
  }

  /*
   * Spec: section 3.2.5
   * https://www.w3.org/TR/vc-di-eddsa/#proof-configuration-eddsa-rdfc-2022
   */
  public async proofConfiguration(
    unsecuredDocument: W3cDataIntegrityUnsecuredDocument,
    options: Partial<W3cDataIntegrityCryptosuiteProofOptions>
  ) {
    // Any @context of the proof options is replaced in step 4.
    const { '@context': _proofContext, ...proofConfig }: Record<string, unknown> = { ...options } // 1

    this.assertProofTypeAndCryptosuite(options, W3cDataIntegrityProcessingErrorCode.ProofGenerationError) // 2

    const { created } = proofConfig
    if (created !== undefined && (typeof created !== 'string' || !isXsdDateTimeStamp(created))) {
      const err = `Proof created must be a valid dateTimeStamp. Received '${String(created)}'`
      throw new W3cDataIntegrityProcessingError(W3cDataIntegrityProcessingErrorCode.ProofGenerationError, err)
    } // 3

    // Without a document @context, canonicalization fails below, because no proof option term is defined.
    if (unsecuredDocument['@context'] !== undefined) {
      proofConfig['@context'] = unsecuredDocument['@context']
    } // 4

    const canonicalProofConfig = await canonicalizeRdfc(
      this.agentContext,
      proofConfig,
      W3cDataIntegrityProcessingErrorCode.ProofGenerationError
    ) // 5
    return canonicalProofConfig // 6
  }

  /*
   * Spec: section 3.2.6
   * https://www.w3.org/TR/vc-di-eddsa/#proof-serialization-eddsa-rdfc-2022
   *
   * `publicJwk` is the key of `options.verificationMethod` with its KMS key ID set (step 1).
   */
  public async proofSerialization(
    hashData: Uint8Array,
    _options: W3cDataIntegrityCryptosuiteProofOptions,
    publicJwk: PublicJwk
  ) {
    const { signatureAlgorithm, signatureLength } = this.getSupportedKeyParameters(publicJwk)

    const { signature: proofBytes } = await this.keyManagementApi.sign({
      keyId: publicJwk.keyId,
      backend: publicJwk.kmsBackend,
      expectedPublicJwk: publicJwk.toJson(),
      algorithm: signatureAlgorithm,
      data: hashData,
    }) // 2

    if (proofBytes.length !== signatureLength) {
      const err = `${signatureAlgorithm} signature must be exactly ${signatureLength} bytes, got ${proofBytes.length}`
      throw new W3cDataIntegrityProcessingError(W3cDataIntegrityProcessingErrorCode.ProofGenerationError, err)
    }

    return proofBytes // 3
  }

  /*
   * Spec: section 3.2.7
   * https://www.w3.org/TR/vc-di-eddsa/#proof-verification-eddsa-rdfc-2022
   *
   * `publicJwk` is the key retrieved from `options.verificationMethod` (step 1).
   */
  public async proofVerification(
    hashData: Uint8Array,
    proofBytes: Uint8Array,
    _options: Partial<W3cDataIntegrityCryptosuiteProofOptions>,
    publicJwk: PublicJwk
  ) {
    const { signatureAlgorithm, signatureLength } = this.getSupportedKeyParameters(
      publicJwk,
      W3cDataIntegrityProcessingErrorCode.ProofVerificationError
    )

    // A signature of the wrong size can never be valid, and the KMS may throw on it instead of returning false.
    if (proofBytes.length !== signatureLength) return false

    const { verified } = await this.keyManagementApi.verify({
      key: { publicJwk: publicJwk.toJson() },
      algorithm: signatureAlgorithm,
      signature: proofBytes,
      data: hashData,
    }) // 2

    return verified // 3
  }

  private getSupportedKeyParameters(
    publicJwk: PublicJwk,
    errorCode = W3cDataIntegrityProcessingErrorCode.ProofGenerationError
  ): RdfcCryptosuiteKeyParameters {
    const parameters = this.getKeyParameters(publicJwk)
    if (parameters) return parameters

    const err = `The '${this.cryptosuite}' cryptosuite only supports ${this.supportedKeys} keys, found ${publicJwk.jwkTypeHumanDescription}`
    throw new W3cDataIntegrityProcessingError(errorCode, err)
  }

  private assertProofTypeAndCryptosuite(
    options: Partial<W3cDataIntegrityCryptosuiteProofOptions>,
    errorCode: W3cDataIntegrityProcessingErrorCode
  ) {
    if (options.type !== 'DataIntegrityProof' || options.cryptosuite !== this.cryptosuite) {
      const err = `Proof type must be 'DataIntegrityProof' AND cryptosuite must be '${this.cryptosuite}'`
      throw new W3cDataIntegrityProcessingError(errorCode, err)
    }
  }
}
