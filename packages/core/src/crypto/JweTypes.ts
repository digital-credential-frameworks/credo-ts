import { z } from 'zod'
import type { KmsKeyReference, KnownJwaHpkeAlgorithm, PublicJwk } from '../modules/kms'

export type JweEcdhContentEncryptionAlgorithm =
  | 'A128CBC-HS256'
  | 'A192CBC-HS384'
  | 'A256CBC-HS512'
  | 'A128GCM'
  | 'A192GCM'
  | 'A256GCM'
  | 'C20P'
  | 'XC20P'

export interface JweRecipientOptions {
  publicJwk: PublicJwk
  header?: Record<string, unknown>
}

export type JweEcdhKeyAgreementEncryptOptions =
  | {
      algorithm: 'ECDH-ES'
      recipient: JweRecipientOptions
    }
  | {
      algorithm: 'ECDH-ES+A128KW' | 'ECDH-ES+A192KW' | 'ECDH-ES+A256KW'
      recipients: JweRecipientOptions[]
    }
  | {
      algorithm: 'ECDH-1PU+A256KW'
      senderKeyId: string
      recipients: JweRecipientOptions[]
    }

export interface JweHpkeKeyAgreementEncryptOptions {
  algorithm: KnownJwaHpkeAlgorithm
  recipient: JweRecipientOptions
}

export type JweKeyAgreementEncryptOptions = JweEcdhKeyAgreementEncryptOptions | JweHpkeKeyAgreementEncryptOptions

export interface JweEcdhEncryptOptions {
  keyAgreement: JweEcdhKeyAgreementEncryptOptions
  enc: JweEcdhContentEncryptionAlgorithm
  apu?: Uint8Array
  apv?: Uint8Array
  info?: undefined
  protectedHeaderOptions?: Record<string, unknown>
  data: Uint8Array
}

/**
 * Integrated encryption with HPKE, where the key agreement algorithm also encrypts the content.
 *
 * @see https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22#section-5
 */
export interface JweHpkeEncryptOptions {
  keyAgreement: JweHpkeKeyAgreementEncryptOptions
  /**
   * The HPKE `info`. The recipient can only decrypt with the same value.
   */
  info?: Uint8Array
  enc?: undefined
  apu?: undefined
  apv?: undefined
  protectedHeaderOptions?: Record<string, unknown>
  data: Uint8Array
}

export type JweEncryptOptions = JweEcdhEncryptOptions | JweHpkeEncryptOptions

const zJweUnprotectedHeader = z.record(z.string(), z.unknown())

export const zJweGeneralJson = z.object({
  protected: z.string(),
  unprotected: z.optional(zJweUnprotectedHeader),
  recipients: z.optional(
    z.array(z.object({ header: z.optional(zJweUnprotectedHeader), encrypted_key: z.optional(z.string()) }))
  ),
  aad: z.optional(z.string()),
  iv: z.optional(z.string()),
  ciphertext: z.string(),
  tag: z.optional(z.string()),
})
export type JweGeneralJson = z.output<typeof zJweGeneralJson>

export interface JweDecryptOptions {
  jwe: string | JweGeneralJson
  /**
   * The key to decrypt with.
   */
  recipientKey: PublicJwk | KmsKeyReference
  recipientKid?: string
  senderPublicJwk?: PublicJwk
  /**
   * The HPKE `info`. When it is set, only a JWE with HPKE is decrypted.
   */
  info?: Uint8Array
  /**
   * By default HPKE is only allowed when it is the `alg` of the `recipientKey`.
   */
  allowedKeyAgreementAlgorithms?: JweKeyAgreementEncryptOptions['algorithm'][]
  allowedContentEncryptionAlgorithms?: JweEcdhContentEncryptionAlgorithm[]
}

export interface JweDecryptResult {
  data: Uint8Array
  protectedHeader: Record<string, unknown>
  recipientHeader?: Record<string, unknown>
}
