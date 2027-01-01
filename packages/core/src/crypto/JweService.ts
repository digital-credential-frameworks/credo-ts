import type { AgentContext } from '../agent'
import { CredoError } from '../error'
import {
  assertAsymmetricJwkKeyTypeMatches,
  isJwaHpkeAlgorithm,
  KeyManagementApi,
  type KmsDecryptOptions,
  type KmsEncryptReturn,
  type KmsJwkPublicEcdh,
  type KnownJwaHpkeAlgorithm,
  PublicJwk,
} from '../modules/kms'
import { injectable } from '../plugins'
import { isJsonObject } from '../types'
import { JsonEncoder, TypedArrayEncoder } from '../utils'
import { zParseWithErrorHandling } from '../utils/zod'
import {
  type JweDecryptOptions,
  type JweDecryptResult,
  type JweEncryptOptions,
  type JweGeneralJson,
  type JweHpkeEncryptOptions,
  type JweRecipientOptions,
  zJweGeneralJson,
} from './JweTypes'

const PROTECTED_ONLY_HEADER_PARAMETERS = ['alg', 'enc', 'epk', 'apu', 'apv'] as const

// `enc` and `ek` must not be present with HPKE integrated encryption, and the others are not supported
const UNSUPPORTED_HPKE_HEADER_PARAMETERS = ['enc', 'ek', 'psk_id', 'crit', 'zip']

function isHpkeEncryptOptions(options: JweEncryptOptions): options is JweHpkeEncryptOptions {
  return isJwaHpkeAlgorithm(options.keyAgreement.algorithm)
}

@injectable()
export class JweService {
  public async encryptJwe(agentContext: AgentContext, options: JweEncryptOptions): Promise<JweGeneralJson> {
    const kms = agentContext.dependencyManager.resolve(KeyManagementApi)
    if (isHpkeEncryptOptions(options)) return this.encryptHpkeJwe(kms, options)

    const { keyAgreement, enc, apu, apv } = options
    const recipients = this.recipients(options)

    let encodedProtectedHeader: string | undefined
    const result = await kms.encrypt({
      key: {
        keyAgreement:
          keyAgreement.algorithm === 'ECDH-ES'
            ? {
                algorithm: 'ECDH-ES',
                externalPublicJwk: this.ecdhPublicJwk(keyAgreement.recipient.publicJwk),
                apu,
                apv,
              }
            : keyAgreement.algorithm === 'ECDH-1PU+A256KW'
              ? {
                  algorithm: 'ECDH-1PU+A256KW',
                  keyId: keyAgreement.senderKeyId,
                  recipients: recipients.map((r) => ({ externalPublicJwk: this.ecdhPublicJwk(r.publicJwk) })),
                  apu,
                  apv,
                }
              : {
                  algorithm: keyAgreement.algorithm,
                  recipients: recipients.map((r) => ({ externalPublicJwk: this.ecdhPublicJwk(r.publicJwk) })),
                  apu,
                  apv,
                },
      },
      encryption: {
        algorithm: enc,
        aad: ({ ephemeralPublicJwk }) => {
          encodedProtectedHeader = JsonEncoder.toBase64Url({
            ...options.protectedHeaderOptions,
            alg: keyAgreement.algorithm,
            enc,
            apu: apu ? TypedArrayEncoder.toBase64Url(apu) : undefined,
            apv: apv ? TypedArrayEncoder.toBase64Url(apv) : undefined,
            epk: ephemeralPublicJwk,
          })
          return TypedArrayEncoder.fromUtf8String(encodedProtectedHeader)
        },
      },
      data: options.data,
    })

    return this.toGeneralJson(encodedProtectedHeader, recipients, keyAgreement.algorithm === 'ECDH-ES', result)
  }

  public async encryptJweCompact(agentContext: AgentContext, options: JweEncryptOptions): Promise<string> {
    const recipients = this.recipients(options)
    if (recipients.length !== 1) {
      throw new CredoError('A compact JWE has exactly one recipient')
    }

    const jwe = await this.encryptJwe(agentContext, {
      ...options,
      protectedHeaderOptions: { ...options.protectedHeaderOptions, ...recipients[0].header },
    })

    return [jwe.protected, jwe.recipients?.[0]?.encrypted_key ?? '', jwe.iv ?? '', jwe.ciphertext, jwe.tag ?? ''].join(
      '.'
    )
  }

  public async decryptJwe(agentContext: AgentContext, options: JweDecryptOptions): Promise<JweDecryptResult> {
    const kms = agentContext.dependencyManager.resolve(KeyManagementApi)
    const jwe =
      typeof options.jwe === 'string'
        ? this.parseCompact(options.jwe)
        : zParseWithErrorHandling(zJweGeneralJson, options.jwe, 'Invalid general JSON JWE')

    const protectedHeader = JsonEncoder.fromBase64Url(jwe.protected)
    if (!isJsonObject(protectedHeader)) {
      throw new CredoError('JWE protected header is not a JSON object')
    }

    const unprotectedHeaders = [jwe.unprotected, ...(jwe.recipients ?? []).map((r) => r.header)]
    const misplaced = PROTECTED_ONLY_HEADER_PARAMETERS.filter((parameter) =>
      unprotectedHeaders.some((header) => header && parameter in header)
    )
    if (misplaced.length > 0) {
      throw new CredoError(
        `JWE header parameters ${misplaced.map((p) => `'${p}'`).join(', ')} must be in the protected header`
      )
    }

    const { alg, enc } = protectedHeader
    if (typeof alg !== 'string' || (typeof enc !== 'string' && !isJwaHpkeAlgorithm(alg))) {
      throw new CredoError(
        "JWE protected header must contain 'alg', and 'enc' unless the 'alg' is a supported HPKE algorithm"
      )
    }
    if (options.allowedKeyAgreementAlgorithms && !options.allowedKeyAgreementAlgorithms.includes(alg as never)) {
      throw new CredoError(`JWE 'alg' '${alg}' is not allowed`)
    }

    const recipient = this.selectRecipient(jwe, options.recipientKid)
    const aad = TypedArrayEncoder.fromUtf8String(jwe.aad !== undefined ? `${jwe.protected}.${jwe.aad}` : jwe.protected)

    if (isJwaHpkeAlgorithm(alg)) {
      const data = await this.decryptHpkeJwe(kms, { ...options, jwe }, alg, protectedHeader, aad)
      return { data, protectedHeader, recipientHeader: recipient?.header }
    }

    if (options.info) {
      throw new CredoError(`JWE 'alg' '${alg}' does not support 'info'`)
    }
    // A key for HPKE must not be used with other algorithms (RFC 8725 section 3.1)
    const recipientAlg = options.recipientKey instanceof PublicJwk ? options.recipientKey.alg : undefined
    if (recipientAlg && isJwaHpkeAlgorithm(recipientAlg)) {
      throw new CredoError(`JWE 'alg' '${alg}' is not allowed for a recipient key with 'alg' '${recipientAlg}'`)
    }
    if (!jwe.iv || !jwe.tag) {
      throw new CredoError(`A JWE with 'alg' '${alg}' must contain an initialization vector and authentication tag`)
    }
    if (
      options.allowedContentEncryptionAlgorithms &&
      !options.allowedContentEncryptionAlgorithms.includes(enc as never)
    ) {
      throw new CredoError(`JWE 'enc' '${enc}' is not allowed`)
    }

    const ephemeralPublicJwk = this.ecdhPublicJwk(PublicJwk.fromUnknown(protectedHeader.epk))
    if (options.recipientKey instanceof PublicJwk) {
      assertAsymmetricJwkKeyTypeMatches(this.ecdhPublicJwk(options.recipientKey), ephemeralPublicJwk)
    }
    const apu =
      typeof protectedHeader.apu === 'string' ? TypedArrayEncoder.fromBase64Url(protectedHeader.apu) : undefined
    const apv =
      typeof protectedHeader.apv === 'string' ? TypedArrayEncoder.fromBase64Url(protectedHeader.apv) : undefined
    const encryptedKey = recipient?.encrypted_key
      ? { encrypted: TypedArrayEncoder.fromBase64Url(recipient.encrypted_key) }
      : undefined

    const recipientKeyId = options.recipientKey.keyId
    let keyAgreement: Extract<KmsDecryptOptions['key'], { keyAgreement: unknown }>['keyAgreement']
    if (alg === 'ECDH-ES') {
      if (encryptedKey) {
        throw new CredoError("A JWE with 'alg' 'ECDH-ES' must not contain an encrypted key")
      }
      keyAgreement = { algorithm: 'ECDH-ES', keyId: recipientKeyId, ephemeralPublicJwk, apu, apv }
    } else if (alg === 'ECDH-ES+A128KW' || alg === 'ECDH-ES+A192KW' || alg === 'ECDH-ES+A256KW') {
      if (!encryptedKey) {
        throw new CredoError(`A JWE with 'alg' '${alg}' must contain an encrypted key`)
      }
      keyAgreement = { algorithm: alg, keyId: recipientKeyId, ephemeralPublicJwk, encryptedKey, apu, apv }
    } else if (alg === 'ECDH-1PU+A256KW') {
      if (!encryptedKey) {
        throw new CredoError(`A JWE with 'alg' '${alg}' must contain an encrypted key`)
      }
      if (!options.senderPublicJwk) {
        throw new CredoError(`Decrypting a JWE with 'alg' '${alg}' requires the sender public key`)
      }
      keyAgreement = {
        algorithm: alg,
        keyId: recipientKeyId,
        ephemeralPublicJwk,
        senderPublicJwk: this.ecdhPublicJwk(options.senderPublicJwk),
        encryptedKey,
        apu,
        apv,
      }
    } else {
      throw new CredoError(`JWE 'alg' '${alg}' is not supported`)
    }

    const { data } = await kms.decrypt({
      backend: options.recipientKey.kmsBackend,
      key: { keyAgreement },
      decryption: {
        algorithm: enc,
        aad,
        iv: TypedArrayEncoder.fromBase64Url(jwe.iv),
        tag: TypedArrayEncoder.fromBase64Url(jwe.tag),
      } as KmsDecryptOptions['decryption'],
      encrypted: TypedArrayEncoder.fromBase64Url(jwe.ciphertext),
    })

    return { data, protectedHeader, recipientHeader: recipient?.header }
  }

  private async encryptHpkeJwe(kms: KeyManagementApi, options: JweHpkeEncryptOptions): Promise<JweGeneralJson> {
    const { algorithm, recipient } = options.keyAgreement

    const encodedProtectedHeader = JsonEncoder.toBase64Url({ ...options.protectedHeaderOptions, alg: algorithm })
    const { encrypted, encapsulatedKey } = await kms.encrypt({
      key: {
        keyAgreement: {
          algorithm,
          externalPublicJwk: this.ecdhPublicJwk(recipient.publicJwk),
          info: options.info,
        },
      },
      encryption: { algorithm: 'HPKE', aad: TypedArrayEncoder.fromUtf8String(encodedProtectedHeader) },
      data: options.data,
    })
    if (!encapsulatedKey) {
      throw new CredoError('Expected the KMS to return the encapsulated key')
    }

    return {
      protected: encodedProtectedHeader,
      recipients: [{ header: recipient.header, encrypted_key: TypedArrayEncoder.toBase64Url(encapsulatedKey) }],
      ciphertext: TypedArrayEncoder.toBase64Url(encrypted),
    }
  }

  private async decryptHpkeJwe(
    kms: KeyManagementApi,
    options: JweDecryptOptions & { jwe: JweGeneralJson },
    algorithm: KnownJwaHpkeAlgorithm,
    protectedHeader: Record<string, unknown>,
    aad: Uint8Array
  ) {
    const { jwe, recipientKey, info, allowedKeyAgreementAlgorithms } = options

    // A key must not be used with both HPKE and other algorithms, so the sender can't choose this
    const recipientAlg = recipientKey instanceof PublicJwk ? recipientKey.toJson().alg : undefined
    if (recipientAlg ? recipientAlg !== algorithm : !allowedKeyAgreementAlgorithms) {
      throw new CredoError(
        `JWE 'alg' '${algorithm}' is not allowed. Use a recipient key with this 'alg' or 'allowedKeyAgreementAlgorithms'`
      )
    }

    const joseHeader = { ...protectedHeader, ...jwe.unprotected, ...jwe.recipients?.[0]?.header }
    const unsupported = UNSUPPORTED_HPKE_HEADER_PARAMETERS.filter((parameter) => parameter in joseHeader)
    if (unsupported.length > 0) {
      throw new CredoError(
        `JWE header parameters ${unsupported.map((p) => `'${p}'`).join(', ')} are not supported with 'alg' '${algorithm}'`
      )
    }

    const encapsulatedKey = jwe.recipients?.[0]?.encrypted_key
    if (!encapsulatedKey || jwe.recipients?.length !== 1 || jwe.iv || jwe.tag) {
      throw new CredoError(
        `A JWE with 'alg' '${algorithm}' must contain an encrypted key for one recipient, and no initialization vector and authentication tag`
      )
    }

    const { data } = await kms.decrypt({
      backend: recipientKey.kmsBackend,
      key: {
        keyAgreement: {
          algorithm,
          keyId: recipientKey.keyId,
          encapsulatedKey: TypedArrayEncoder.fromBase64Url(encapsulatedKey),
          info,
        },
      },
      decryption: { algorithm: 'HPKE', aad },
      encrypted: TypedArrayEncoder.fromBase64Url(jwe.ciphertext),
    })

    return data
  }

  private recipients(options: JweEncryptOptions): JweRecipientOptions[] {
    const { keyAgreement } = options
    const recipients = 'recipient' in keyAgreement ? [keyAgreement.recipient] : keyAgreement.recipients
    if (recipients.length === 0) {
      throw new CredoError('A JWE needs at least one recipient')
    }
    return recipients
  }

  private ecdhPublicJwk(publicJwk: PublicJwk): KmsJwkPublicEcdh {
    const jwk = publicJwk.toJson({ includeKid: false })
    if (jwk.kty === 'OKP' ? jwk.crv !== 'X25519' : jwk.kty !== 'EC') {
      throw new CredoError(`Expected an EC or X25519 key for key agreement, found ${publicJwk.jwkTypeHumanDescription}`)
    }
    return jwk as KmsJwkPublicEcdh
  }

  private toGeneralJson(
    encodedProtectedHeader: string | undefined,
    recipients: JweRecipientOptions[],
    direct: boolean,
    { encrypted, iv, tag, encryptedKeys }: KmsEncryptReturn
  ): JweGeneralJson {
    if (!encodedProtectedHeader || !iv || !tag || (!direct && encryptedKeys?.length !== recipients.length)) {
      throw new CredoError('Expected the KMS to return the protected header, iv, tag and a key for every recipient')
    }

    return {
      protected: encodedProtectedHeader,
      recipients: recipients.map(({ header }, index) => ({
        header,
        encrypted_key: direct
          ? undefined
          : TypedArrayEncoder.toBase64Url(encryptedKeys?.[index].encrypted ?? new Uint8Array()),
      })),
      iv: TypedArrayEncoder.toBase64Url(iv),
      ciphertext: TypedArrayEncoder.toBase64Url(encrypted),
      tag: TypedArrayEncoder.toBase64Url(tag),
    }
  }

  private parseCompact(jwe: string): JweGeneralJson {
    const parts = jwe.split('.')
    if (parts.length !== 5) {
      throw new CredoError('A compact JWE must have five parts')
    }
    const [protectedHeader, encryptedKey, iv, ciphertext, tag] = parts
    return {
      protected: protectedHeader,
      recipients: [{ encrypted_key: encryptedKey || undefined }],
      iv,
      ciphertext,
      tag,
    }
  }

  private selectRecipient(jwe: JweGeneralJson, kid?: string) {
    const recipients = jwe.recipients ?? []
    if (kid) {
      const recipient = recipients.find((r) => r.header?.kid === kid)
      if (recipient) return recipient
      if (recipients.length > 1 || recipients[0]?.header?.kid !== undefined) {
        throw new CredoError(`No JWE recipient with kid '${kid}'`)
      }
    }
    if (recipients.length > 1) {
      throw new CredoError('The JWE has several recipients, a recipient kid is required')
    }
    return recipients[0]
  }
}
