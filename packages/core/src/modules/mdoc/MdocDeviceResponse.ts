import {
  CoseKey,
  DeviceRequest,
  DeviceResponse,
  DocRequest,
  Document,
  defaultVerificationCallback,
  ItemsRequest,
  type MdocContext,
  SessionTranscript,
} from '@owf/mdoc'
import { convertDcqlQueryToDeviceRequest } from '@verifiables/request-converter'
import { AgentContext } from '../../agent'
import { getMdocContext } from '../../crypto/contexts/mdocContext'
import { TypedArrayEncoder } from './../../utils'
import { PublicJwk } from '../kms'
import { ClaimFormat } from '../vc'
import { X509Service } from '../x509'
import { Mdoc } from './Mdoc'
import { MdocError } from './MdocError'
import type {
  MdocDeviceResponseDcqlQueryOptions,
  MdocDeviceResponseOptions,
  MdocDeviceResponseVerifyOptions,
  MdocDeviceResponseVerifyResult,
  MdocSessionTranscriptOptions,
} from './MdocOptions'
import { cacheVerifiedMdocStatusLists, type FetchedMdocStatusLists } from './mdocStatusListCache'
import { isMdocSupportedSignatureAlgorithm, mdocSupportedSignatureAlgorithms } from './mdocSupportedAlgs'
import {
  assertMdocStatusListChainsMatchIssuanceChain,
  assertMdocStatusSignerKeyPurpose,
  convertMdocTrustedCertificates,
  mdocTrustedCertificatesToRaw,
  nameSpacesRecordToDeviceNamespaces,
  nameSpacesRecordToMap,
} from './mdocUtil'
import { convertDocumentRequest } from './utils/convertDocumentRequest'

export type DeviceAndIssuerClaims = {
  [docType: string]: {
    [namespace: string]: {
      [claimIdentifier: string]: unknown
    }
  }
}

export class MdocDeviceResponse {
  private constructor(public readonly deviceResponse: DeviceResponse) {}

  /**
   * claim format is convenience method added to all credential instances
   */
  public get claimFormat() {
    return ClaimFormat.MsoMdoc as const
  }

  /**
   * Encoded is convenience method added to all credential instances
   */
  public get encoded() {
    return TypedArrayEncoder.toBase64Url(this.deviceResponse.encode())
  }

  /**
   * To support a single DeviceResponse with multiple documents in OpenID4VP
   */
  public splitIntoSingleDocumentResponses(): MdocDeviceResponse[] {
    const deviceResponses: MdocDeviceResponse[] = []

    if (!this.deviceResponse.documents || this.deviceResponse.documents.length === 0) {
      throw new MdocError('mdoc device response does not contain any mdocs')
    }

    for (const document of this.deviceResponse.documents) {
      deviceResponses.push(
        new MdocDeviceResponse(
          DeviceResponse.createSimple({
            version: this.deviceResponse.version,
            status: this.deviceResponse.status,
            documentErrors: this.deviceResponse.documentErrors,
            documents: [document],
          })
        )
      )
    }

    return deviceResponses
  }

  public static fromBase64Url(base64Url: string) {
    const parsed = DeviceResponse.decode(TypedArrayEncoder.fromBase64Url(base64Url))

    return new MdocDeviceResponse(parsed)
  }

  /**
   * @deprecated Credo does not use this method itself, and it only supports part of DCQL. Every claim
   * of every `mso_mdoc` credential query is requested: `credential_sets`, `claim_sets` and `values`
   * are ignored, credential queries with the same doctype are merged, nested claim paths are
   * truncated, and a claim missing from the mdoc throws instead of being treated as optional. Use
   * `DcqlService.createPresentation` to present mdocs for a DCQL query, or
   * {@link MdocDeviceResponse.createDeviceResponse} with explicit `documentRequests`.
   */
  public static async createDeviceResponseWithDcqlQuery(
    agentContext: AgentContext,
    options: MdocDeviceResponseDcqlQueryOptions
  ) {
    // @ts-expect-error: we need to match the types credo uses and the converter expects
    const { deviceRequest } = convertDcqlQueryToDeviceRequest(options.dcqlQuery)
    const documentRequests = convertDocumentRequest(deviceRequest.docRequests)

    return MdocDeviceResponse.createDeviceResponse(agentContext, { ...options, documentRequests })
  }

  public static async createDeviceResponse(agentContext: AgentContext, options: MdocDeviceResponseOptions) {
    const documents: Document[] = []

    for (const document of options.mdocs) {
      const deviceKeyJwk = document.deviceKey
      const deviceKeyJwkJson = deviceKeyJwk.toJson()

      if (!deviceKeyJwkJson.alg) {
        // FIXME: we cannot provide alg anymore?
        deviceKeyJwkJson.alg = MdocDeviceResponse.getAlgForDeviceKeyJwk(deviceKeyJwk)
      }

      // The legacy key id would let the issuer pick any of our keys stored under it.
      if (!deviceKeyJwk.hasKeyId) {
        throw new MdocError(
          "Unable to create device response. Set 'deviceKeyId' on the mdoc to the KMS key id of its device key."
        )
      }

      const deviceRequestForDocument = DeviceRequest.create({
        version: '1.0',
        docRequests: options.documentRequests
          .filter((request) => request.docType === document.docType)
          .map((request) =>
            DocRequest.create({
              itemsRequest: ItemsRequest.create({
                docType: request.docType,
                namespaces: nameSpacesRecordToMap(request.nameSpaces),
              }),
            })
          ),
      })

      const mdocContext = getMdocContext(agentContext, { keys: [deviceKeyJwk] })
      const deviceResponse = await DeviceResponse.createWithDeviceRequest(
        {
          deviceRequest: deviceRequestForDocument,
          sessionTranscript: await MdocDeviceResponse.calculateSessionTranscriptBytes(
            mdocContext,
            options.sessionTranscriptOptions
          ),
          documents: [
            {
              issuerSigned: document.issuerSigned,
              // `deviceRequestForDocument` only holds doc requests for this document's doc type, and
              // only the first disclosed document is kept below, so answer the first one.
              docRequestIndex: 0,
              deviceNamespaces: options.deviceNameSpaces
                ? nameSpacesRecordToDeviceNamespaces(options.deviceNameSpaces)
                : undefined,
              signature: {
                // Without a key id, so the DeviceSignature has no `kid` header
                signingKey: CoseKey.fromJwk(deviceKeyJwk.toJson({ includeKid: false })),
              },
            },
          ],
        },
        mdocContext
      )

      if (!deviceResponse.documents) {
        throw new MdocError('Device response does not contain any documents')
      }
      documents.push(deviceResponse.documents[0])
    }

    return new MdocDeviceResponse(
      DeviceResponse.createSimple({
        version: '1.0',
        documents,
      })
    )
  }

  public async verify(
    agentContext: AgentContext,
    options: Omit<MdocDeviceResponseVerifyOptions, 'deviceResponse'>
  ): Promise<MdocDeviceResponseVerifyResult> {
    const fetchedStatusLists: FetchedMdocStatusLists = new Map()
    const mdocContext = getMdocContext(agentContext, { fetchedStatusLists })

    defaultVerificationCallback({
      status: this.deviceResponse.documents?.length ? 'PASSED' : 'FAILED',
      check: 'Device Response must include at least one document.',
      category: 'DOCUMENT_FORMAT',
    })

    const trustedCertificates = convertMdocTrustedCertificates(agentContext, options.trustedCertificates ?? [])

    const verificationResult = await this.deviceResponse
      .verify(
        {
          trustedCertificates: mdocTrustedCertificatesToRaw(trustedCertificates),
          disableCertificateChainValidation: false,
          now: options.now,
          skewSeconds: agentContext.config.validitySkewSeconds,
          sessionTranscript: await MdocDeviceResponse.calculateSessionTranscriptBytes(
            mdocContext,
            options.sessionTranscriptOptions
          ),
        },
        mdocContext
      )
      .catch((error) => {
        throw new MdocError(`Mdoc with doctype ${this.deviceResponse.documents?.[0].docType} is not valid`, {
          cause: error,
        })
      })

    for (const {
      trustedIssuanceChain,
      trustedStatusListChain,
      trustedIdentifierListChain,
    } of verificationResult.documents) {
      if (!trustedIssuanceChain) continue

      assertMdocStatusListChainsMatchIssuanceChain(agentContext, trustedCertificates, {
        trustedIssuanceChain,
        trustedStatusListChain,
        trustedIdentifierListChain,
      })
      assertMdocStatusSignerKeyPurpose(agentContext, {
        trustedIssuanceChain,
        trustedStatusListChain,
        trustedIdentifierListChain,
      })
    }

    for (const { document, statusList, trustedStatusListChain, identifierList } of verificationResult.documents) {
      await cacheVerifiedMdocStatusLists(agentContext, fetchedStatusLists, document.issuerSigned.issuerAuth, {
        statusList,
        trustedStatusListChain,
        identifierList,
      })
    }

    return {
      documents: verificationResult.documents.map(({ trustedIssuanceChain }, documentIndex) => ({
        documentIndex,
        // biome-ignore lint/style/noNonNullAssertion: the verification result has one entry per document
        mdoc: new Mdoc(this.deviceResponse.documents![documentIndex].issuerSigned),
        trustedIssuanceChain: trustedIssuanceChain?.map((certificate) =>
          X509Service.parseCertificate(agentContext, { encodedCertificate: certificate })
        ),
      })),
    }
  }

  private static async calculateSessionTranscriptBytes(
    mdocContext: MdocContext,
    options: MdocSessionTranscriptOptions
  ) {
    if (options.type === 'sessionTranscriptBytes') {
      return options.sessionTranscriptBytes
    }

    if (options.type === 'openId4Vp') {
      const { encryptionJwk, verifierGeneratedNonce, ...rest } = options
      return await SessionTranscript.forOid4Vp(
        {
          ...rest,
          jwkThumbprint: encryptionJwk ? encryptionJwk.getJwkThumbprint() : undefined,
          nonce: verifierGeneratedNonce,
        },
        mdocContext
      )
    }

    if (options.type === 'openId4VpDcApi') {
      const { encryptionJwk, verifierGeneratedNonce, ...rest } = options
      return await SessionTranscript.forOid4VpDcApi(
        {
          ...rest,
          nonce: verifierGeneratedNonce,
          jwkThumbprint: encryptionJwk ? encryptionJwk.getJwkThumbprint() : undefined,
        },
        mdocContext
      )
    }

    throw new MdocError('Unsupported session transcript option')
  }

  private static getAlgForDeviceKeyJwk(jwk: PublicJwk) {
    const signatureAlgorithm = jwk.supportedSignatureAlgorithms.find(isMdocSupportedSignatureAlgorithm)
    if (!signatureAlgorithm) {
      throw new MdocError(
        `Unable to create mdoc device response. No supported signature algorithm found to sign device response for jwk  ${
          jwk.jwkTypeHumanDescription
        }. Key supports algs ${jwk.supportedSignatureAlgorithms.join(
          ', '
        )}. mdoc supports algs ${mdocSupportedSignatureAlgorithms.join(', ')}`
      )
    }

    return signatureAlgorithm
  }

  public get issuerClaims(): DeviceAndIssuerClaims {
    if (!this.deviceResponse.documents) return {}

    return this.deviceResponse.documents.reduce(
      (prev, document) => ({
        // biome-ignore lint/performance/noAccumulatingSpread: time complexity is not relevant here
        ...prev,
        [document.docType]: Object.fromEntries(
          Array.from(document.issuerSigned.issuerNamespaces?.issuerNamespaces.entries() ?? []).map(
            ([namespace, claim]) => [
              namespace,
              Object.fromEntries(claim.map((c) => [c.elementIdentifier, c.elementValue])),
            ]
          )
        ),
      }),
      {}
    )
  }

  public get deviceClaims(): DeviceAndIssuerClaims {
    if (!this.deviceResponse.documents) return {}

    return this.deviceResponse.documents.reduce(
      (prev, document) => ({
        // biome-ignore lint/performance/noAccumulatingSpread: time complexity is not relevant here
        ...prev,
        [document.docType]: Object.fromEntries(
          Array.from(document.deviceSigned.deviceNamespaces.deviceNamespaces.entries()).map(([namespace, claim]) => [
            namespace,
            Object.fromEntries(claim.deviceSignedItems),
          ])
        ),
      }),
      {}
    )
  }
}
