import {
  AgentContext,
  ClaimFormat,
  CredoError,
  type DcqlQuery,
  DcqlService,
  decodeW3cV2VerifiablePresentation,
  EventEmitter,
  type GetTrustedIssuersForCredential,
  getDomainFromUrl,
  type HashName,
  InjectionSymbols,
  inject,
  injectable,
  isW3cV2JsonDocument,
  JsonEncoder,
  JsonTransformer,
  joinUriParts,
  Kms,
  type Logger,
  legacyTrustedCertificatesToTrustedIssuers,
  Mdoc,
  MdocDeviceResponse,
  type MdocSessionTranscriptOptions,
  mapNonEmptyArray,
  type NonEmptyArray,
  parseX5c,
  type Query,
  type QueryOptions,
  SdJwtVcApi,
  type SdJwtVcWithTypeMetadataChain,
  SignatureSuiteRegistry,
  type TrustedIssuer,
  TrustedIssuerContext,
  TypedArrayEncoder,
  utils,
  type VerifiablePresentation,
  W3cCredentialService,
  W3cJsonLdVerifiablePresentation,
  W3cJwtVerifiablePresentation,
  W3cV2CredentialService,
  W3cV2DataIntegrityVerifiablePresentation,
  W3cV2SdJwtVerifiablePresentation,
  X509ModuleConfig,
  X509Service,
} from '@credo-ts/core'
import { Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import {
  type ClientIdPrefix,
  type ClientMetadata,
  calculateX509HashClientIdPrefixValue,
  getOpenid4vpClientId,
  isJarmResponseMode,
  isOpenid4vpAuthorizationRequestDcApi,
  JarmMode,
  Openid4vpVerifier,
  type ParsedOpenid4vpAuthorizationResponse,
  type TransactionDataHashesCredentials,
} from '@openid4vc/openid4vp'
import { getOid4vcCallbacks } from '../shared/callbacks'
import type {
  OpenId4VcVerificationTypeOid4VpCredential,
  OpenId4VcVerificationTypes,
  OpenId4VpAuthorizationRequestPayload,
} from '../shared/index'
import { OpenId4VcCredentialFormatProfile } from '../shared/models'
import { storeActorIdForContextCorrelationId } from '../shared/router'
import { getSdJwtVcTransactionDataHashes } from '../shared/transactionData'
import {
  credoJwtIssuerToOpenId4VcJwtIssuer,
  dcqlCredentialQueryToPresentationFormat,
  getPublishedJwk,
  supportedResponseEncryptionContentAlgorithms,
} from '../shared/utils'
import { OpenId4VcVerificationSessionFinishedError } from './OpenId4VcVerificationSessionFinishedError'
import { OpenId4VcVerificationSessionState } from './OpenId4VcVerificationSessionState'
import {
  type OpenId4VcVerificationSessionStateChangedEvent,
  type OpenId4VcVerificationSessionStateChangedEventPayload,
  OpenId4VcVerifierEvents,
} from './OpenId4VcVerifierEvents'
import { OpenId4VcVerifierModuleConfig } from './OpenId4VcVerifierModuleConfig'
import type {
  OpenId4VpCreateAuthorizationRequestOptions,
  OpenId4VpCreateAuthorizationRequestReturn,
  OpenId4VpCreateVerifierOptions,
  OpenId4VpVerifiedAuthorizationResponse,
  OpenId4VpVerifiedAuthorizationResponseDcql,
  OpenId4VpVerifiedAuthorizationResponseTransactionData,
  OpenId4VpVerifyAuthorizationResponseOptions,
  ResponseMode,
} from './OpenId4VpVerifierServiceOptions'
import {
  OpenId4VcVerificationSessionRecord,
  OpenId4VcVerificationSessionRepository,
  OpenId4VcVerifierRecord,
  OpenId4VcVerifierRepository,
} from './repository'

// Includes the legacy polymorphic algorithms, as some wallets only match those literally.
const mdocSupportedCoseSignatureAlgorithms: NonEmptyArray<Kms.KnownCoseSignatureAlgorithm> = [
  Kms.KnownCoseSignatureAlgorithms.ESP256,
  Kms.KnownCoseSignatureAlgorithms.ES256,
  Kms.KnownCoseSignatureAlgorithms.ESP384,
  Kms.KnownCoseSignatureAlgorithms.ES384,
  Kms.KnownCoseSignatureAlgorithms.Ed25519,
  Kms.KnownCoseSignatureAlgorithms.EdDSA,
]

/**
 * @internal
 */
@injectable()
export class OpenId4VpVerifierService {
  public constructor(
    @inject(InjectionSymbols.Logger) private logger: Logger,
    private w3cCredentialService: W3cCredentialService,
    private w3cV2CredentialService: W3cV2CredentialService,
    private openId4VcVerifierRepository: OpenId4VcVerifierRepository,
    private config: OpenId4VcVerifierModuleConfig,
    private openId4VcVerificationSessionRepository: OpenId4VcVerificationSessionRepository
  ) {}

  private getOpenid4vpVerifier(agentContext: AgentContext) {
    const callbacks = getOid4vcCallbacks(agentContext)
    const openid4vpClient = new Openid4vpVerifier({ callbacks })

    return openid4vpClient
  }

  public async createAuthorizationRequest(
    agentContext: AgentContext,
    options: OpenId4VpCreateAuthorizationRequestOptions & { verifier: OpenId4VcVerifierRecord }
  ): Promise<OpenId4VpCreateAuthorizationRequestReturn> {
    const kms = agentContext.resolve(Kms.KeyManagementApi)
    const nonce = TypedArrayEncoder.toBase64Url(kms.randomBytes({ length: 32 }))
    const state = TypedArrayEncoder.toBase64Url(kms.randomBytes({ length: 32 }))

    const responseMode = options.responseMode ?? 'direct_post.jwt'
    const isDcApiRequest = responseMode === 'dc_api' || responseMode === 'dc_api.jwt'

    const version = options.version ?? 'v1'

    try {
      agentContext.dependencyManager.resolve(DcqlService).validateDcqlQuery(options.dcql.query)
    } catch (error) {
      throw new CredoError(`Invalid DCQL query: ${error.message}`, { cause: error })
    }

    // Credo only supports `vc+sd-jwt` for W3C VCDM 2.0 credentials, which are requested with `type_values`. An SD-JWT VC uses `dc+sd-jwt`
    const vcSdJwtQueryWithoutTypeValues = options.dcql.query.credentials.find(
      (c) => c.format === OpenId4VcCredentialFormatProfile.SdJwtW3cVc && !(c.meta && 'type_values' in c.meta)
    )
    if (vcSdJwtQueryWithoutTypeValues) {
      throw new CredoError(
        `DCQL credential query '${vcSdJwtQueryWithoutTypeValues.id}' has format 'vc+sd-jwt' without 'meta.type_values'. 'vc+sd-jwt' is only for W3C VCDM 2.0 credentials, an SD-JWT VC uses 'dc+sd-jwt'.`
      )
    }

    // For now we only support presentations with holder binding.
    if (options.dcql.query.credentials.some((c) => c.require_cryptographic_holder_binding === false)) {
      throw new CredoError(
        `Setting 'require_cryptographic_holder_binding' to false in DCQL Query is not supported by Credo at the moment. Only presentations with cryptographic holder binding are supported.`
      )
    }

    if (isDcApiRequest && options.authorizationResponseRedirectUri) {
      throw new CredoError(
        "'authorizationResponseRedirectUri' cannot be be used with response mode 'dc_api' and 'dc_api.jwt'."
      )
    }

    if (isDcApiRequest && options.baseUri) {
      throw new CredoError("'baseUri' cannot be used with response mode 'dc_api' and 'dc_api.jwt'.")
    }

    if (typeof options.expirationInSeconds !== 'undefined' && options.expirationInSeconds <= 0) {
      throw new CredoError('Authorization request expiration must be a positive integer if provided.')
    }

    const queryIds = options.dcql.query.credentials.map(({ id }) => id)

    if (options.verifierInfo) {
      const hasValidCredentialIds = options.verifierInfo.every(
        (vi) => !vi.credential_ids || vi.credential_ids.every((credentialId) => queryIds.includes(credentialId))
      )

      if (!hasValidCredentialIds) {
        throw new CredoError(
          'Verifier info (attestations) were provided, but the verifier info used credential ids that are not present in the query'
        )
      }
    }

    const unknownCredentialIdErrors = (options.transactionData ?? []).flatMap((entry, index) => {
      const unknownCredentialIds = entry.credential_ids.filter((credentialId) => !queryIds.includes(credentialId))
      return unknownCredentialIds.length > 0
        ? [`entry with index ${index} references ${unknownCredentialIds.map((id) => `'${id}'`).join(', ')}`]
        : []
    })
    if (unknownCredentialIdErrors.length > 0) {
      throw new CredoError(
        `Transaction data references credential ids that are not present in the query: ${unknownCredentialIdErrors.join('; ')}.`
      )
    }

    const authorizationRequestId = utils.uuid()
    // We include the `session=` in the url so we can still easily
    // find the session an encrypted response
    const authorizationResponseUrl = `${joinUriParts(this.config.baseUrl, [options.verifier.verifierId, this.config.authorizationEndpoint])}?session=${authorizationRequestId}`

    const jwtIssuer =
      options.requestSigner.method !== 'none'
        ? await credoJwtIssuerToOpenId4VcJwtIssuer(agentContext, options.requestSigner)
        : undefined

    let clientIdPrefix: ClientIdPrefix
    let clientId: string | undefined

    if (!jwtIssuer) {
      if (isDcApiRequest) {
        clientIdPrefix = 'origin'
        clientId = undefined
      } else {
        clientIdPrefix = 'redirect_uri'
        clientId = authorizationResponseUrl
      }
    } else if (jwtIssuer?.method === 'x5c') {
      const leafCertificate = X509Service.getLeafCertificate(agentContext, { certificateChain: jwtIssuer.x5c })

      if (!utils.isAllowedHttpUrl(authorizationResponseUrl, agentContext.config.allowInsecureHttpUrls)) {
        throw new CredoError('The X509 certificate issuer must be a HTTPS URI.')
      }

      if (options.requestSigner.method === 'x5c' && options.requestSigner.clientIdPrefix === 'x509_hash') {
        clientIdPrefix = 'x509_hash'
        clientId = await calculateX509HashClientIdPrefixValue({
          x509Certificate: leafCertificate.rawCertificate,
          hash: getOid4vcCallbacks(agentContext).hash,
        })
      } else {
        if (!leafCertificate.sanDnsNames.includes(getDomainFromUrl(authorizationResponseUrl))) {
          const sanDnsMessage =
            leafCertificate.sanDnsNames.length > 0
              ? `SAN-DNS names are ${leafCertificate.sanDnsNames.join(', ')}`
              : 'there are no SAN-DNS names'

          throw new CredoError(
            `The domain of the OpenID4VCI issuer does not match a SAN DNS name in the x5c certificate. The OpenID4VCI domain is '${getDomainFromUrl(authorizationResponseUrl)}', $${sanDnsMessage}`
          )
        }

        clientIdPrefix = 'x509_san_dns'
        clientId = getDomainFromUrl(authorizationResponseUrl)
      }
    } else if (jwtIssuer?.method === 'did') {
      clientId = jwtIssuer.didUrl.split('#')[0]
      clientIdPrefix = 'decentralized_identifier'
    } else {
      throw new CredoError(
        `Unsupported jwt issuer method '${options.requestSigner.method}'. Only 'did' and 'x5c' are supported.`
      )
    }

    // We always use shortened URIs currently
    const hostedAuthorizationRequestUri =
      !isDcApiRequest && jwtIssuer
        ? joinUriParts(this.config.baseUrl, [
            options.verifier.verifierId,
            this.config.authorizationRequestEndpoint,
            authorizationRequestId,
          ])
        : // No hosted request needed when using DC API or using unsigned request
          undefined

    const client_id = `${clientIdPrefix}:${clientId}`

    const { clientMetadata: client_metadata, responseEncryptionKey } = await this.getClientMetadata(agentContext, {
      responseMode,
      verifier: options.verifier,
      dcqlQuery: options.dcql.query,
    })

    const requestParamsBase = {
      nonce,
      dcql_query: options.dcql.query,
      transaction_data: options.transactionData?.map((entry) => JsonEncoder.toBase64Url(entry)),
      response_mode: responseMode,
      response_type: 'vp_token',
      client_metadata,
      verifier_info: options.verifierInfo,
    } as const

    const expiresInSeconds = options.expirationInSeconds ?? this.config.authorizationRequestExpiresInSeconds
    const createdAt = new Date()
    const expiresAt = utils.addSecondsToDate(createdAt, expiresInSeconds)

    const openid4vpVerifier = this.getOpenid4vpVerifier(agentContext)
    const authorizationRequest = await openid4vpVerifier.createOpenid4vpAuthorizationRequest({
      scheme: options.baseUri,
      jar: jwtIssuer
        ? {
            jwtSigner: jwtIssuer,
            requestUri: hostedAuthorizationRequestUri,
            expiresInSeconds,
          }
        : undefined,
      authorizationRequestPayload: isDcApiRequest
        ? {
            ...requestParamsBase,
            // No client_id for unsigned DC API requests
            client_id: jwtIssuer ? client_id : undefined,
            response_mode: responseMode,
            expected_origins: options.expectedOrigins,
          }
        : {
            ...requestParamsBase,
            response_mode: responseMode,
            client_id: client_id as string,
            state,
            response_uri: authorizationResponseUrl,
          },
    })

    const verificationSession = new OpenId4VcVerificationSessionRecord({
      authorizationResponseRedirectUri: options.authorizationResponseRedirectUri,

      // Only store payload for unsigned requests
      authorizationRequestPayload: authorizationRequest.jar
        ? undefined
        : (authorizationRequest.authorizationRequestPayload as OpenId4VpAuthorizationRequestPayload),
      authorizationRequestJwt: authorizationRequest.jar?.authorizationRequestJwt,
      authorizationRequestUri: hostedAuthorizationRequestUri,
      authorizationRequestId,
      state: OpenId4VcVerificationSessionState.RequestCreated,
      verifierId: options.verifier.verifierId,
      createdAt,
      expiresAt,
      openId4VpVersion: version,
      responseEncryptionKey,
    })
    for (const [key, value] of Object.entries(options.recordMetadata ?? {})) {
      verificationSession.metadata.set(key, value)
    }
    await this.openId4VcVerificationSessionRepository.save(agentContext, verificationSession)
    this.emitStateChangedEvent(agentContext, verificationSession, null)

    return {
      authorizationRequest: authorizationRequest.authorizationRequest,
      verificationSession,
      authorizationRequestObject: authorizationRequest.authorizationRequestObject,
    }
  }

  private async parseAuthorizationResponse(
    agentContext: AgentContext,
    options: {
      authorizationResponse: Record<string, unknown>
      origin?: string
      verificationSession: OpenId4VcVerificationSessionRecord
    }
  ): Promise<ParsedOpenid4vpAuthorizationResponse & { verificationSession: OpenId4VcVerificationSessionRecord }> {
    const openid4vpVerifier = this.getOpenid4vpVerifier(agentContext)

    const { authorizationResponse, verificationSession, origin } = options
    let parsedAuthorizationResponse: ParsedOpenid4vpAuthorizationResponse | undefined
    const { responseEncryptionKey } = verificationSession
    const authorizationRequestPayload = verificationSession.requestPayload
    // The thumbprint `kid` the request published for `responseEncryptionKey`
    const responseEncryptionKid = authorizationRequestPayload.client_metadata?.jwks?.keys.find(
      (key) => key.use === 'enc'
    )?.kid

    try {
      parsedAuthorizationResponse = await openid4vpVerifier.parseOpenid4vpAuthorizationResponse({
        authorizationResponse,
        origin,
        authorizationRequestPayload,
        callbacks: {
          ...getOid4vcCallbacks(agentContext, {
            decryptionKeys:
              responseEncryptionKey && responseEncryptionKid
                ? { [responseEncryptionKid]: responseEncryptionKey }
                : undefined,
          }),
          // Only encrypted JARM responses are supported (see below), so a signed one is rejected before resolving
          // its signer, which the wallet chooses
          verifyJwt: () => {
            throw new Oauth2ServerErrorResponseError({
              error: Oauth2ErrorCodes.InvalidRequest,
              error_description: 'Only encrypted JARM responses are supported, received a signed response.',
            })
          },
        },
      })

      if (parsedAuthorizationResponse.jarm && parsedAuthorizationResponse.jarm.type !== JarmMode.Encrypted) {
        throw new Oauth2ServerErrorResponseError({
          error: Oauth2ErrorCodes.InvalidRequest,
          error_description: `Only encrypted JARM responses are supported, received '${parsedAuthorizationResponse.jarm.type}'.`,
        })
      }

      return {
        ...parsedAuthorizationResponse,
        verificationSession,
      }
    } catch (error) {
      verificationSession.rawInvalidAuthorizationResponsePayload =
        parsedAuthorizationResponse?.authorizationResponsePayload ?? authorizationResponse
      verificationSession.errorMessage = error.message
      await this.updatePendingState(agentContext, verificationSession, OpenId4VcVerificationSessionState.Error)

      throw error
    }
  }

  public async verifyAuthorizationResponse(
    agentContext: AgentContext,
    options: OpenId4VpVerifyAuthorizationResponseOptions & {
      /**
       * The verification session associated with the response
       */
      verificationSession: OpenId4VcVerificationSessionRecord
    }
  ): Promise<OpenId4VpVerifiedAuthorizationResponse> {
    const { verificationSession, authorizationResponse, origin } = options
    const authorizationRequest = verificationSession.requestPayload

    if (
      verificationSession.state !== OpenId4VcVerificationSessionState.RequestUriRetrieved &&
      verificationSession.state !== OpenId4VcVerificationSessionState.RequestCreated
    ) {
      throw new OpenId4VcVerificationSessionFinishedError()
    }

    if (verificationSession.expiresAt && Date.now() > verificationSession.expiresAt.getTime()) {
      verificationSession.errorMessage = 'session expired'
      await this.updatePendingState(agentContext, verificationSession, OpenId4VcVerificationSessionState.Error)
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: 'session expired',
      })
    }

    const result = await this.parseAuthorizationResponse(agentContext, {
      verificationSession,
      authorizationResponse,
      origin,
    })

    // NOTE: we always currently include only one key, and also use 'use=enc'. If we change
    // that, we should change this. I think we should return the jarm key in the openid4vp lib
    // and match against that (and also ensure then it's present in client_metadata -> should not conflict with federation)
    const encryptionJwk = authorizationRequest.client_metadata?.jwks?.keys.find((key) => key.use === 'enc')
    const encryptionPublicJwk = encryptionJwk ? Kms.PublicJwk.fromUnknown(encryptionJwk) : undefined

    let dcqlResponse: OpenId4VpVerifiedAuthorizationResponseDcql
    let transactionData: OpenId4VpVerifiedAuthorizationResponseTransactionData[] | undefined

    try {
      const parsedClientId = getOpenid4vpClientId({
        responseMode: authorizationRequest.response_mode,
        clientId: authorizationRequest.client_id,
        origin: options.origin,
        version: 100,
      })

      const clientId = parsedClientId.effectiveClientId
      const isDcApiRequest = isOpenid4vpAuthorizationRequestDcApi(authorizationRequest)

      // In a DC API request the audience is always origin: (not the client id)
      const audience = isDcApiRequest ? `origin:${options.origin}` : clientId

      const responseUri = isDcApiRequest ? undefined : authorizationRequest.response_uri

      if (result.type !== 'dcql') {
        throw new Oauth2ServerErrorResponseError({
          error: Oauth2ErrorCodes.InvalidRequest,
          error_description: 'Only DCQL responses are supported.',
        })
      }

      const dcqlPresentationEntries = Object.entries(result.dcql.presentations)
      if (!authorizationRequest.dcql_query) {
        throw new Oauth2ServerErrorResponseError({
          error: Oauth2ErrorCodes.InvalidRequest,
          error_description: 'DCQL response provided but no dcql_query found in the authorization request.',
        })
      }

      const dcql = agentContext.dependencyManager.resolve(DcqlService)
      const dcqlQuery = dcql.validateDcqlQuery(authorizationRequest.dcql_query)

      const presentationVerificationResults = await Promise.all(
        dcqlPresentationEntries.map(async ([credentialId, presentations]) => {
          const queryCredential = dcqlQuery.credentials.find((c) => c.id === credentialId)
          if (!queryCredential) {
            throw new Oauth2ServerErrorResponseError({
              error: Oauth2ErrorCodes.InvalidRequest,
              error_description: `vp_token contains presentation for credential query id '${credentialId}', but this credential is not present in the dcql query.`,
            })
          }

          const verifiedPresentations = await Promise.all(
            mapNonEmptyArray(presentations, (presentation) =>
              this.verifyPresentation(agentContext, {
                format: dcqlCredentialQueryToPresentationFormat(queryCredential),
                nonce: authorizationRequest.nonce,
                audience,
                clientId,
                encryptionJwk: encryptionPublicJwk,
                origin: options.origin,
                responseUri,
                verificationSession: result.verificationSession,
                presentation,
                dcql: { query: dcqlQuery, credentialQueryId: credentialId },
              })
            )
          )
          return [credentialId, verifiedPresentations] as const
        })
      )

      const errorMessages = presentationVerificationResults
        .flatMap(([credentialId, presentations], index) =>
          presentations.map((result) =>
            !result.verified
              ? `\t- ${credentialId}[${index}]: ${[result.reason, result.cause?.message].filter((i) => i !== undefined).join(', ')}`
              : undefined
          )
        )
        .filter((i) => i !== undefined)
      if (errorMessages.length > 0) {
        throw new Oauth2ServerErrorResponseError(
          {
            error: Oauth2ErrorCodes.InvalidRequest,
            error_description: 'One or more presentations failed verification.',
          },
          { internalMessage: errorMessages.join('\n') }
        )
      }

      // We can be certain here that all presentations passed verification
      const presentations = Object.fromEntries(
        presentationVerificationResults.map(
          ([credentialId, presentations]) =>
            [
              credentialId,
              presentations
                .map((p) => (p.verified ? p.presentation : undefined))
                // NOTE: we add NonEmpty cast here since it's needed for DCQL, and because we
                // previously ensured all items are valid, we can be sure this arary is non empty
                // even after the filter.
                .filter((p) => p !== undefined) as NonEmptyArray<VerifiablePresentation>,
            ] as const
        )
      )

      try {
        const presentationResult = await dcql.assertValidDcqlPresentation(agentContext, presentations, dcqlQuery)

        dcqlResponse = {
          presentations,
          presentationResult,
          query: dcqlQuery,
        }
      } catch (error) {
        throw new Oauth2ServerErrorResponseError(
          {
            error: Oauth2ErrorCodes.InvalidRequest,
            error_description: 'Presentation submission does not satisfy presentation request.',
          },
          // The error no longer appends the message of its cause, which the session error message needs
          {
            cause: error,
            internalMessage: `Presentation submission does not satisfy presentation request. ${error instanceof Error ? error.message : ''}`,
          }
        )
      }

      transactionData = await this.getVerifiedTransactionData(agentContext, {
        authorizationRequest,
        dcql: dcqlResponse,
      })
    } catch (error) {
      result.verificationSession.rawInvalidAuthorizationResponsePayload = result.authorizationResponsePayload
      result.verificationSession.errorMessage = error.message
      await this.updatePendingState(agentContext, result.verificationSession, OpenId4VcVerificationSessionState.Error)
      throw error
    }

    const verifiedAuthorizationResponse = {
      dcql: dcqlResponse,
      transactionData,
    }

    try {
      await this.config.verifiedAuthorizationResponseHandler?.({
        agentContext,
        verificationSession: result.verificationSession,
        verifiedAuthorizationResponse,
      })
    } catch (error) {
      result.verificationSession.rawInvalidAuthorizationResponsePayload = result.authorizationResponsePayload
      result.verificationSession.errorMessage = error.message
      await this.updatePendingState(agentContext, result.verificationSession, OpenId4VcVerificationSessionState.Error)
      throw error
    }

    result.verificationSession.authorizationResponsePayload = result.authorizationResponsePayload
    await this.updatePendingState(
      agentContext,
      result.verificationSession,
      OpenId4VcVerificationSessionState.ResponseVerified,
      { verifiedAuthorizationResponse }
    )

    return {
      ...verifiedAuthorizationResponse,
      verificationSession: result.verificationSession,
    }
  }

  public async getVerifiedAuthorizationResponse(
    agentContext: AgentContext,
    verificationSession: OpenId4VcVerificationSessionRecord
  ): Promise<OpenId4VpVerifiedAuthorizationResponse> {
    verificationSession.assertState(OpenId4VcVerificationSessionState.ResponseVerified)

    if (!verificationSession.authorizationResponsePayload) {
      throw new CredoError('No authorization response payload found in the verification session.')
    }

    const authorizationRequestPayload = verificationSession.requestPayload
    const openid4vpAuthorizationResponsePayload = verificationSession.authorizationResponsePayload
    const openid4vpVerifier = this.getOpenid4vpVerifier(agentContext)

    const result = openid4vpVerifier.validateOpenid4vpAuthorizationResponsePayload({
      authorizationRequestPayload,
      authorizationResponsePayload: openid4vpAuthorizationResponsePayload,
    })

    if (result.type !== 'dcql') {
      throw new CredoError('No dcql found in the response.')
    }

    const dcqlService = agentContext.dependencyManager.resolve(DcqlService)
    const dcqlQuery = dcqlService.validateDcqlQuery(authorizationRequestPayload.dcql_query)

    const presentations = Object.fromEntries(
      Object.entries(result.dcql.presentations).map(([credentialId, presentations]) => {
        const queryCredential = dcqlQuery.credentials.find((c) => c.id === credentialId)
        if (!queryCredential) {
          throw new CredoError(
            `vp_token contains presentation for credential query id '${credentialId}', but this credential is not present in the dcql query.`
          )
        }

        return [
          credentialId,
          mapNonEmptyArray(presentations, (presentation) =>
            this.decodePresentation(agentContext, {
              presentation,
              format: dcqlCredentialQueryToPresentationFormat(queryCredential),
            })
          ),
        ]
      })
    )

    const dcql = {
      query: dcqlQuery,
      presentations,
      presentationResult: await dcqlService.assertValidDcqlPresentation(agentContext, presentations, dcqlQuery),
    } satisfies OpenId4VpVerifiedAuthorizationResponseDcql

    const transactionData = await this.getVerifiedTransactionData(agentContext, {
      authorizationRequest: authorizationRequestPayload,
      dcql,
    })

    return {
      dcql,
      transactionData,
      verificationSession,
    }
  }

  private async getVerifiedTransactionData(
    agentContext: AgentContext,
    {
      authorizationRequest,
      dcql,
    }: {
      dcql: OpenId4VpVerifiedAuthorizationResponseDcql
      authorizationRequest: OpenId4VpAuthorizationRequestPayload
    }
  ): Promise<OpenId4VpVerifiedAuthorizationResponseTransactionData[] | undefined> {
    if (!authorizationRequest.transaction_data) return undefined

    const openid4vpVerifier = this.getOpenid4vpVerifier(agentContext)
    const transactionDataHashesCredentials: TransactionDataHashesCredentials = {}

    for (const [credentialId, presentations] of Object.entries(dcql.presentations)) {
      // Only SD-JWT VC supported for now
      const transactionDataHashes = presentations.map((presentation) =>
        presentation.claimFormat === ClaimFormat.SdJwtDc ? getSdJwtVcTransactionDataHashes(presentation) : undefined
      )

      const firstHasHash = transactionDataHashes[0] !== undefined
      if (!transactionDataHashes.every((hash) => (firstHasHash ? hash !== undefined : hash === undefined))) {
        throw new Oauth2ServerErrorResponseError({
          error: Oauth2ErrorCodes.InvalidTransactionData,
          error_description: `Multipe presentations were submitted for credential query ${credentialId} but not all presentations includes a transaction data hash. Either all or none of the presentations for a credential query id should include a transaction data hash.`,
        })
      }

      if (!firstHasHash) continue

      transactionDataHashesCredentials[credentialId] = transactionDataHashes as [
        Exclude<(typeof transactionDataHashes)[number], undefined>,
      ]
    }

    // Verify the transaction data
    const transactionData = await openid4vpVerifier.verifyTransactionData({
      credentials: transactionDataHashesCredentials,
      transactionData: authorizationRequest.transaction_data,
    })

    return transactionData.map(({ credentialId, transactionDataEntry, presentations }) => ({
      credentialId,
      encoded: transactionDataEntry.encoded,
      decoded: transactionDataEntry.transactionData,
      transactionDataIndex: transactionDataEntry.transactionDataIndex,
      presentations: presentations.map((presentation) => ({
        presentationHashIndex: presentation.credentialHashIndex,
        hash: presentation.hash,
        // We only support the values supported by Credo hasher, so it can't be any other value than those.
        hashAlg: presentation.hashAlg as HashName,
      })) as OpenId4VpVerifiedAuthorizationResponseTransactionData['presentations'],
    }))
  }

  public async getAllVerifiers(agentContext: AgentContext) {
    return this.openId4VcVerifierRepository.getAll(agentContext)
  }

  public async getVerifierByVerifierId(agentContext: AgentContext, verifierId: string) {
    return this.openId4VcVerifierRepository.getByVerifierId(agentContext, verifierId)
  }

  public async updateVerifier(agentContext: AgentContext, verifier: OpenId4VcVerifierRecord) {
    return this.openId4VcVerifierRepository.update(agentContext, verifier)
  }

  public async createVerifier(agentContext: AgentContext, options?: OpenId4VpCreateVerifierOptions) {
    const openId4VcVerifier = new OpenId4VcVerifierRecord({
      verifierId: options?.verifierId ?? utils.uuid(),
      clientMetadata: options?.clientMetadata,
    })

    await this.openId4VcVerifierRepository.save(agentContext, openId4VcVerifier)
    await storeActorIdForContextCorrelationId(agentContext, openId4VcVerifier.verifierId)
    return openId4VcVerifier
  }

  public async findVerificationSessionsByQuery(
    agentContext: AgentContext,
    query: Query<OpenId4VcVerificationSessionRecord>,
    queryOptions?: QueryOptions
  ) {
    return this.openId4VcVerificationSessionRepository.findByQuery(agentContext, query, queryOptions)
  }

  public async getVerificationSessionById(agentContext: AgentContext, verificationSessionId: string) {
    return this.openId4VcVerificationSessionRepository.getById(agentContext, verificationSessionId)
  }

  public async deleteVerificationSessionById(agentContext: AgentContext, verificationSessionId: string) {
    await this.openId4VcVerificationSessionRepository.deleteById(agentContext, verificationSessionId)
  }

  private async getClientMetadata(
    agentContext: AgentContext,
    options: {
      responseMode: ResponseMode
      verifier: OpenId4VcVerifierRecord
      dcqlQuery: DcqlQuery
    }
  ): Promise<{ clientMetadata: ClientMetadata; responseEncryptionKey?: Kms.KmsKeyReference }> {
    const { responseMode, verifier } = options

    const signatureSuiteRegistry = agentContext.resolve(SignatureSuiteRegistry)
    const kms = agentContext.resolve(Kms.KeyManagementApi)
    const supportedAlgs = kms.supportedJwaSignatureAlgorithms({ operation: 'verify' }) as [
      Kms.KnownJwaSignatureAlgorithm,
      ...Kms.KnownJwaSignatureAlgorithm[],
    ]
    const supportedProofTypes = signatureSuiteRegistry.supportedProofTypes

    type JarmEncryptionJwk = Kms.Jwk & {
      kid: string
      use: 'enc'
      alg: typeof Kms.KnownJwaKeyAgreementAlgorithms.ECDH_ES
    }
    let jarmEncryptionJwk: JarmEncryptionJwk | undefined
    let responseEncryptionKey: Kms.KmsKeyReference | undefined

    if (isJarmResponseMode(responseMode)) {
      const key = await kms.createKey({ type: { crv: 'P-256', kty: 'EC' } })
      jarmEncryptionJwk = {
        ...getPublishedJwk(key.publicJwk),
        use: 'enc',
        alg: Kms.KnownJwaKeyAgreementAlgorithms.ECDH_ES,
      }
      responseEncryptionKey = { keyId: key.keyId, kmsBackend: key.backend }
    }

    const jarmClientMetadata: Pick<ClientMetadata, 'jwks' | 'encrypted_response_enc_values_supported'> | undefined =
      jarmEncryptionJwk
        ? {
            jwks: { keys: [jarmEncryptionJwk] },
            encrypted_response_enc_values_supported: [...supportedResponseEncryptionContentAlgorithms],
          }
        : undefined

    const dcqlQueryFormats = new Set(options.dcqlQuery.credentials.map((c) => c.format))

    const clientMetadata: ClientMetadata = {
      ...jarmClientMetadata,
      ...verifier.clientMetadata,

      // We only include the vp_formats_supported for formats we're requesting.
      // TODO: should allow dynamically setting the supported algs
      vp_formats_supported: {
        ...(dcqlQueryFormats.has(OpenId4VcCredentialFormatProfile.SdJwtDc)
          ? {
              [OpenId4VcCredentialFormatProfile.SdJwtDc]: {
                'kb-jwt_alg_values': supportedAlgs,
                'sd-jwt_alg_values': supportedAlgs,
              },
            }
          : {}),

        ...(dcqlQueryFormats.has(OpenId4VcCredentialFormatProfile.SdJwtW3cVc)
          ? {
              [OpenId4VcCredentialFormatProfile.SdJwtW3cVc]: {
                alg_values: supportedAlgs,
              },
            }
          : {}),

        ...(dcqlQueryFormats.has(OpenId4VcCredentialFormatProfile.MsoMdoc)
          ? {
              [OpenId4VcCredentialFormatProfile.MsoMdoc]: {
                deviceauth_alg_values: mdocSupportedCoseSignatureAlgorithms,
                issuerauth_alg_values: mdocSupportedCoseSignatureAlgorithms,
              },
            }
          : {}),

        ...(dcqlQueryFormats.has(OpenId4VcCredentialFormatProfile.JwtVcJson)
          ? {
              [OpenId4VcCredentialFormatProfile.JwtVcJson]: {
                alg_values: supportedAlgs,
              },
            }
          : {}),

        ...(dcqlQueryFormats.has(OpenId4VcCredentialFormatProfile.LdpVc)
          ? {
              [OpenId4VcCredentialFormatProfile.LdpVc]: {
                proof_type_values: supportedProofTypes as [string, ...string[]],
              },
            }
          : {}),
      },
    }

    return { clientMetadata, responseEncryptionKey }
  }

  private decodePresentation(
    agentContext: AgentContext,
    options: {
      presentation: string | Record<string, unknown>
      format: ClaimFormat.JwtVp | ClaimFormat.LdpVp | ClaimFormat.SdJwtDc | ClaimFormat.MsoMdoc | ClaimFormat.SdJwtW3cVp
    }
  ): VerifiablePresentation {
    const { presentation, format } = options

    if (format === ClaimFormat.SdJwtDc) {
      if (typeof presentation !== 'string') {
        throw new CredoError(`Expected vp_token entry for format ${format} to be of type string`)
      }
      const sdJwtVcApi = agentContext.dependencyManager.resolve(SdJwtVcApi)

      const sdJwtVc = sdJwtVcApi.fromCompact(presentation)
      return sdJwtVc
    }
    if (format === ClaimFormat.MsoMdoc) {
      if (typeof presentation !== 'string') {
        throw new CredoError(`Expected vp_token entry for format ${format} to be of type string`)
      }
      const mdocDeviceResponse = MdocDeviceResponse.fromBase64Url(presentation)
      return mdocDeviceResponse
    }
    if (format === ClaimFormat.JwtVp) {
      if (typeof presentation !== 'string') {
        throw new CredoError(`Expected vp_token entry for format ${format} to be of type string`)
      }
      return W3cJwtVerifiablePresentation.fromSerializedJwt(presentation)
    }
    if (format === ClaimFormat.SdJwtW3cVp) {
      if (typeof presentation !== 'string') {
        throw new CredoError(`Expected vp_token entry for format ${format} to be of type string`)
      }
      return W3cV2SdJwtVerifiablePresentation.fromCompact(presentation)
    }

    // ldp_vc covers VC Data Model 1.1 and 2.0, which have different models
    if (isW3cV2JsonDocument(presentation)) {
      return decodeW3cV2VerifiablePresentation(presentation)
    }

    return JsonTransformer.fromJSON(presentation, W3cJsonLdVerifiablePresentation)
  }

  private async verifyPresentation(
    agentContext: AgentContext,
    options: {
      nonce: string
      audience: string
      clientId: string
      responseUri?: string
      origin?: string
      verificationSession: OpenId4VcVerificationSessionRecord
      presentation: string | Record<string, unknown>
      dcql: OpenId4VcVerificationTypeOid4VpCredential['dcql']
      format: ClaimFormat.LdpVp | ClaimFormat.JwtVp | ClaimFormat.SdJwtW3cVp | ClaimFormat.SdJwtDc | ClaimFormat.MsoMdoc
      encryptionJwk?: Kms.PublicJwk
    }
  ): Promise<
    | {
        verified: true
        presentation: VerifiablePresentation
        transactionData?: TransactionDataHashesCredentials[string]
      }
    | { verified: false; reason: string; cause?: Error }
  > {
    const x509Config = agentContext.dependencyManager.resolve(X509ModuleConfig)
    const sdJwtVcApi = agentContext.dependencyManager.resolve(SdJwtVcApi)

    const { presentation, format } = options

    try {
      this.logger.trace('Presentation response', JsonTransformer.toJSON(presentation))

      let isValid: boolean
      let cause: Error | undefined
      let verifiablePresentation: VerifiablePresentation

      if (format === ClaimFormat.SdJwtDc) {
        if (typeof presentation !== 'string') {
          throw new CredoError(`Expected vp_token entry for format ${format} to be of type string`)
        }

        const sdJwtVc: SdJwtVcWithTypeMetadataChain = sdJwtVcApi.fromCompact(presentation)
        const issuer = sdJwtVc.issuer

        // A DCQL query also matches a credential whose type metadata extends a requested vct. The
        // chain is resolved once, before deciding which issuers to trust, and set on the
        // presentation so DCQL matching reuses it. Both see the same chain.
        const credentialQuery = options.dcql.query.credentials.find(({ id }) => id === options.dcql.credentialQueryId)
        const requestedVcts =
          credentialQuery?.format === OpenId4VcCredentialFormatProfile.SdJwtDc
            ? credentialQuery.meta?.vct_values
            : undefined
        if (requestedVcts && !requestedVcts.includes(sdJwtVc.payload.vct)) {
          const resolvedTypeMetadata = await sdJwtVcApi.fetchTypeMetadata(sdJwtVc, {
            throwErrorOnFetchError: false,
            throwErrorOnUnsupportedVctValue: false,
          })
          if (!resolvedTypeMetadata) {
            throw new CredoError(
              `Presented vct '${sdJwtVc.payload.vct}' is not one of the requested vct values, and its type metadata could not be resolved.`
            )
          }

          sdJwtVc.typeMetadata = resolvedTypeMetadata.mergedTypeMetadata
          sdJwtVc.typeMetadataChain = resolvedTypeMetadata.typeMetadataChain
        }

        // `issuer` is undefined when the credential is not did/x5c signed. In that case we leave
        // `trustedIssuers` undefined and let `sdJwtVcApi.verify` surface the unsupported-issuer error.
        let trustedIssuers: TrustedIssuer[] | undefined
        if (issuer) {
          const signer =
            issuer.method === 'x5c'
              ? ({ method: 'x509', certificateChain: parseX5c(agentContext, issuer.x5c) } as const)
              : ({ method: 'did', didUrl: issuer.didUrl } as const)

          trustedIssuers = (
            await TrustedIssuerContext.getTrustedIssuersForVerification(agentContext, {
              signer,
              verification: {
                type: 'openId4VpCredential',
                credential: sdJwtVc,
                openId4VcVerificationSessionRecord: options.verificationSession,
                dcql: options.dcql,
              } satisfies OpenId4VcVerificationTypes,
            })
          )?.trustedIssuers

          if (!trustedIssuers && signer.method === 'x509') {
            const legacyTrustedCertificates =
              (await x509Config.getTrustedCertificatesForVerification?.(agentContext, {
                certificateChain: signer.certificateChain,
                verification: {
                  type: 'credential',
                  credential: sdJwtVc,
                  openId4VcVerificationSessionId: options.verificationSession.id,
                },
              })) ?? x509Config.trustedCertificates

            if (legacyTrustedCertificates) {
              trustedIssuers = legacyTrustedCertificatesToTrustedIssuers(legacyTrustedCertificates)
            }
          }
        }

        const verificationResult = await sdJwtVcApi.verify({
          sdJwtVc,
          keyBinding: {
            audience: options.audience,
            nonce: options.nonce,
          },
          trustedIssuers,
        })

        isValid = verificationResult.isValid
        cause = verificationResult.isValid ? undefined : verificationResult.error
        verifiablePresentation = sdJwtVc
      } else if (format === ClaimFormat.MsoMdoc) {
        if (typeof presentation !== 'string') {
          throw new CredoError('Expected vp_token entry for format mso_mdoc to be of type string')
        }
        const mdocDeviceResponse = MdocDeviceResponse.fromBase64Url(presentation)
        if (!mdocDeviceResponse.deviceResponse.documents?.length) {
          throw new CredoError('mdoc device response does not contain any mdocs')
        }

        for (const documentResponse of mdocDeviceResponse.splitIntoSingleDocumentResponses()) {
          // biome-ignore lint/style/noNonNullAssertion: splitIntoSingleDocumentResponses always returns responses with exactly one document
          const mdoc = new Mdoc(documentResponse.deviceResponse.documents![0].issuerSigned)

          const certificateChain = mdoc.issuerSignedCertificateChain.map((cert) =>
            X509Service.parseCertificate(agentContext, { encodedCertificate: cert })
          )

          const trustedCertificates =
            (
              await TrustedIssuerContext.getTrustedIssuersForVerification(agentContext, {
                signer: {
                  method: 'x509',
                  certificateChain,
                },
                verification: {
                  type: 'openId4VpCredential',
                  credential: mdoc,
                  openId4VcVerificationSessionRecord: options.verificationSession,
                  dcql: options.dcql,
                } satisfies OpenId4VcVerificationTypes,
              })
            )?.trustedIssuers ??
            (await x509Config.getTrustedCertificatesForVerification?.(agentContext, {
              certificateChain,
              verification: {
                type: 'credential',
                credential: mdoc,
                openId4VcVerificationSessionId: options.verificationSession.id,
              },
            })) ??
            x509Config.trustedCertificates ??
            []

          let sessionTranscriptOptions: MdocSessionTranscriptOptions
          if (options.origin) {
            sessionTranscriptOptions = {
              type: 'openId4VpDcApi',
              verifierGeneratedNonce: options.nonce,
              origin: options.origin,
              encryptionJwk: options.encryptionJwk,
            }
          } else {
            if (!options.responseUri) {
              throw new CredoError('responseUri is required for mdoc openid4vp session transcript calculation')
            }

            sessionTranscriptOptions = {
              type: 'openId4Vp',
              clientId: options.clientId,
              responseUri: options.responseUri,
              verifierGeneratedNonce: options.nonce,
              encryptionJwk: options.encryptionJwk,
            }
          }

          await documentResponse.verify(agentContext, {
            sessionTranscriptOptions,
            trustedCertificates,
          })
        }
        // TODO: extract transaction data hashes once https://github.com/openid/OpenID4VP/pull/330 is resolved

        isValid = true
        verifiablePresentation = mdocDeviceResponse
      } else if (format === ClaimFormat.JwtVp) {
        if (typeof presentation !== 'string') {
          throw new CredoError(`Expected vp_token entry for format ${format} to be of type string`)
        }

        const jwtVp = W3cJwtVerifiablePresentation.fromSerializedJwt(presentation)
        verifiablePresentation = jwtVp
        const verificationResult = await this.w3cCredentialService.verifyPresentation(agentContext, {
          presentation,
          challenge: options.nonce,
          domain: options.audience,
          trustedIssuers: this.getOid4vpW3cTrustedIssuers(agentContext, options.verificationSession, options.dcql),
        })

        isValid = verificationResult.isValid
        cause = verificationResult.error
      } else if (format === ClaimFormat.SdJwtW3cVp) {
        if (typeof presentation !== 'string') {
          throw new CredoError(`Expected vp_token entry for format ${format} to be of type string`)
        }

        const sdJwtW3cVp = W3cV2SdJwtVerifiablePresentation.fromCompact(presentation)
        verifiablePresentation = sdJwtW3cVp
        const verificationResult = await this.w3cV2CredentialService.verifyPresentation(agentContext, {
          presentation: sdJwtW3cVp,
          challenge: options.nonce,
          domain: options.audience,
          trustedIssuers: this.getOid4vpW3cTrustedIssuers(agentContext, options.verificationSession, options.dcql),
        })

        isValid = verificationResult.isValid
        cause = verificationResult.error
      } else if (isW3cV2JsonDocument(presentation)) {
        // An ldp_vc presentation of a VC Data Model 2.0 credential, secured with Data Integrity
        const diVp = decodeW3cV2VerifiablePresentation(presentation)
        if (!(diVp instanceof W3cV2DataIntegrityVerifiablePresentation)) {
          throw new CredoError('Expected an ldp_vc vp_token entry to be a presentation with a Data Integrity proof')
        }
        verifiablePresentation = diVp
        const verificationResult = await this.w3cV2CredentialService.verifyPresentation(agentContext, {
          presentation: diVp,
          challenge: options.nonce,
          domain: options.audience,
          trustedIssuers: this.getOid4vpW3cTrustedIssuers(agentContext, options.verificationSession, options.dcql),
        })

        isValid = verificationResult.isValid
        cause = verificationResult.error
      } else {
        const ldpVp = JsonTransformer.fromJSON(presentation, W3cJsonLdVerifiablePresentation)
        verifiablePresentation = ldpVp
        const verificationResult = await this.w3cCredentialService.verifyPresentation(agentContext, {
          presentation: ldpVp,
          challenge: options.nonce,
          domain: options.audience,
          trustedIssuers: this.getOid4vpW3cTrustedIssuers(agentContext, options.verificationSession, options.dcql),
        })

        isValid = verificationResult.isValid
        cause = verificationResult.error
      }

      if (!isValid) {
        throw new CredoError(`Error occurred during verification of presentation.${cause ? ` ${cause.message}` : ''}`, {
          cause,
        })
      }

      return {
        verified: true,
        presentation: verifiablePresentation,
      }
    } catch (error) {
      agentContext.config.logger.debug('Error occurred during verification of presentation', {
        error,
      })
      return {
        verified: false,
        reason: error.message,
        cause: error.cause,
      }
    }
  }

  private getOid4vpW3cTrustedIssuers(
    agentContext: AgentContext,
    verificationSession: OpenId4VcVerificationSessionRecord,
    dcql: OpenId4VcVerificationTypeOid4VpCredential['dcql']
  ): GetTrustedIssuersForCredential {
    return async ({ signer, verification }) =>
      (
        await TrustedIssuerContext.getTrustedIssuersForVerification(agentContext, {
          signer,
          verification: {
            type: 'openId4VpCredential',
            credential: verification.credential,
            openId4VcVerificationSessionRecord: verificationSession,
            dcql,
          } satisfies OpenId4VcVerificationTypes,
        })
      )?.trustedIssuers
  }

  /**
   * Update the record to a new state and emit an state changed event. Also updates the record
   * in storage.
   */
  public async updateState(
    agentContext: AgentContext,
    verificationSession: OpenId4VcVerificationSessionRecord,
    newState: OpenId4VcVerificationSessionState.ResponseVerified,
    options: Pick<
      Extract<
        OpenId4VcVerificationSessionStateChangedEventPayload,
        { state: OpenId4VcVerificationSessionState.ResponseVerified }
      >,
      'verifiedAuthorizationResponse'
    >
  ): Promise<void>
  public async updateState(
    agentContext: AgentContext,
    verificationSession: OpenId4VcVerificationSessionRecord,
    newState: Exclude<OpenId4VcVerificationSessionState, OpenId4VcVerificationSessionState.ResponseVerified>
  ): Promise<void>
  public async updateState(
    agentContext: AgentContext,
    verificationSession: OpenId4VcVerificationSessionRecord,
    newState: OpenId4VcVerificationSessionState,
    options: Pick<OpenId4VcVerificationSessionStateChangedEventPayload, 'verifiedAuthorizationResponse'> = {}
  ) {
    agentContext.config.logger.debug(
      `Updating openid4vc verification session record ${verificationSession.id} to state ${newState} (previous=${verificationSession.state})`
    )

    const previousState = verificationSession.state
    verificationSession.state = newState
    await this.openId4VcVerificationSessionRepository.update(agentContext, verificationSession)

    this.emitStateChangedEvent(agentContext, verificationSession, previousState, options)
  }

  /**
   * Like `updateState`, but only if the stored session is still waiting for a response, checked under a
   * record lock so concurrent responses can't both complete it. Throws an `OpenId4VcVerificationSessionFinishedError`,
   * without writing the record, if it no longer is.
   */
  public async updatePendingState(
    agentContext: AgentContext,
    verificationSession: OpenId4VcVerificationSessionRecord,
    newState: OpenId4VcVerificationSessionState.ResponseVerified,
    options: Pick<
      Extract<
        OpenId4VcVerificationSessionStateChangedEventPayload,
        { state: OpenId4VcVerificationSessionState.ResponseVerified }
      >,
      'verifiedAuthorizationResponse'
    >
  ): Promise<void>
  public async updatePendingState(
    agentContext: AgentContext,
    verificationSession: OpenId4VcVerificationSessionRecord,
    newState: Exclude<OpenId4VcVerificationSessionState, OpenId4VcVerificationSessionState.ResponseVerified>
  ): Promise<void>
  public async updatePendingState(
    agentContext: AgentContext,
    verificationSession: OpenId4VcVerificationSessionRecord,
    newState: OpenId4VcVerificationSessionState,
    options: Pick<OpenId4VcVerificationSessionStateChangedEventPayload, 'verifiedAuthorizationResponse'> = {}
  ) {
    const pendingStates = [
      OpenId4VcVerificationSessionState.RequestCreated,
      OpenId4VcVerificationSessionState.RequestUriRetrieved,
    ]

    let previousState = verificationSession.state
    const updatedVerificationSession = await this.openId4VcVerificationSessionRepository.updateByIdWithLock(
      agentContext,
      verificationSession.id,
      async (record) => {
        previousState = record.state
        if (!pendingStates.includes(record.state)) return false

        verificationSession.state = newState
        return verificationSession
      }
    )
    if (!updatedVerificationSession) throw new OpenId4VcVerificationSessionFinishedError()

    this.emitStateChangedEvent(agentContext, verificationSession, previousState, options)
  }

  protected emitStateChangedEvent(
    agentContext: AgentContext,
    verificationSession: OpenId4VcVerificationSessionRecord,
    previousState: OpenId4VcVerificationSessionState | null,
    options: Pick<OpenId4VcVerificationSessionStateChangedEventPayload, 'verifiedAuthorizationResponse'> = {}
  ) {
    const eventEmitter = agentContext.dependencyManager.resolve(EventEmitter)

    if (verificationSession.state === OpenId4VcVerificationSessionState.ResponseVerified) {
      if (!options.verifiedAuthorizationResponse) {
        throw new CredoError(
          `Verification session '${verificationSession.id}' moved to '${verificationSession.state}' without a verified authorization response.`
        )
      }
    }

    eventEmitter.emit<OpenId4VcVerificationSessionStateChangedEvent>(agentContext, {
      type: OpenId4VcVerifierEvents.VerificationSessionStateChanged,
      payload: {
        verificationSession: verificationSession.clone(),
        previousState,
        state: verificationSession.state,
        verifiedAuthorizationResponse: options.verifiedAuthorizationResponse,
      } as OpenId4VcVerificationSessionStateChangedEventPayload,
    })
  }
}
