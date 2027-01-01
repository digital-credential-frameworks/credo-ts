import type {
  AgentContext,
  DcqlCredentialsForRequest,
  DcqlQuery,
  EncodedX509Certificate,
  HashName,
  MdocSessionTranscriptOptions,
  X509Certificate,
} from '@credo-ts/core'
import {
  ClaimFormat,
  CredoError,
  DcqlService,
  Hasher,
  injectable,
  Kms,
  mapNonEmptyArray,
  TypedArrayEncoder,
} from '@credo-ts/core'
import { Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import {
  extractEncryptionJwkFromJwks,
  getOpenid4vpClientId,
  isJarmResponseMode,
  isOpenid4vpAuthorizationRequestDcApi,
  isOpenid4vpAuthorizationRequestIae,
  type Openid4vpAuthorizationErrorResponse,
  type Openid4vpAuthorizationRequest,
  Openid4vpAuthorizationRequestError,
  type Openid4vpAuthorizationResponse,
  Openid4vpClient,
  parseTransactionData,
} from '@openid4vc/openid4vp'
import { isJwtTyp } from '@owf/identity-common'
import type { Jwk } from '@owf/jose'
import type { OpenId4VpAuthorizationRequestPayload } from '../shared'
import { getOid4vcCallbacks } from '../shared/callbacks'
import { OpenId4VcCredentialFormatProfile } from '../shared/models'
import {
  getSupportedEncryptionJwks,
  supportedResponseEncryptionContentAlgorithms,
  supportedResponseEncryptionKeyAgreementAlgorithms,
} from '../shared/utils'
import type {
  OpenId4VpAcceptAuthorizationRequestOptions,
  OpenId4VpDeclineAuthorizationRequestOptions,
  OpenId4VpResolvedAuthorizationRequest,
  ParsedTransactionDataEntry,
  ResolveOpenId4VpAuthorizationRequestOptions,
} from './OpenId4vpHolderServiceOptions'

@injectable()
export class OpenId4VpHolderService {
  public constructor(private dcqlService: DcqlService) {}

  private getOpenid4vpClient(
    agentContext: AgentContext,
    options?: {
      trustedCertificates?: Array<EncodedX509Certificate | X509Certificate>
    }
  ) {
    const callbacks = getOid4vcCallbacks(agentContext, {
      trustedCertificates: options?.trustedCertificates,
    })
    return new Openid4vpClient({ callbacks })
  }

  private async handleDcqlRequest(
    agentContext: AgentContext,
    dcql: unknown,
    transactionData?: ParsedTransactionDataEntry[]
  ) {
    assertDcqlFormatsSupported(dcql)

    let dcqlQuery: ReturnType<DcqlService['validateDcqlQuery']>
    try {
      dcqlQuery = this.dcqlService.validateDcqlQuery(dcql)
    } catch (error) {
      throw new Oauth2ServerErrorResponseError(
        { error: Oauth2ErrorCodes.InvalidRequest, error_description: 'Invalid dcql query.' },
        { cause: error, internalMessage: error instanceof Error ? error.message : undefined }
      )
    }

    // Credo only supports `vc+sd-jwt` for W3C VCDM 2.0 credentials, which are requested with `type_values`. An SD-JWT VC uses `dc+sd-jwt`
    const vcSdJwtQueryWithoutTypeValues = dcqlQuery.credentials.find(
      (credential) =>
        credential.format === OpenId4VcCredentialFormatProfile.SdJwtW3cVc &&
        !(credential.meta && 'type_values' in credential.meta)
    )
    if (vcSdJwtQueryWithoutTypeValues) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: `DCQL credential query '${vcSdJwtQueryWithoutTypeValues.id}' has format 'vc+sd-jwt' without 'meta.type_values'. 'vc+sd-jwt' is only for W3C VCDM 2.0 credentials, an SD-JWT VC uses 'dc+sd-jwt'.`,
      })
    }

    const dcqlQueryResult = await this.dcqlService.getCredentialsForRequest(agentContext, dcqlQuery)

    // Each credential id in a transaction data entry MUST reference a credential query in the dcql query
    const credentialQueryIds = dcqlQuery.credentials.map((credential) => credential.id)
    const unknownCredentialIdErrors = (transactionData ?? []).flatMap((entry) => {
      const unknownCredentialIds = entry.transactionData.credential_ids.filter(
        (credentialId) => !credentialQueryIds.includes(credentialId)
      )
      return unknownCredentialIds.length > 0
        ? [
            `entry with index ${entry.transactionDataIndex} references ${unknownCredentialIds.map((id) => `'${id}'`).join(', ')}`,
          ]
        : []
    })
    if (unknownCredentialIdErrors.length > 0) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidTransactionData,
        error_description: `Transaction data references credential ids that are not present in the dcql query: ${unknownCredentialIdErrors.join('; ')}.`,
      })
    }

    // for each transaction data entry, get all credentials that can be used to sign the respective transaction
    const matchedTransactionData = transactionData?.map((entry) => ({
      entry,
      matchedCredentialIds: entry.transactionData.credential_ids.filter(
        (credentialId) => dcqlQueryResult.credential_matches[credentialId].success
      ),
    }))

    return { dcql: { queryResult: dcqlQueryResult }, matchedTransactionData }
  }

  public async resolveAuthorizationRequest(
    agentContext: AgentContext,
    /**
     * Can be:
     * - JWT
     * - URI containing request or request_uri param
     * - Request payload
     */
    authorizationRequest: string | Record<string, unknown>,
    options?: ResolveOpenId4VpAuthorizationRequestOptions
  ): Promise<OpenId4VpResolvedAuthorizationRequest> {
    const openid4vpClient = this.getOpenid4vpClient(agentContext, {
      trustedCertificates: options?.trustedCertificates,
    })
    const { params } = openid4vpClient.parseOpenid4vpAuthorizationRequest({ authorizationRequest })

    const verifiedAuthorizationRequest = await openid4vpClient.resolveOpenid4vpAuthorizationRequest({
      authorizationRequestPayload: params,
      responseMode: options?.origin
        ? {
            type: 'dc_api',
            expectedOrigin: options.origin,
          }
        : { type: 'direct_post' },
    })

    const { client, transactionData, dcql, version } = verifiedAuthorizationRequest

    if (
      client.prefix !== 'x509_san_dns' &&
      client.prefix !== 'x509_hash' &&
      client.prefix !== 'decentralized_identifier' &&
      client.prefix !== 'origin' &&
      client.prefix !== 'redirect_uri'
    ) {
      // [OpenID4VP 1.0] Section 8.5: invalid_request when the wallet does not support the client identifier
      // prefix. Without `client`, as this agent did not authenticate the client.
      throw new Openid4vpAuthorizationRequestError(
        new Oauth2ServerErrorResponseError({
          error: Oauth2ErrorCodes.InvalidRequest,
          error_description: `Client id prefix '${client.prefix}' is not supported`,
        }),
        { authorizationRequestPayload: verifiedAuthorizationRequest.authorizationRequestPayload }
      )
    }

    // TODO: remove once @openid4vc/openid4vp only accepts OpenID4VP 1.0 requests, as it then requires the JAR typ. Until
    // then it accepts a signed draft request without it, which skips the trusted issuer check in `getOid4vcJwtVerifyCallback`,
    // so this rejects it without `client`, as the signer is not authenticated.
    if (
      verifiedAuthorizationRequest.jar &&
      !isJwtTyp(verifiedAuthorizationRequest.jar.jwt.header.typ, 'oauth-authz-req+jwt')
    ) {
      throw new Openid4vpAuthorizationRequestError(
        new Oauth2ServerErrorResponseError({
          error: Oauth2ErrorCodes.InvalidRequestObject,
          error_description: `Signed authorization request must have typ 'oauth-authz-req+jwt'`,
        }),
        { authorizationRequestPayload: verifiedAuthorizationRequest.authorizationRequestPayload }
      )
    }

    const returnValue = {
      authorizationRequestPayload:
        verifiedAuthorizationRequest.authorizationRequestPayload as OpenId4VpAuthorizationRequestPayload,
      origin: options?.origin,
      signedAuthorizationRequest: verifiedAuthorizationRequest.jar
        ? {
            signer: verifiedAuthorizationRequest.jar?.signer,
            payload: verifiedAuthorizationRequest.jar.jwt.payload,
            header: verifiedAuthorizationRequest.jar.jwt.header,
            compact: verifiedAuthorizationRequest.jar.jwt.compact,
          }
        : undefined,
    }

    // The client is authenticated at this point, so the wallet can send the error to the verifier
    const throwAuthorizationRequestError = (error: unknown): never => {
      if (error instanceof Oauth2ServerErrorResponseError) {
        throw new Openid4vpAuthorizationRequestError(error, {
          authorizationRequestPayload: verifiedAuthorizationRequest.authorizationRequestPayload,
          client,
          jar: verifiedAuthorizationRequest.jar,
        })
      }
      throw error
    }

    // The version is the highest version the request can be, so a lower version means it uses a draft feature
    if (version < 100) {
      return throwAuthorizationRequestError(
        new Oauth2ServerErrorResponseError({
          error: Oauth2ErrorCodes.InvalidRequest,
          error_description: 'Only OpenID4VP 1.0 authorization requests are supported',
        })
      )
    }

    if (!dcql?.query) {
      return throwAuthorizationRequestError(
        new Oauth2ServerErrorResponseError({
          error: Oauth2ErrorCodes.InvalidRequest,
          error_description: `Authorization request is missing 'dcql_query'`,
        })
      )
    }

    // Checked before the user is asked to share credentials in a response that can't be encrypted
    const { response_mode: responseMode } = returnValue.authorizationRequestPayload
    if (responseMode && isJarmResponseMode(responseMode)) {
      try {
        this.getResponseEncryptionJwk(agentContext, returnValue.authorizationRequestPayload)
      } catch (error) {
        throwAuthorizationRequestError(error)
      }
    }

    const dcqlResult = await this.handleDcqlRequest(agentContext, dcql.query, transactionData).catch(
      throwAuthorizationRequestError
    )

    agentContext.config.logger.debug('verified Authorization Request')
    agentContext.config.logger.debug(`request '${JSON.stringify(authorizationRequest)}'`)

    return {
      ...returnValue,
      verifier: {
        clientIdPrefix: client.prefix,
        effectiveClientId: client.effective,
      },
      transactionData: dcqlResult.matchedTransactionData,
      dcql: dcqlResult.dcql,
    }
  }

  private extendCredentialsWithTransactionDataHashes(
    selectedCredentials: DcqlCredentialsForRequest,
    transactionData?: ParsedTransactionDataEntry[],
    selectedTransactionDataCredentials?: Array<{ credentialId: string }>
  ): DcqlCredentialsForRequest {
    // TODO: it would make sense for oid4vc to also handle this validation logic, but it would require
    // knowledge of DCQL...
    if (!transactionData && !selectedTransactionDataCredentials) return selectedCredentials

    if (!selectedTransactionDataCredentials) {
      throw new CredoError(
        'Authorization request contains transaction data entries, but no credential ids to sign transaction data hashes provided in acceptAuthorizationRequest method.'
      )
    }

    if (!transactionData) {
      throw new CredoError(
        'Authorization request does not contains transaction data entries, but credential ids were provided to sign transaction data hashes in acceptAuthorizationRequest method.'
      )
    }

    if (transactionData.length !== selectedTransactionDataCredentials.length) {
      throw new CredoError(
        'Credential ids to sign transaction data hashes provided in acceptAuthorizationRequest method, but the length does not match the number of transaction data entries from the authorization request.'
      )
    }

    const credentialsToTransactionData: Record<string, ParsedTransactionDataEntry[]> = {}

    transactionData.forEach((transactionDataEntry, transactionDataIndex) => {
      const { credentialId } = selectedTransactionDataCredentials[transactionDataIndex]

      if (!transactionDataEntry.transactionData.credential_ids.includes(credentialId)) {
        throw new CredoError(
          `Credential id '${credentialId}' selected to sign transaction data with index '${transactionDataIndex}' is not present in allowed credential ids for transaction. Allowed credential ids are ${transactionDataEntry.transactionData.credential_ids.join(', ')}`
        )
      }

      if (!selectedCredentials[credentialId]) {
        throw new CredoError(
          `Credential id '${credentialId}' selected to sign transaction data with index '${transactionDataIndex}', but credential is not included in the credentials for the presentation.`
        )
      }

      const unsupportedFormats = selectedCredentials[credentialId]
        .filter((c) => c.claimFormat !== ClaimFormat.SdJwtDc)
        .map((c) => c.claimFormat)

      if (unsupportedFormats.length > 0) {
        throw new CredoError(
          `Credential id '${credentialId}' selected to sign transaction data with index '${transactionDataIndex}' unsupported format(s) ${unsupportedFormats.join(', ')}. Only '${ClaimFormat.SdJwtDc}' is supported for transaction data signing in Credo at the moment.`
        )
      }

      if (!credentialsToTransactionData[credentialId]) {
        credentialsToTransactionData[credentialId] = []
      }
      credentialsToTransactionData[credentialId].push(transactionDataEntry)
    })

    const updatedCredentials: DcqlCredentialsForRequest = { ...selectedCredentials }
    for (const [credentialId, entries] of Object.entries(credentialsToTransactionData)) {
      const allowedHashAlgs = entries.reduce<string[] | undefined>(
        (allowedHashValues, entry) =>
          (entry.transactionData.transaction_data_hashes_alg ?? ['sha-256']).filter(
            (value) => !allowedHashValues || allowedHashValues.includes(value)
          ),
        undefined
      )

      if (!allowedHashAlgs || allowedHashAlgs.length === 0) {
        throw new CredoError(
          `Unable to determine hash alg for credential with id '${credentialId}' and transaction data indexes ${entries.map((e) => e.transactionDataIndex).join(' ')}, no common 'transaction_data_hashes_alg' value found.`
        )
      }

      const supportedHashAlgs = ['sha-1', 'sha-256'] satisfies HashName[]
      const supportedAllowedHashAlgs = supportedHashAlgs.filter((alg) => allowedHashAlgs.includes(alg))
      if (supportedAllowedHashAlgs.length === 0) {
        throw new CredoError(
          `Unable to create transaction data hash for credential with id '${credentialId}' and transaction data indexes ${entries.map((e) => e.transactionDataIndex).join(' ')}. None of the common allowed hash algorithms is supported by Credo: ${allowedHashAlgs.join(', ')}. Supported hash algs are ${supportedHashAlgs.join(', ')}.`
        )
      }

      // Not required, but we include it by default as otherwise we need to look at all entries to
      // see if any specified an alg array
      const [transactionDataHahsesAlg] = supportedAllowedHashAlgs
      const transactionDataHashes = entries.map((entry) =>
        TypedArrayEncoder.toBase64Url(Hasher.hash(entry.encoded, transactionDataHahsesAlg))
      )

      updatedCredentials[credentialId] = mapNonEmptyArray(updatedCredentials[credentialId], (credential) => {
        if (credential.claimFormat !== ClaimFormat.SdJwtDc) {
          // We already verified this above
          throw new CredoError(
            `Unexpected claim format '${credential.claimFormat}' for transaction data, expected '${ClaimFormat.SdJwtDc}'`
          )
        }

        return {
          ...credential,
          additionalPayload: {
            ...(credential.additionalPayload ?? {}),
            transaction_data_hashes: transactionDataHashes,
            transaction_data_hashes_alg: transactionDataHahsesAlg,
          },
        }
      })
    }

    return updatedCredentials
  }

  public async acceptAuthorizationRequest(
    agentContext: AgentContext,
    options: OpenId4VpAcceptAuthorizationRequestOptions
  ) {
    const kms = agentContext.resolve(Kms.KeyManagementApi)
    const { authorizationRequestPayload, dcql, transactionData } = options

    const openid4vpClient = this.getOpenid4vpClient(agentContext)
    const authorizationResponseNonce = TypedArrayEncoder.toBase64Url(kms.randomBytes({ length: 32 }))
    const { nonce } = authorizationRequestPayload

    const parsedClientId = getOpenid4vpClientId({
      responseMode: authorizationRequestPayload.response_mode,
      clientId: authorizationRequestPayload.client_id,
      origin: options.origin,
      version: 100,
    })

    const clientId = parsedClientId.effectiveClientId
    const isDcApiRequest = isOpenid4vpAuthorizationRequestDcApi(authorizationRequestPayload)

    const shouldEncryptResponse =
      authorizationRequestPayload.response_mode && isJarmResponseMode(authorizationRequestPayload.response_mode)

    // In a DC API request the audience is always origin: (not the client id)
    const audience = isDcApiRequest ? `origin:${options.origin}` : clientId

    const encryptionJwk = shouldEncryptResponse
      ? this.getResponseEncryptionJwk(agentContext, authorizationRequestPayload)
      : undefined

    let mdocSessionTranscript: MdocSessionTranscriptOptions
    if (isDcApiRequest) {
      if (!options.origin) {
        throw new CredoError('Missing required parameter `origin` parameter for accepting openid4vp dc api requests.')
      }

      mdocSessionTranscript = {
        type: 'openId4VpDcApi',
        origin: options.origin,
        verifierGeneratedNonce: nonce,
        encryptionJwk: encryptionJwk ? Kms.PublicJwk.fromUnknown(encryptionJwk) : undefined,
      }
    } else {
      const responseUri = authorizationRequestPayload.response_uri ?? authorizationRequestPayload.redirect_uri
      if (!responseUri) {
        throw new CredoError(
          'Missing required parameter `response_uri` or `redirect_uri` in the authorization request.'
        )
      }

      mdocSessionTranscript = {
        type: 'openId4Vp',
        responseUri,
        clientId,
        verifierGeneratedNonce: nonce,
        encryptionJwk: encryptionJwk ? Kms.PublicJwk.fromUnknown(encryptionJwk) : undefined,
      }
    }

    if (!authorizationRequestPayload.dcql_query) {
      throw new CredoError('No dcql request was found in the presentation request.')
    }

    const parsedTransactionData = authorizationRequestPayload.transaction_data
      ? parseTransactionData({
          transactionData: authorizationRequestPayload.transaction_data,
        })
      : undefined

    const credentialsWithTransactionData = this.extendCredentialsWithTransactionDataHashes(
      dcql.credentials,
      parsedTransactionData,
      transactionData
    )

    const { encodedDcqlPresentation } = await this.dcqlService.createPresentation(agentContext, {
      credentialQueryToCredential: credentialsWithTransactionData,
      challenge: nonce,
      domain: audience,
      mdocSessionTranscript: mdocSessionTranscript,
    })

    const response = await openid4vpClient.createOpenid4vpAuthorizationResponse({
      authorizationRequestPayload,
      origin: options.origin,
      authorizationResponsePayload: {
        vp_token: encodedDcqlPresentation,
      },
      jarm: encryptionJwk ? this.getJarmOptions(authorizationResponseNonce, encryptionJwk) : undefined,
    })

    const authorizationResponsePayload = response.authorizationResponsePayload as Openid4vpAuthorizationResponse
    const authorizationResponse = response.jarm?.responseJwt
      ? { response: response.jarm.responseJwt }
      : authorizationResponsePayload

    // TODO: we should include more typing here that the user
    // still needs to submit the response. or as we discussed, split
    // this method up in create and submit
    if (isOpenid4vpAuthorizationRequestDcApi(authorizationRequestPayload)) {
      return {
        ok: true,
        authorizationResponse,
        authorizationResponsePayload,
      } as const
    }

    const result = await this.submitAuthorizationResponse(openid4vpClient, authorizationRequestPayload, response)
    if (!result.ok) {
      return {
        ok: false,
        serverResponse: result.serverResponse,
        authorizationResponse,
        authorizationResponsePayload,
        redirectUri: result.redirectUri,
      } as const
    }

    return {
      ok: true,
      serverResponse: result.serverResponse,
      authorizationResponse,
      authorizationResponsePayload,
      redirectUri: result.redirectUri,
      presentationDuringIssuanceSession: result.presentationDuringIssuanceSession,
    } as const
  }

  public async declineAuthorizationRequest(
    agentContext: AgentContext,
    options: OpenId4VpDeclineAuthorizationRequestOptions
  ) {
    const { origin } = options
    const { authorizationRequestPayload, error, errorDescription, isClientAuthenticated } =
      'authorizationRequestError' in options
        ? {
            authorizationRequestPayload: options.authorizationRequestError.authorizationRequestPayload,
            error: options.authorizationRequestError.errorResponse.error,
            errorDescription: options.authorizationRequestError.errorResponse.error_description,
            isClientAuthenticated: options.authorizationRequestError.isClientAuthenticated,
          }
        : {
            authorizationRequestPayload: options.authorizationRequestPayload,
            error: options.error ?? Oauth2ErrorCodes.AccessDenied,
            errorDescription: options.errorDescription,
            isClientAuthenticated: true,
          }

    if (isOpenid4vpAuthorizationRequestIae(authorizationRequestPayload)) {
      throw new CredoError('Authorization requests for presentation during issuance cannot be declined.')
    }

    // [OpenID4VP 1.0] Appendix A.4: the DC API error is an object with only the `error` property, which
    // is returned to the platform as is
    if (isOpenid4vpAuthorizationRequestDcApi(authorizationRequestPayload)) {
      const authorizationResponsePayload: Openid4vpAuthorizationErrorResponse = { error }
      return {
        ok: true,
        authorizationResponse: authorizationResponsePayload,
        authorizationResponsePayload,
      } as const
    }

    const openid4vpClient = this.getOpenid4vpClient(agentContext)
    const createResponse = async ({ encrypt }: { encrypt: boolean }) =>
      openid4vpClient.createOpenid4vpAuthorizationResponse<Openid4vpAuthorizationErrorResponse>({
        authorizationRequestPayload,
        origin,
        authorizationResponsePayload: { error, error_description: errorDescription },
        jarm: encrypt
          ? this.getJarmOptions(
              TypedArrayEncoder.toBase64Url(agentContext.resolve(Kms.KeyManagementApi).randomBytes({ length: 32 })),
              this.getResponseEncryptionJwk(agentContext, authorizationRequestPayload)
            )
          : undefined,
      })

    const shouldEncryptResponse = authorizationRequestPayload.response_mode
      ? isJarmResponseMode(authorizationRequestPayload.response_mode)
      : false
    const response = shouldEncryptResponse
      ? await createResponse({ encrypt: true }).catch((encryptionError) => {
          // [OpenID4VP 1.0] Section 8.3.1: "If a Wallet is unable to generate an encrypted response, it MAY
          // send an error response without encryption as per Section 8.2." This covers no usable key in the
          // client metadata, unsupported encryption parameters and a failing encryption.
          agentContext.config.logger.warn(
            'Unable to encrypt the authorization error response, sending it unencrypted',
            { error: encryptionError }
          )
          return createResponse({ encrypt: false })
        })
      : await createResponse({ encrypt: false })

    const authorizationResponsePayload = response.authorizationResponsePayload
    const authorizationResponse = response.jarm?.responseJwt
      ? { response: response.jarm.responseJwt }
      : authorizationResponsePayload

    // The redirect_uri of a client that is not authenticated is left out, as it could send the user anywhere, in
    // the name of any verifier
    const result = await this.submitAuthorizationResponse(openid4vpClient, authorizationRequestPayload, response)
    if (!result.ok) {
      return {
        ok: false,
        serverResponse: result.serverResponse,
        authorizationResponse,
        authorizationResponsePayload,
        redirectUri: isClientAuthenticated ? result.redirectUri : undefined,
      } as const
    }

    return {
      ok: true,
      serverResponse: result.serverResponse,
      authorizationResponse,
      authorizationResponsePayload,
      redirectUri: isClientAuthenticated ? result.redirectUri : undefined,
    } as const
  }

  private getResponseEncryptionJwk(
    agentContext: AgentContext,
    authorizationRequestPayload: OpenId4VpAuthorizationRequestPayload
  ) {
    // NOTE: Once we add support for federation we need to require the clientMetadata as input to the accept method.
    const { jwks, encrypted_response_enc_values_supported: encValues = ['A128GCM'] } =
      authorizationRequestPayload.client_metadata ?? {}
    const supportedAlgValues: string[] = supportedResponseEncryptionKeyAgreementAlgorithms
    const keys = (jwks?.keys ?? []).filter(({ alg }) => alg === undefined || supportedAlgValues.includes(alg))

    // The verifier can include multiple keys (e.g. P-256, P-384 and P-521). We first filter the
    // keys to the ones we can actually perform the key agreement with, so we don't pick a key
    // that is not supported by the key management backends of this agent.
    const encryptionJwk = extractEncryptionJwkFromJwks(getSupportedEncryptionJwks(agentContext, { keys }), {
      supportedAlgValues,
    })

    if (!encryptionJwk || !supportedResponseEncryptionContentAlgorithms.some((enc) => encValues.includes(enc))) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description:
          "The wallet does not support any of the response encryption keys and algorithms in the 'client_metadata'.",
      })
    }

    return encryptionJwk
  }

  private getJarmOptions(nonce: string, encryptionJwk: Jwk) {
    return {
      encryption: { nonce, jwk: encryptionJwk },
      serverMetadata: {
        authorization_signing_alg_values_supported: [],
        authorization_encryption_alg_values_supported: [...supportedResponseEncryptionKeyAgreementAlgorithms],
        authorization_encryption_enc_values_supported: [...supportedResponseEncryptionContentAlgorithms],
      },
    }
  }

  private async submitAuthorizationResponse(
    openid4vpClient: Openid4vpClient,
    authorizationRequestPayload: Openid4vpAuthorizationRequest,
    response: {
      authorizationResponsePayload: Openid4vpAuthorizationResponse | Openid4vpAuthorizationErrorResponse
      jarm?: { responseJwt: string }
    }
  ) {
    // TODO: parse response in openi4vp library so we can have typed error
    // as well as typed response (with redirect_uri/presentation_during_issuance_session)
    const result = await openid4vpClient.submitOpenid4vpAuthorizationResponse({
      authorizationRequestPayload,
      authorizationResponsePayload: response.authorizationResponsePayload,
      jarm: response.jarm ? { responseJwt: response.jarm.responseJwt } : undefined,
    })

    const responseText = await result.response
      .clone()
      .text()
      .catch(() => null)

    const responseJson = (await result.response
      .clone()
      .json()
      .catch(() => null)) as null | Record<string, unknown>

    // [OpenID4VP 1.0] Section 8.2: the verifier can also return a redirect_uri in an error response
    const redirectUri = typeof responseJson?.redirect_uri === 'string' ? responseJson.redirect_uri : undefined

    if (!result.response.ok) {
      return {
        ok: false,
        serverResponse: {
          status: result.response.status,
          body: responseJson ?? responseText,
        },
        redirectUri,
      } as const
    }

    return {
      ok: true,
      serverResponse: {
        status: result.response.status,
        body: responseJson ?? {},
      },
      redirectUri,
      presentationDuringIssuanceSession: responseJson?.presentation_during_issuance_session as string | undefined,
    } as const
  }
}

// The DCQL formats this agent can present
const supportedDcqlFormats: string[] = [
  OpenId4VcCredentialFormatProfile.SdJwtDc,
  OpenId4VcCredentialFormatProfile.SdJwtW3cVc,
  OpenId4VcCredentialFormatProfile.MsoMdoc,
  OpenId4VcCredentialFormatProfile.JwtVcJson,
  OpenId4VcCredentialFormatProfile.LdpVc,
] satisfies DcqlQuery['credentials'][number]['format'][]

/**
 * [OpenID4VP 1.0] Section 8.5: `vp_formats_not_supported` when none of the requested formats are supported.
 * When some are, the request is handled as usual.
 */
function assertDcqlFormatsSupported(dcql: unknown) {
  const credentials = (dcql as { credentials?: unknown } | undefined)?.credentials
  if (!Array.isArray(credentials)) return

  const requestedFormats = credentials
    .map((credential) => (credential as { format?: unknown } | undefined)?.format)
    .filter((format): format is string => typeof format === 'string')

  if (requestedFormats.length > 0 && !requestedFormats.some((format) => supportedDcqlFormats.includes(format))) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.VpFormatsNotSupported,
      error_description: `None of the requested formats ${requestedFormats.join(', ')} are supported.`,
    })
  }
}
