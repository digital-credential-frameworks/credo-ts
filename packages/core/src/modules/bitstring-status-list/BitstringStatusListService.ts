import type { AgentContext } from '../../agent/context'
import { Jwt } from '../../crypto/jose/jwt/Jwt'
import { CredoError } from '../../error'
import { injectable } from '../../plugins'
import { asArray } from '../../utils/array'
import { JsonTransformer } from '../../utils/JsonTransformer'
import { isAllowedHttpUrl } from '../../utils/uri'
import { CREDENTIALS_CONTEXT_V1_URL, CREDENTIALS_CONTEXT_V2_URL } from '../vc/constants'
import { W3cV2DataIntegrityVerifiableCredential } from '../vc/data-integrity/W3cV2DataIntegrityVerifiableCredential'
import { W3cJwtVerifiableCredential } from '../vc/jwt-vc/W3cJwtVerifiableCredential'
import { W3cJsonLdVerifiableCredential } from '../vc/linked-data-proofs/models/W3cJsonLdVerifiableCredential'
import {
  decodeW3cV2VerifiableCredential,
  type W3cV2VerifiableCredential,
} from '../vc/models/credential/W3cV2VerifiableCredential'
import type { SingleValidationResult } from '../vc/models/W3cVerifyResult'
import { W3cCredentialService } from '../vc/W3cCredentialService'
import type {
  VerifyW3cCredentialStatusOptions,
  W3cCredentialStatusEntry,
  W3cCredentialStatusVerifier,
} from '../vc/W3cCredentialStatusVerifier'
import { W3cV2CredentialService } from '../vc/W3cV2CredentialService'
import type { W3cV2VerifyCredentialOptions } from '../vc/W3cV2CredentialServiceOptions'
import { BitstringStatusListError, type BitstringStatusListErrorReason } from './BitstringStatusListError'
import { BitstringStatusListModuleConfig } from './BitstringStatusListModuleConfig'
import { decodeBitstringStatusList, getBitstringStatus } from './bitstring'
import { BitstringStatusList } from './models/BitstringStatusList'
import { BitstringStatusListEntry } from './models/BitstringStatusListEntry'

const STATUS_LIST_CREDENTIAL_TYPE = 'BitstringStatusListCredential'

const STATUS_LIST_ACCEPT_HEADER =
  'application/vc, application/vc+jwt, application/vc+sd-jwt, application/vc+ld+json, application/ld+json, application/jwt, application/json;q=0.9'

type StatusListCredential = W3cJsonLdVerifiableCredential | W3cJwtVerifiableCredential | W3cV2VerifiableCredential

interface VerifiedStatusList {
  statusPurposes: string[]
  bitstring: Uint8Array
}

// A failed check of one entry wins over the others in this order
const reasonPriority: BitstringStatusListErrorReason[] = ['revoked', 'suspended', 'unverifiable']

function unverifiable(message: string, cause?: Error) {
  return new BitstringStatusListError(message, { reason: 'unverifiable', cause })
}

/**
 * Verifies `BitstringStatusListEntry` entries in the `credentialStatus` of a W3C credential.
 *
 * @see https://www.w3.org/TR/vc-bitstring-status-list/#validate-algorithm
 */
@injectable()
export class BitstringStatusListService implements W3cCredentialStatusVerifier {
  /**
   * The credential is valid when no entry with the `revocation` or `suspension` purpose has a status other than 0.
   * Entries with the `refresh` or `message` purpose don't change whether a credential is valid, so they are skipped.
   */
  public async verifyCredentialStatus(
    agentContext: AgentContext,
    options: VerifyW3cCredentialStatusOptions
  ): Promise<SingleValidationResult> {
    // Entries that reference the same status list share one fetch
    const statusLists = new Map<string, Promise<VerifiedStatusList>>()

    const results = await Promise.allSettled(
      asArray(options.credentialStatus).map((credentialStatus) =>
        this.verifyStatusEntry(agentContext, { ...options, credentialStatus, statusLists })
      )
    )

    const errors = results.flatMap((result) =>
      result.status === 'rejected'
        ? [
            result.reason instanceof BitstringStatusListError
              ? result.reason
              : unverifiable(`Unable to verify the credential status. ${result.reason?.message}`, result.reason),
          ]
        : []
    )
    if (errors.length === 0) return { isValid: true }

    errors.sort((a, b) => reasonPriority.indexOf(a.reason) - reasonPriority.indexOf(b.reason))
    return { isValid: false, error: errors[0] }
  }

  private async verifyStatusEntry(
    agentContext: AgentContext,
    options: Omit<VerifyW3cCredentialStatusOptions, 'credentialStatus'> & {
      credentialStatus: W3cCredentialStatusEntry
      statusLists: Map<string, Promise<VerifiedStatusList>>
    }
  ) {
    const { credentialStatus, statusLists } = options
    if (credentialStatus.type !== BitstringStatusListEntry.type) {
      throw unverifiable(
        `Credential status type '${credentialStatus.type}' is not supported. Only '${BitstringStatusListEntry.type}' is supported`
      )
    }

    let entry: BitstringStatusListEntry
    try {
      entry = BitstringStatusListEntry.fromJson(JsonTransformer.toJSON(credentialStatus))
    } catch (error) {
      throw unverifiable(`Invalid ${BitstringStatusListEntry.type} in the credentialStatus. ${error.message}`, error)
    }

    if (entry.statusPurpose === 'refresh' || entry.statusPurpose === 'message') return
    if (entry.statusPurpose !== 'revocation' && entry.statusPurpose !== 'suspension') {
      throw unverifiable(`Status purpose '${entry.statusPurpose}' is not supported`)
    }

    let statusList = statusLists.get(entry.statusListCredential)
    if (!statusList) {
      statusList = this.getVerifiedStatusList(agentContext, { ...options, url: entry.statusListCredential })
      statusLists.set(entry.statusListCredential, statusList)
    }
    const { statusPurposes, bitstring } = await statusList

    if (!statusPurposes.includes(entry.statusPurpose)) {
      throw unverifiable(
        `The status list credential '${entry.statusListCredential}' has status purpose '${statusPurposes.join(', ')}', not '${entry.statusPurpose}'`
      )
    }

    const statusSize = entry.statusSize ?? 1
    const numberOfEntries = Math.floor((bitstring.length * 8) / statusSize)
    const { minimumNumberOfEntries } = agentContext.resolve(BitstringStatusListModuleConfig)
    if (numberOfEntries < minimumNumberOfEntries) {
      throw unverifiable(
        `The status list credential '${entry.statusListCredential}' has ${numberOfEntries} entries, fewer than the minimum of ${minimumNumberOfEntries}`
      )
    }

    let status: number
    try {
      status = getBitstringStatus(bitstring, Number(entry.statusListIndex), statusSize)
    } catch (error) {
      throw unverifiable(
        `Unable to read the status at statusListIndex ${entry.statusListIndex}. ${error.message}`,
        error
      )
    }

    if (status === 0) return

    const statusMessage = entry.statusMessage?.find((message) => Number.parseInt(message.status, 16) === status)
    const statusDetails = statusSize > 1 ? ` (status 0x${status.toString(16)}: ${statusMessage?.message ?? ''})` : ''

    if (entry.statusPurpose === 'revocation') {
      throw new BitstringStatusListError(`The credential is revoked${statusDetails}`, { reason: 'revoked' })
    }
    throw new BitstringStatusListError(`The credential is suspended${statusDetails}`, { reason: 'suspended' })
  }

  private async getVerifiedStatusList(
    agentContext: AgentContext,
    options: Omit<VerifyW3cCredentialStatusOptions, 'credentialStatus'> & { url: string }
  ): Promise<VerifiedStatusList> {
    const { url, credentialIssuerId, trustedIssuers } = options

    const statusListCredential = this.parseStatusListCredential(
      url,
      await this.fetchStatusListCredential(agentContext, url)
    )
    const { issuerId, json } = this.getStatusListCredentialClaims(statusListCredential)

    // Checked before the proof, so a list from another issuer isn't verified and trust callbacks don't get it
    if (agentContext.resolve(BitstringStatusListModuleConfig).requireSameIssuer && issuerId !== credentialIssuerId) {
      throw unverifiable(
        `The status list credential '${url}' names '${issuerId}' as its issuer, not the credential issuer '${credentialIssuerId}'`
      )
    }

    // Trust callbacks are for the credential being verified, so the list of its issuer is checked against that issuer
    const result = await this.verifyStatusListCredential(
      agentContext,
      statusListCredential,
      issuerId === credentialIssuerId && !Array.isArray(trustedIssuers)
        ? [{ method: 'did', issuance: credentialIssuerId }]
        : trustedIssuers
    )

    if (!result.isValid) {
      const failedValidation = Object.values(result.validations).find((validation) => validation && !validation.isValid)
      throw unverifiable(
        `The status list credential '${url}' is not valid. ${result.error?.message ?? failedValidation?.error?.message ?? ''}`,
        result.error ?? failedValidation?.error
      )
    }

    if (!asArray(json.type as string | string[]).includes(STATUS_LIST_CREDENTIAL_TYPE)) {
      throw unverifiable(`The credential at '${url}' is not a ${STATUS_LIST_CREDENTIAL_TYPE}`)
    }

    if (Array.isArray(json.credentialSubject)) {
      throw unverifiable(`The status list credential '${url}' must have a single credentialSubject`)
    }

    try {
      const statusList = JsonTransformer.fromJSON(json.credentialSubject, BitstringStatusList)
      return {
        statusPurposes: statusList.statusPurposes,
        bitstring: decodeBitstringStatusList(statusList.encodedList),
      }
    } catch (error) {
      throw unverifiable(`Invalid credentialSubject in the status list credential '${url}'. ${error.message}`, error)
    }
  }

  private async verifyStatusListCredential(
    agentContext: AgentContext,
    credential: StatusListCredential,
    trustedIssuers: VerifyW3cCredentialStatusOptions['trustedIssuers']
  ) {
    // The status list credential has no status of its own, and checking one could loop
    const options = { verifyCredentialStatus: false, trustedIssuers }

    if (credential instanceof W3cJsonLdVerifiableCredential) {
      return agentContext.resolve(W3cCredentialService).verifyCredential(agentContext, { ...options, credential })
    }
    if (credential instanceof W3cJwtVerifiableCredential) {
      return agentContext.resolve(W3cCredentialService).verifyCredential(agentContext, { ...options, credential })
    }

    return agentContext
      .resolve(W3cV2CredentialService)
      .verifyCredential(agentContext, { ...options, credential } as W3cV2VerifyCredentialOptions)
  }

  private parseStatusListCredential(url: string, statusListCredential: string): StatusListCredential {
    try {
      const trimmed = statusListCredential.trim()

      if (trimmed.startsWith('{')) {
        const json = JSON.parse(trimmed)
        const [context] = asArray(json['@context'])

        if (context === CREDENTIALS_CONTEXT_V1_URL) return JsonTransformer.fromJSON(json, W3cJsonLdVerifiableCredential)
        if (context === CREDENTIALS_CONTEXT_V2_URL) return W3cV2DataIntegrityVerifiableCredential.fromObject(json)

        throw new CredoError(
          `The @context must start with '${CREDENTIALS_CONTEXT_V1_URL}' or '${CREDENTIALS_CONTEXT_V2_URL}'`
        )
      }

      // A VCDM 1.1 JWT carries the credential in its `vc` claim
      const [issuerSignedJwt] = trimmed.split('~')
      if (Jwt.fromSerializedJwt(issuerSignedJwt).payload.additionalClaims.vc !== undefined) {
        return W3cJwtVerifiableCredential.fromSerializedJwt(trimmed)
      }

      return decodeW3cV2VerifiableCredential(trimmed)
    } catch (error) {
      throw unverifiable(`Unable to parse the status list credential '${url}'. ${error.message}`, error)
    }
  }

  private getStatusListCredentialClaims(statusListCredential: StatusListCredential) {
    if (statusListCredential instanceof W3cJsonLdVerifiableCredential) {
      return { issuerId: statusListCredential.issuerId, json: JsonTransformer.toJSON(statusListCredential) }
    }

    if (statusListCredential instanceof W3cJwtVerifiableCredential) {
      return { issuerId: statusListCredential.issuerId, json: JsonTransformer.toJSON(statusListCredential.credential) }
    }

    return {
      issuerId: statusListCredential.resolvedCredential.issuerId,
      json: JsonTransformer.toJSON(statusListCredential.resolvedCredential),
    }
  }

  private async fetchStatusListCredential(agentContext: AgentContext, url: string): Promise<string> {
    const { customStatusListFetcher } = agentContext.resolve(BitstringStatusListModuleConfig)
    const defaultFetcher = () => this.defaultFetchStatusListCredential(agentContext, url)

    try {
      return customStatusListFetcher ? await customStatusListFetcher(url, { defaultFetcher }) : await defaultFetcher()
    } catch (error) {
      throw unverifiable(`Unable to fetch the status list credential '${url}'. ${error.message}`, error)
    }
  }

  private async defaultFetchStatusListCredential(agentContext: AgentContext, url: string): Promise<string> {
    if (!isAllowedHttpUrl(url, agentContext.config.allowInsecureHttpUrls)) {
      throw new CredoError('Only https urls are supported')
    }

    const response = await agentContext.config.fetch(url, {
      headers: { Accept: STATUS_LIST_ACCEPT_HEADER },
      redirect: 'error',
      maxResponseBytes: agentContext.resolve(BitstringStatusListModuleConfig).maxStatusListBytes,
    })

    // Some fetch implementations, such as React Native's, follow redirects even with `redirect: 'error'`
    const requestedUrl = new URL(url)
    requestedUrl.hash = ''
    if (response.redirected || (response.url && response.url !== requestedUrl.href)) {
      throw new CredoError(`Redirects are not followed, and the response came from '${response.url}'`)
    }

    if (!response.ok) {
      throw new CredoError(`Received a response with status ${response.status}`)
    }

    return await response.text()
  }
}
