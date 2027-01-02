import type {
  AgentContext,
  DifPexInputDescriptorToCredentials,
  DifPresentationExchangeSubmission,
  IAnonCredsW3cCredentialService,
  JsonValue,
  W3cJsonPresentation,
  W3cVerifiablePresentation,
  W3cVerifyPresentationResult,
} from '@credo-ts/core'
import {
  ANONCREDS_W3C_CREDENTIAL_CRYPTOSUITE,
  ClaimFormat,
  CredoError,
  DifPresentationExchangeService,
  deepEquality,
  JsonTransformer,
  Kms,
  TypedArrayEncoder,
  W3cCredentialService,
  W3cJsonLdVerifiablePresentation,
  W3cJwtVerifiablePresentation,
} from '@credo-ts/core'
import { DidCommAttachment, DidCommAttachmentData } from '../../../../decorators/attachment/DidCommAttachment'
import { DidCommProofFormatSpec } from '../../models'
import type { DidCommProofFormatService } from '../DidCommProofFormatService'
import type {
  DidCommFormatCreateRequestOptions,
  DidCommProofFormatAcceptProposalOptions,
  DidCommProofFormatAcceptRequestOptions,
  DidCommProofFormatAutoRespondPresentationOptions,
  DidCommProofFormatAutoRespondProposalOptions,
  DidCommProofFormatAutoRespondRequestOptions,
  DidCommProofFormatCreateProposalOptions,
  DidCommProofFormatCreateReturn,
  DidCommProofFormatGetCredentialsForRequestOptions,
  DidCommProofFormatProcessOptions,
  DidCommProofFormatProcessPresentationOptions,
  DidCommProofFormatSelectCredentialsForRequestOptions,
} from '../DidCommProofFormatServiceOptions'
import type {
  DidCommDifPresentationExchangeProofFormat,
  DifPresentationExchangePresentation,
  DifPresentationExchangeProposal,
  DifPresentationExchangeRequest,
} from './DidCommDifPresentationExchangeProofFormat'

const PRESENTATION_EXCHANGE_PRESENTATION_PROPOSAL = 'dif/presentation-exchange/definitions@v1.0'
const PRESENTATION_EXCHANGE_PRESENTATION_REQUEST = 'dif/presentation-exchange/definitions@v1.0'
const PRESENTATION_EXCHANGE_PRESENTATION = 'dif/presentation-exchange/submission@v1.0'

export interface DidCommDifPresentationExchangeProofFormatServiceOptions {
  /**
   * Presents and verifies AnonCreds credentials as W3C presentations. Without it, AnonCreds credentials are not
   * offered for a request, and a presentation of them is rejected. RFC 0771 presents them either way.
   */
  anonCreds?: IAnonCredsW3cCredentialService
}

export class DidCommDifPresentationExchangeProofFormatService
  implements DidCommProofFormatService<DidCommDifPresentationExchangeProofFormat>
{
  public readonly formatKey = 'presentationExchange' as const

  private readonly anonCreds?: IAnonCredsW3cCredentialService
  private readonly presentationExchangeService: DifPresentationExchangeService

  public constructor(options: DidCommDifPresentationExchangeProofFormatServiceOptions = {}) {
    this.anonCreds = options.anonCreds
    this.presentationExchangeService = new DifPresentationExchangeService({ anonCreds: options.anonCreds })
  }

  public supportsFormat(formatIdentifier: string): boolean {
    return [
      PRESENTATION_EXCHANGE_PRESENTATION_PROPOSAL,
      PRESENTATION_EXCHANGE_PRESENTATION_REQUEST,
      PRESENTATION_EXCHANGE_PRESENTATION,
    ].includes(formatIdentifier)
  }

  public async createProposal(
    agentContext: AgentContext,
    { proofFormats, attachmentId }: DidCommProofFormatCreateProposalOptions<DidCommDifPresentationExchangeProofFormat>
  ): Promise<DidCommProofFormatCreateReturn> {
    const pexFormat = proofFormats.presentationExchange
    if (!pexFormat) {
      throw new CredoError('Missing Presentation Exchange format in create proposal attachment format')
    }

    const { presentationDefinition } = pexFormat

    this.presentationExchangeService.validatePresentationDefinition(presentationDefinition)

    const format = new DidCommProofFormatSpec({ format: PRESENTATION_EXCHANGE_PRESENTATION_PROPOSAL, attachmentId })

    const attachment = this.getFormatData(presentationDefinition, format.attachmentId)

    return { format, attachment }
  }

  public async processProposal(
    agentContext: AgentContext,
    { attachment }: DidCommProofFormatProcessOptions
  ): Promise<void> {
    const proposal = attachment.getDataAsJson<DifPresentationExchangeProposal>()
    this.presentationExchangeService.validatePresentationDefinition(proposal)
  }

  public async acceptProposal(
    agentContext: AgentContext,
    {
      attachmentId,
      proposalAttachment,
      proofFormats,
    }: DidCommProofFormatAcceptProposalOptions<DidCommDifPresentationExchangeProofFormat>
  ): Promise<DidCommProofFormatCreateReturn> {
    const presentationExchangeFormat = proofFormats?.presentationExchange

    const format = new DidCommProofFormatSpec({
      format: PRESENTATION_EXCHANGE_PRESENTATION_REQUEST,
      attachmentId,
    })

    const presentationDefinition = proposalAttachment.getDataAsJson<DifPresentationExchangeProposal>()
    this.presentationExchangeService.validatePresentationDefinition(presentationDefinition)

    const kms = agentContext.resolve(Kms.KeyManagementApi)
    const attachment = this.getFormatData(
      {
        presentation_definition: presentationDefinition,
        options: {
          // NOTE: we always want to include a challenge to prevent replay attacks
          challenge:
            presentationExchangeFormat?.options?.challenge ??
            TypedArrayEncoder.toBase64Url(kms.randomBytes({ length: 32 })),
          domain: presentationExchangeFormat?.options?.domain,
        },
      } satisfies DifPresentationExchangeRequest,
      format.attachmentId
    )

    return { format, attachment }
  }

  public async createRequest(
    agentContext: AgentContext,
    { attachmentId, proofFormats }: DidCommFormatCreateRequestOptions<DidCommDifPresentationExchangeProofFormat>
  ): Promise<DidCommProofFormatCreateReturn> {
    const presentationExchangeFormat = proofFormats.presentationExchange
    if (!presentationExchangeFormat) {
      throw Error('Missing presentation exchange format in create request attachment format')
    }

    const { presentationDefinition, options } = presentationExchangeFormat

    this.presentationExchangeService.validatePresentationDefinition(presentationDefinition)

    const format = new DidCommProofFormatSpec({
      format: PRESENTATION_EXCHANGE_PRESENTATION_REQUEST,
      attachmentId,
    })

    const kms = agentContext.resolve(Kms.KeyManagementApi)
    const attachment = this.getFormatData(
      {
        presentation_definition: presentationDefinition,
        options: {
          // NOTE: we always want to include a challenge to prevent replay attacks
          challenge: options?.challenge ?? TypedArrayEncoder.toBase64Url(kms.randomBytes({ length: 32 })),
          domain: options?.domain,
        },
      } satisfies DifPresentationExchangeRequest,
      format.attachmentId
    )

    return { attachment, format }
  }

  public async processRequest(
    agentContext: AgentContext,
    { attachment }: DidCommProofFormatProcessOptions
  ): Promise<void> {
    const { presentation_definition: presentationDefinition } =
      attachment.getDataAsJson<DifPresentationExchangeRequest>()
    this.presentationExchangeService.validatePresentationDefinition(presentationDefinition)
  }

  public async acceptRequest(
    agentContext: AgentContext,
    {
      attachmentId,
      requestAttachment,
      proofFormats,
    }: DidCommProofFormatAcceptRequestOptions<DidCommDifPresentationExchangeProofFormat>
  ): Promise<DidCommProofFormatCreateReturn> {
    const format = new DidCommProofFormatSpec({
      format: PRESENTATION_EXCHANGE_PRESENTATION,
      attachmentId,
    })

    const { presentation_definition: presentationDefinition, options } =
      requestAttachment.getDataAsJson<DifPresentationExchangeRequest>()

    let credentials: DifPexInputDescriptorToCredentials
    if (proofFormats?.presentationExchange?.credentials) {
      credentials = proofFormats.presentationExchange.credentials
    } else {
      const credentialsForRequest = await this.presentationExchangeService.getCredentialsForRequest(
        agentContext,
        presentationDefinition
      )
      credentials = this.presentationExchangeService.selectCredentialsForRequest(credentialsForRequest)
    }

    const kms = agentContext.resolve(Kms.KeyManagementApi)
    const { verifiablePresentation } = await this.presentationExchangeService.createPresentation(agentContext, {
      presentationDefinition,
      credentialsForInputDescriptor: credentials,
      challenge: options?.challenge ?? TypedArrayEncoder.toBase64Url(kms.randomBytes({ length: 32 })),
      domain: options?.domain,
    })

    const attachment = this.getFormatData(verifiablePresentation.encoded, format.attachmentId)

    return { attachment, format }
  }

  private shouldVerifyWithAnonCredsW3cService(
    presentation: W3cVerifiablePresentation,
    presentationSubmission: DifPresentationExchangeSubmission
  ) {
    if (presentation.claimFormat !== ClaimFormat.LdpVp) return false
    const descriptorMap = presentationSubmission.descriptor_map

    const verifyWithAnonCredsW3c = descriptorMap.every((descriptor) => descriptor.format === ClaimFormat.DiVp)
    if (!verifyWithAnonCredsW3c) return false

    return presentation.anonCredsW3cCredentialCryptosuites.includes(ANONCREDS_W3C_CREDENTIAL_CRYPTOSUITE)
  }

  public async processPresentation(
    agentContext: AgentContext,
    { requestAttachment, attachment, proofRecord }: DidCommProofFormatProcessPresentationOptions
  ): Promise<boolean> {
    const w3cCredentialService = agentContext.dependencyManager.resolve(W3cCredentialService)

    const request = requestAttachment.getDataAsJson<DifPresentationExchangeRequest>()
    const presentation = attachment.getDataAsJson<DifPresentationExchangePresentation>()
    let parsedPresentation: W3cVerifiablePresentation
    let jsonPresentation: W3cJsonPresentation

    // TODO: we should probably move this transformation logic into the VC module, so it
    // can be reused in Credo when we need to go from encoded -> parsed
    if (typeof presentation === 'string' && presentation.includes('~')) {
      // NOTE: we need to define in the PEX RFC where to put the presentation_submission
      throw new CredoError('Received SD-JWT VC in PEX proof format. This is not supported yet.')
    }
    if (typeof presentation === 'string') {
      // If it's a string, we expect it to be a JWT VP
      parsedPresentation = W3cJwtVerifiablePresentation.fromSerializedJwt(presentation)
      jsonPresentation = parsedPresentation.presentation.toJSON()
    } else {
      // Otherwise we expect it to be a JSON-LD VP
      parsedPresentation = JsonTransformer.fromJSON(presentation, W3cJsonLdVerifiablePresentation)
      jsonPresentation = parsedPresentation.toJSON()
    }

    if (!jsonPresentation.presentation_submission) {
      agentContext.config.logger.error(
        'Received presentation in PEX proof format without presentation submission. This should not happen.'
      )
      return false
    }

    if (!request.options?.challenge) {
      agentContext.config.logger.error(
        'Received presentation in PEX proof format without challenge. This should not happen.'
      )
      return false
    }

    try {
      this.presentationExchangeService.validatePresentationDefinition(request.presentation_definition)
      this.presentationExchangeService.validatePresentationSubmission(jsonPresentation.presentation_submission)
      this.presentationExchangeService.validatePresentation(request.presentation_definition, parsedPresentation)

      let verificationResult: W3cVerifyPresentationResult

      // FIXME: for some reason it won't accept the input if it doesn't know
      // whether it's a JWT or JSON-LD VP even though the input is the same.
      // Not sure how to fix
      if (parsedPresentation.claimFormat === ClaimFormat.JwtVp) {
        verificationResult = await w3cCredentialService.verifyPresentation(agentContext, {
          presentation: parsedPresentation,
          challenge: request.options.challenge,
          domain: request.options.domain,
        })
      } else if (parsedPresentation.claimFormat === ClaimFormat.LdpVp) {
        if (
          !this.anonCreds &&
          parsedPresentation.anonCredsW3cCredentialCryptosuites.includes(ANONCREDS_W3C_CREDENTIAL_CRYPTOSUITE)
        ) {
          agentContext.config.logger.error(
            'Received an AnonCreds presentation in PEX proof format, but the format has no anonCreds option.'
          )
          return false
        }

        if (
          this.anonCreds &&
          this.shouldVerifyWithAnonCredsW3cService(parsedPresentation, jsonPresentation.presentation_submission)
        ) {
          const proofVerificationResult = await this.anonCreds.verifyPresentation(agentContext, {
            presentation: parsedPresentation as W3cJsonLdVerifiablePresentation,
            presentationDefinition: request.presentation_definition,
            presentationSubmission: jsonPresentation.presentation_submission,
            challenge: request.options.challenge,
          })

          verificationResult = {
            isValid: proofVerificationResult,
            validations: {},
            error: {
              name: 'AnonCredsW3cCredentialError',
              message: 'Verifying the anoncreds W3C credential proof failed. An unknown error occurred.',
            },
          }
        } else {
          verificationResult = await w3cCredentialService.verifyPresentation(agentContext, {
            presentation: parsedPresentation,
            challenge: request.options.challenge,
            domain: request.options.domain,
          })
        }
      } else {
        agentContext.config.logger.error(
          `Received presentation in PEX proof format with unsupported format ${
            // biome-ignore lint/suspicious/noExplicitAny: no explanation
            (parsedPresentation as any).claimFormat
          }.`
        )
        return false
      }

      if (!verificationResult.isValid) {
        agentContext.config.logger.error(
          `Received presentation in PEX proof format that could not be verified: ${verificationResult.error}`,
          { verificationResult }
        )
        return false
      }

      return true
    } catch (e) {
      agentContext.config.logger.error(`Failed to verify presentation in PEX proof format service: ${e.message}`, {
        cause: e,
      })
      return false
    }
  }

  public async getCredentialsForRequest(
    agentContext: AgentContext,
    { requestAttachment }: DidCommProofFormatGetCredentialsForRequestOptions<DidCommDifPresentationExchangeProofFormat>
  ) {
    const { presentation_definition: presentationDefinition } =
      requestAttachment.getDataAsJson<DifPresentationExchangeRequest>()

    this.presentationExchangeService.validatePresentationDefinition(presentationDefinition)

    const presentationSubmission = await this.presentationExchangeService.getCredentialsForRequest(
      agentContext,
      presentationDefinition
    )
    return presentationSubmission
  }

  public async selectCredentialsForRequest(
    agentContext: AgentContext,
    {
      requestAttachment,
    }: DidCommProofFormatSelectCredentialsForRequestOptions<DidCommDifPresentationExchangeProofFormat>
  ) {
    const { presentation_definition: presentationDefinition } =
      requestAttachment.getDataAsJson<DifPresentationExchangeRequest>()

    const credentialsForRequest = await this.presentationExchangeService.getCredentialsForRequest(
      agentContext,
      presentationDefinition
    )
    return { credentials: this.presentationExchangeService.selectCredentialsForRequest(credentialsForRequest) }
  }

  public async shouldAutoRespondToProposal(
    _agentContext: AgentContext,
    { requestAttachment, proposalAttachment }: DidCommProofFormatAutoRespondProposalOptions
  ): Promise<boolean> {
    const proposalData = proposalAttachment.getDataAsJson<DifPresentationExchangeProposal>()
    const requestData = requestAttachment.getDataAsJson<DifPresentationExchangeRequest>()

    return deepEquality(requestData.presentation_definition, proposalData)
  }

  public async shouldAutoRespondToRequest(
    _agentContext: AgentContext,
    { requestAttachment, proposalAttachment }: DidCommProofFormatAutoRespondRequestOptions
  ): Promise<boolean> {
    const proposalData = proposalAttachment.getDataAsJson<DifPresentationExchangeProposal>()
    const requestData = requestAttachment.getDataAsJson<DifPresentationExchangeRequest>()

    return deepEquality(requestData.presentation_definition, proposalData)
  }

  /**
   *
   * The presentation is already verified in processPresentation, so we can just return true here.
   * It's only an ack, so it's just that we received the presentation.
   *
   */
  public async shouldAutoRespondToPresentation(
    _agentContext: AgentContext,
    _options: DidCommProofFormatAutoRespondPresentationOptions
  ): Promise<boolean> {
    return true
  }

  private getFormatData(data: unknown, id: string): DidCommAttachment {
    const attachment = new DidCommAttachment({
      id,
      mimeType: 'application/json',
      data: new DidCommAttachmentData({
        json: data as JsonValue,
      }),
    })

    return attachment
  }
}
