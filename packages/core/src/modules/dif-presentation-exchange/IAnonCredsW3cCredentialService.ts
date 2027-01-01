import type { AgentContext } from '../../agent/context'
import type { W3cJsonLdVerifiablePresentation } from '../vc/linked-data-proofs/models/W3cJsonLdVerifiablePresentation'
import type { W3cPresentation } from '../vc/models'
import type { W3cCredentialRecord } from '../vc/repository'
import type { DifPresentationExchangeDefinition, DifPresentationExchangeSubmission } from './models'

export interface AnonCredsW3cCredentialCreatePresentation {
  selectedCredentialRecords: W3cCredentialRecord[]
  presentationDefinition: DifPresentationExchangeDefinition
  presentationSubmission: DifPresentationExchangeSubmission
  challenge: string
}

export interface AnonCredsW3cCredentialVerifyPresentation {
  presentation: W3cJsonLdVerifiablePresentation
  presentationDefinition: DifPresentationExchangeDefinition
  presentationSubmission: DifPresentationExchangeSubmission
  challenge: string
}

/**
 * Presents and verifies AnonCreds credentials as W3C presentations for DIF Presentation Exchange.
 * Pass an implementation as the `anonCreds` option to opt in.
 */
export interface IAnonCredsW3cCredentialService {
  createPresentation(
    agentContext: AgentContext,
    options: AnonCredsW3cCredentialCreatePresentation
  ): Promise<W3cPresentation>

  verifyPresentation(agentContext: AgentContext, options: AnonCredsW3cCredentialVerifyPresentation): Promise<boolean>
}
