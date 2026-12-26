import { CredoError, W3cJsonLdCredentialSigningNotSupportedError } from '@credo-ts/core'
import { getOutboundDidCommMessageContext } from '../../../../../getDidCommOutboundMessageContext'
import type { DidCommMessageHandler } from '../../../../../handlers'
import type { DidCommInboundMessageContext } from '../../../../../models'
import { DidCommCredentialProblemReportReason } from '../../../models/DidCommCredentialProblemReportReason'
import type { DidCommCredentialExchangeRecord } from '../../../repository'
import type { DidCommCredentialV2Protocol } from '../DidCommCredentialV2Protocol'
import { DidCommCredentialV2ProblemReportError } from '../errors/DidCommCredentialV2ProblemReportError'
import { DidCommRequestCredentialV2Message } from '../messages/DidCommRequestCredentialV2Message'

export class DidCommRequestCredentialV2Handler implements DidCommMessageHandler {
  private credentialProtocol: DidCommCredentialV2Protocol

  public supportedMessages = [DidCommRequestCredentialV2Message]

  public constructor(credentialProtocol: DidCommCredentialV2Protocol) {
    this.credentialProtocol = credentialProtocol
  }

  public async handle(messageContext: DidCommInboundMessageContext<DidCommRequestCredentialV2Message>) {
    const credentialExchangeRecord = await this.credentialProtocol.processRequest(messageContext)

    const shouldAutoRespond = await this.credentialProtocol.shouldAutoRespondToRequest(messageContext.agentContext, {
      credentialExchangeRecord,
      requestMessage: messageContext.message,
    })

    if (shouldAutoRespond) {
      return await this.acceptRequest(credentialExchangeRecord, messageContext)
    }
  }

  private async acceptRequest(
    credentialExchangeRecord: DidCommCredentialExchangeRecord,
    messageContext: DidCommInboundMessageContext<DidCommRequestCredentialV2Message>
  ) {
    messageContext.agentContext.config.logger.debug('Automatically sending credential with autoAccept')

    const offerMessage = await this.credentialProtocol.findOfferMessage(
      messageContext.agentContext,
      credentialExchangeRecord.id
    )
    if (!offerMessage) {
      throw new CredoError(`Could not find offer message for credential record with id ${credentialExchangeRecord.id}`)
    }

    const { message } = await this.credentialProtocol
      .acceptRequest(messageContext.agentContext, { credentialExchangeRecord })
      .catch((error) => {
        // The issuer can't negotiate from `request-received`, so instead of an error the dispatcher only logs (which
        // would leave the exchange stalled) the holder gets an `issuance-abandoned` problem report. The signing error
        // is only logged, and the holder gets a generic description, so the issuer's signing setup isn't disclosed.
        if (error instanceof W3cJsonLdCredentialSigningNotSupportedError) {
          messageContext.agentContext.config.logger.warn(
            `Abandoning issuance for credential exchange ${credentialExchangeRecord.id}, as the requested JSON-LD credential can't be signed.`,
            { threadId: credentialExchangeRecord.threadId, reason: error.reason, error }
          )
          throw new DidCommCredentialV2ProblemReportError('The issuer is unable to issue the requested credential', {
            problemCode: DidCommCredentialProblemReportReason.IssuanceAbandoned,
          })
        }
        throw error
      })

    return getOutboundDidCommMessageContext(messageContext.agentContext, {
      connectionRecord: messageContext.connection,
      message,
      associatedRecord: credentialExchangeRecord,
      lastReceivedMessage: messageContext.message,
      lastSentMessage: offerMessage,
    })
  }
}
