import type { BaseEvent } from '@credo-ts/core'
import type { DidCommRouting } from '../../models'
import type { DidCommMediationState } from './models/DidCommMediationState'
import type { DidCommKeylistUpdate } from './protocol/v1/messages/DidCommKeylistUpdateMessage'
import type { KeylistUpdateResponseItem } from './protocol/v2/messages/DidCommKeylistUpdateResponseV2Message'
import type { DidCommMediationRecord } from './repository/DidCommMediationRecord'

export enum DidCommRoutingEventTypes {
  MediationStateChanged = 'DidCommMediationStateChanged',
  RecipientKeylistUpdated = 'DidCommRecipientKeylistUpdated',
  RecipientKeylistUpdatedV2 = 'DidCommRecipientKeylistUpdatedV2',
  RoutingCreatedEvent = 'DidCommRoutingCreatedEvent',
}

/**
 * Each event carries only what is new: the created routing keys, or a DID that now receives DIDComm v2 messages. A
 * multi-tenant agent maps them to the agent context.
 */
export interface DidCommRoutingCreatedEvent extends BaseEvent {
  type: typeof DidCommRoutingEventTypes.RoutingCreatedEvent
  payload:
    | { routing: DidCommRouting; recipientDid?: undefined }
    | {
        /** In the form of the stored DID record, so a did:peer:4 is in its long form. */
        recipientDid: string
        routing?: undefined
      }
}

export interface DidCommMediationStateChangedEvent extends BaseEvent {
  type: typeof DidCommRoutingEventTypes.MediationStateChanged
  payload: {
    mediationRecord: DidCommMediationRecord
    previousState: DidCommMediationState | null
  }
}

export interface DidCommKeylistUpdatedEvent extends BaseEvent {
  type: typeof DidCommRoutingEventTypes.RecipientKeylistUpdated
  payload: {
    mediationRecord: DidCommMediationRecord
    keylist: DidCommKeylistUpdate[]
    /**
     * Thread id of the keylist update this response belongs to. Undefined if the mediator did not thread the response.
     */
    threadId?: string
  }
}

export interface DidCommKeylistUpdatedV2Event extends BaseEvent {
  type: typeof DidCommRoutingEventTypes.RecipientKeylistUpdatedV2
  payload: {
    mediationRecord: DidCommMediationRecord
    updated: KeylistUpdateResponseItem[]
    threadId?: string
  }
}
