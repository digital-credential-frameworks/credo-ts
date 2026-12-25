import type { BaseEvent } from '@credo-ts/core'
import type { DidCommBasicMessageRecord } from './repository'

export enum DidCommBasicMessageEventTypes {
  DidCommBasicMessageStateChanged = 'DidCommBasicMessageStateChanged',
}

export interface DidCommBasicMessageStateChangedEvent extends BaseEvent {
  type: typeof DidCommBasicMessageEventTypes.DidCommBasicMessageStateChanged
  payload: {
    basicMessageRecord: DidCommBasicMessageRecord
  }
}
