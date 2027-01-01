import type { RecordTags, TagsBase } from '@credo-ts/core'
import { BaseRecord, createRecordEncodingSchema, utils, zIsoDate, zTypedObject } from '@credo-ts/core'
import { z } from 'zod'
import type { DidCommEncryptedMessage } from '../../../types'
import type { DidCommPickupInboxState } from './DidCommPickupInboxState'

export type CustomDidCommPickupInboxTags = TagsBase
export type DefaultDidCommPickupInboxTags = {
  connectionId: string
  messageId: string
  state: DidCommPickupInboxState
}

export type DidCommPickupInboxTags = RecordTags<DidCommPickupInboxRecord>

export interface DidCommPickupInboxRecordProps {
  id?: string
  createdAt?: Date
  tags?: CustomDidCommPickupInboxTags
  connectionId: string
  messageId: string
  message: DidCommEncryptedMessage
  receivedAt?: Date
  state: DidCommPickupInboxState
  attempts?: number
  lastError?: string
}

const didCommPickupInboxRecordEncodingSchema = createRecordEncodingSchema({
  connectionId: z.string().nullish(),
  messageId: z.string().nullish(),
  message: zTypedObject<DidCommEncryptedMessage>().nullish(),
  receivedAt: zIsoDate.nullish(),
  state: z.string().nullish(),
  attempts: z.number().nullish(),
  lastError: z.string().nullish(),
})

export class DidCommPickupInboxRecord extends BaseRecord<DefaultDidCommPickupInboxTags, CustomDidCommPickupInboxTags> {
  public static get encodingSchema(): z.ZodType {
    return didCommPickupInboxRecordEncodingSchema
  }

  public connectionId!: string

  public messageId!: string
  public message!: DidCommEncryptedMessage
  public receivedAt?: Date
  public state!: DidCommPickupInboxState
  public attempts!: number
  public lastError?: string

  public static readonly type = 'DidCommPickupInboxRecord'
  public readonly type = DidCommPickupInboxRecord.type

  public constructor(props: DidCommPickupInboxRecordProps) {
    super()

    if (props) {
      this.id = props.id ?? utils.uuid()
      this.createdAt = props.createdAt ?? new Date()
      this._tags = props.tags ?? {}
      this.connectionId = props.connectionId
      this.messageId = props.messageId
      this.message = props.message
      this.receivedAt = props.receivedAt
      this.state = props.state
      this.attempts = props.attempts ?? 0
      this.lastError = props.lastError
    }
  }

  public getTags() {
    return {
      ...this._tags,
      connectionId: this.connectionId,
      messageId: this.messageId,
      state: this.state,
    }
  }
}
