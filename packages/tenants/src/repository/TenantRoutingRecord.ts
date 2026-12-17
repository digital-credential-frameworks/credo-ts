import type { RecordTags, TagsBase } from '@credo-ts/core'

import { BaseRecord, createRecordEncodingSchema, utils } from '@credo-ts/core'
import { z } from 'zod'

export type TenantRoutingRecordTags = RecordTags<TenantRoutingRecord>

type DefaultTenantRoutingRecordTags = {
  tenantId: string
  recipientKeyFingerprint?: string
  recipientDid?: string
}

export type TenantRoutingRecordProps = {
  id?: string
  createdAt?: Date
  tags?: TagsBase

  tenantId: string
} & (
  | { recipientKeyFingerprint: string; recipientDid?: undefined }
  | { recipientDid: string; recipientKeyFingerprint?: undefined }
)

const tenantRoutingRecordEncodingSchema = createRecordEncodingSchema({
  tenantId: z.string().nullish(),
  recipientKeyFingerprint: z.string().nullish(),
  recipientDid: z.string().nullish(),
})

export class TenantRoutingRecord extends BaseRecord<DefaultTenantRoutingRecordTags> {
  public static get encodingSchema(): z.ZodType {
    return tenantRoutingRecordEncodingSchema
  }

  public static readonly type = 'TenantRoutingRecord'
  public readonly type = TenantRoutingRecord.type

  public tenantId!: string

  /** A DIDComm v1 envelope names its recipient by key. Also set for the key of a did:key in a DIDComm v2 envelope. */
  public recipientKeyFingerprint?: string

  /** A DIDComm v2 envelope names its recipient by DID. A did:peer:4 is in its short form. */
  public recipientDid?: string

  public constructor(props: TenantRoutingRecordProps) {
    super()

    if (props) {
      this.id = props.id ?? utils.uuid()
      this.createdAt = props.createdAt ?? new Date()
      this._tags = props.tags ?? {}
      this.tenantId = props.tenantId
      this.recipientKeyFingerprint = props.recipientKeyFingerprint
      this.recipientDid = props.recipientDid
    }
  }

  public getTags() {
    return {
      ...this._tags,
      tenantId: this.tenantId,
      recipientKeyFingerprint: this.recipientKeyFingerprint,
      recipientDid: this.recipientDid,
    }
  }
}
