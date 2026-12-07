import { plainToClassFromExist } from 'class-transformer'
import { IsString } from 'class-validator'

import { IsUri } from '../../../../utils/validators'

export interface W3cCredentialStatusOptions {
  id: string
  type: string
  [property: string]: unknown
}

/**
 * Represents a credential status. The properties of the status type, such as the `statusListIndex` of a
 * `BitstringStatusListEntry`, are kept next to `id` and `type`.
 *
 * @see https://www.w3.org/TR/vc-data-model/#status
 */
export class W3cCredentialStatus {
  public constructor(options: W3cCredentialStatusOptions) {
    if (options) {
      const { id, type, ...rest } = options

      plainToClassFromExist(this, rest)

      this.id = id
      this.type = type
    }
  }

  @IsUri()
  public id!: string

  @IsString()
  public type!: string;

  [property: string]: unknown
}
