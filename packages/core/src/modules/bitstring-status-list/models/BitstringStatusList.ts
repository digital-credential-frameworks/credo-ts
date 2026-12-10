import { buildMessage, Equals, IsInt, IsOptional, IsString, Min, ValidateBy } from 'class-validator'
import { asArray } from '../../../utils/array'
import { IsUri, isStringArray } from '../../../utils/validators'

function IsStringOrNonEmptyStringArray(): PropertyDecorator {
  return ValidateBy({
    name: 'isStringOrNonEmptyStringArray',
    validator: {
      validate: (value) => typeof value === 'string' || (isStringArray(value) && value.length > 0),
      defaultMessage: buildMessage(() => '$property must be a string or a non-empty array of strings'),
    },
  })
}

/**
 * The `credentialSubject` of a `BitstringStatusListCredential`.
 *
 * @see https://www.w3.org/TR/vc-bitstring-status-list/#bitstringstatuslistcredential
 */
export class BitstringStatusList {
  public static readonly type = 'BitstringStatusList'

  @IsOptional()
  @IsUri()
  public id?: string

  @Equals(BitstringStatusList.type)
  public type!: string

  @IsStringOrNonEmptyStringArray()
  public statusPurpose!: string | string[]

  @IsString()
  public encodedList!: string

  /**
   * Milliseconds before a refresh of the status list should be attempted.
   */
  @IsOptional()
  @IsInt()
  @Min(0)
  public ttl?: number

  public get statusPurposes() {
    return asArray(this.statusPurpose)
  }
}
