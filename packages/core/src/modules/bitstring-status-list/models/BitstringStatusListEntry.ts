import { plainToClassFromExist, Type } from 'class-transformer'
import {
  buildMessage,
  Equals,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Min,
  ValidateBy,
  ValidateIf,
  ValidateNested,
  type ValidationOptions,
} from 'class-validator'
import { JsonTransformer } from '../../../utils/JsonTransformer'
import { IsUri } from '../../../utils/validators'

export interface BitstringStatusMessageOptions {
  /**
   * The status value as a hexadecimal string prefixed with `0x`.
   */
  status: string

  /**
   * A message to help developers debug. It should not be shown to end users.
   */
  message?: string

  [property: string]: unknown
}

export class BitstringStatusMessage {
  public constructor(options: BitstringStatusMessageOptions) {
    if (options) {
      const { status, message, ...rest } = options

      plainToClassFromExist(this, rest)

      this.status = status
      if (message !== undefined) this.message = message
    }
  }

  @Matches(/^0x[0-9a-fA-F]+$/, { message: 'status must be a hexadecimal value prefixed with 0x' })
  public status!: string

  @IsOptional()
  @IsString()
  public message?: string;

  [property: string]: unknown
}

export interface BitstringStatusListEntryOptions {
  id?: string

  /**
   * For example `revocation` or `suspension`.
   */
  statusPurpose: string

  /**
   * The index of the status in the status list, as a base 10 string. Issuers should assign indexes randomly.
   */
  statusListIndex: string

  /**
   * The URL of the `BitstringStatusListCredential`.
   */
  statusListCredential: string

  /**
   * The size of a status in bits.
   *
   * @default 1
   */
  statusSize?: number

  /**
   * One message for each possible status value. Required when `statusSize` is greater than 1.
   */
  statusMessage?: BitstringStatusMessageOptions[]

  statusReference?: string | string[]
}

function IsNotStatusListCredential(validationOptions?: ValidationOptions): PropertyDecorator {
  return ValidateBy(
    {
      name: 'isNotStatusListCredential',
      validator: {
        validate: (value, args) =>
          value !== (args?.object as BitstringStatusListEntry | undefined)?.statusListCredential,
        defaultMessage: buildMessage(() => '$property must not be the URL of the status list', validationOptions),
      },
    },
    validationOptions
  )
}

function HasStatusMessageForEachStatus(validationOptions?: ValidationOptions): PropertyDecorator {
  return ValidateBy(
    {
      name: 'hasStatusMessageForEachStatus',
      validator: {
        validate: (value, args) =>
          Array.isArray(value) &&
          value.length === 2 ** ((args?.object as BitstringStatusListEntry | undefined)?.statusSize ?? 1),
        defaultMessage: buildMessage(
          () => '$property must be present when statusSize is greater than 1, with one message for each status value',
          validationOptions
        ),
      },
    },
    validationOptions
  )
}

/**
 * The `credentialStatus` entry of a credential whose status is in a Bitstring Status List.
 *
 * @see https://www.w3.org/TR/vc-bitstring-status-list/#bitstringstatuslistentry
 */
export class BitstringStatusListEntry {
  public static readonly type = 'BitstringStatusListEntry'

  public constructor(options: BitstringStatusListEntryOptions) {
    if (options) {
      if (options.id !== undefined) this.id = options.id
      this.type = BitstringStatusListEntry.type
      this.statusPurpose = options.statusPurpose
      this.statusListIndex = options.statusListIndex
      this.statusListCredential = options.statusListCredential
      if (options.statusSize !== undefined) this.statusSize = options.statusSize
      if (options.statusMessage !== undefined) {
        this.statusMessage = options.statusMessage.map((statusMessage) =>
          statusMessage instanceof BitstringStatusMessage ? statusMessage : new BitstringStatusMessage(statusMessage)
        )
      }
      if (options.statusReference !== undefined) this.statusReference = options.statusReference
    }
  }

  @IsOptional()
  @IsUri()
  @IsNotStatusListCredential()
  public id?: string

  @Equals(BitstringStatusListEntry.type)
  public type!: string

  @IsString()
  public statusPurpose!: string

  @Matches(/^[0-9]+$/, { message: 'statusListIndex must be an integer of 0 or more, as a base 10 string' })
  public statusListIndex!: string

  @IsUri()
  public statusListCredential!: string

  @IsOptional()
  @IsInt()
  @Min(1)
  public statusSize?: number

  @ValidateIf((entry: BitstringStatusListEntry) => entry.statusMessage !== undefined || (entry.statusSize ?? 1) > 1)
  @HasStatusMessageForEachStatus()
  @ValidateNested({ each: true })
  @Type(() => BitstringStatusMessage)
  public statusMessage?: BitstringStatusMessage[]

  @IsOptional()
  @IsUri({ each: true })
  public statusReference?: string | string[]

  public static fromJson(json: Record<string, unknown>) {
    return JsonTransformer.fromJSON(json, BitstringStatusListEntry)
  }
}
