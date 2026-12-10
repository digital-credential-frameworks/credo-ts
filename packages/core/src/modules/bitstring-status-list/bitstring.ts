import { gzip, Inflate } from 'pako'
import { CredoError } from '../../error'
import { TypedArrayEncoder } from '../../utils/TypedArrayEncoder'

// Multibase prefix of base64url without padding
const MULTIBASE_BASE64URL_PREFIX = 'u'

/**
 * The largest decoded status list, in bytes: 134,217,728 statuses of one bit.
 */
export const MAX_DECODED_BITSTRING_STATUS_LIST_BYTES = 16 * 1024 * 1024

/**
 * Encodes a bitstring as the `encodedList` of a `BitstringStatusList`: GZIP-compressed, then multibase base64url
 * without padding.
 *
 * @see https://www.w3.org/TR/vc-bitstring-status-list/#bitstring-generation-algorithm
 */
export function encodeBitstringStatusList(bitstring: Uint8Array): string {
  return `${MULTIBASE_BASE64URL_PREFIX}${TypedArrayEncoder.toBase64Url(gzip(bitstring))}`
}

/**
 * Decodes the `encodedList` of a `BitstringStatusList` into its bitstring.
 *
 * @see https://www.w3.org/TR/vc-bitstring-status-list/#bitstring-expansion-algorithm
 */
export function decodeBitstringStatusList(
  encodedList: string,
  { maxBytes = MAX_DECODED_BITSTRING_STATUS_LIST_BYTES }: { maxBytes?: number } = {}
): Uint8Array {
  if (!encodedList.startsWith(MULTIBASE_BASE64URL_PREFIX)) {
    throw new CredoError(
      `The encodedList must be multibase base64url encoded, which starts with '${MULTIBASE_BASE64URL_PREFIX}'`
    )
  }

  const compressed = TypedArrayEncoder.fromBase64Url(encodedList.slice(MULTIBASE_BASE64URL_PREFIX.length))

  const chunks: Uint8Array[] = []
  let length = 0
  const inflator = new Inflate()
  // Stops at the limit, so a small compressed list can't expand into a very large one
  inflator.onData = (chunk) => {
    length += chunk.length
    if (length > maxBytes) {
      throw new CredoError(`The decompressed encodedList is larger than ${maxBytes} bytes`)
    }
    chunks.push(chunk)
  }

  inflator.push(compressed, true)
  if (inflator.err) {
    throw new CredoError(`Unable to decompress the encodedList. ${inflator.msg}`)
  }

  return TypedArrayEncoder.concat(chunks)
}

function assertStatusPosition(bitstring: Uint8Array, index: number, statusSize: number) {
  if (!Number.isInteger(statusSize) || statusSize < 1) {
    throw new CredoError(`The statusSize must be an integer greater than zero, found ${statusSize}`)
  }

  const numberOfStatuses = Math.floor((bitstring.length * 8) / statusSize)
  if (!Number.isSafeInteger(index) || index < 0 || index >= numberOfStatuses) {
    throw new CredoError(`The index ${index} is out of range of the status list with ${numberOfStatuses} statuses`)
  }
}

/**
 * Reads the status at `index`, where each status is `statusSize` bits and index 0 is the left-most bit of the
 * bitstring. The first bit of a status is its most significant bit.
 */
export function getBitstringStatus(bitstring: Uint8Array, index: number, statusSize = 1): number {
  assertStatusPosition(bitstring, index, statusSize)

  let status = 0
  for (let bitIndex = index * statusSize; bitIndex < (index + 1) * statusSize; bitIndex++) {
    const bit = (bitstring[Math.floor(bitIndex / 8)] >> (7 - (bitIndex % 8))) & 1
    status = status * 2 + bit
  }

  return status
}

/**
 * Writes the status at `index`, the reverse of {@link getBitstringStatus}.
 */
export function setBitstringStatus(bitstring: Uint8Array, index: number, status: number, statusSize = 1) {
  assertStatusPosition(bitstring, index, statusSize)

  if (!Number.isSafeInteger(status) || status < 0 || status >= 2 ** statusSize) {
    throw new CredoError(`The status ${status} doesn't fit in ${statusSize} bits`)
  }

  let remaining = status
  for (let bitIndex = (index + 1) * statusSize - 1; bitIndex >= index * statusSize; bitIndex--) {
    const mask = 1 << (7 - (bitIndex % 8))
    const byteIndex = Math.floor(bitIndex / 8)
    bitstring[byteIndex] = remaining % 2 === 1 ? bitstring[byteIndex] | mask : bitstring[byteIndex] & ~mask
    remaining = Math.floor(remaining / 2)
  }
}
