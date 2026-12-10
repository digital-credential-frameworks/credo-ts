import { TypedArrayEncoder } from '../../../utils'
import {
  decodeBitstringStatusList,
  encodeBitstringStatusList,
  getBitstringStatus,
  setBitstringStatus,
} from '../bitstring'

// The encodedList of the examples in the Bitstring Status List specification: 131,072 statuses that are all 0
const specificationEncodedList = 'uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA'

describe('bitstring', () => {
  describe('encodeBitstringStatusList and decodeBitstringStatusList', () => {
    test('decodes the encodedList of the specification', () => {
      const bitstring = decodeBitstringStatusList(specificationEncodedList)

      expect(bitstring).toHaveLength(16384)
      expect(bitstring.every((byte) => byte === 0)).toBe(true)
    })

    test('encodes as multibase base64url without padding, and decodes the same bitstring', () => {
      const bitstring = new Uint8Array(16384)
      setBitstringStatus(bitstring, 0, 1)
      setBitstringStatus(bitstring, 94567, 1)
      setBitstringStatus(bitstring, 131071, 1)

      const encodedList = encodeBitstringStatusList(bitstring)

      expect(encodedList).toMatch(/^u[A-Za-z0-9_-]+$/)
      expect(decodeBitstringStatusList(encodedList)).toEqual(bitstring)
    })

    test('throws when the encodedList is not multibase base64url', () => {
      const base64Url = specificationEncodedList.slice(1)

      expect(() => decodeBitstringStatusList(base64Url)).toThrow(
        "The encodedList must be multibase base64url encoded, which starts with 'u'"
      )
      expect(() => decodeBitstringStatusList(`z${base64Url}`)).toThrow("which starts with 'u'")
    })

    test('throws when the encodedList is not GZIP-compressed', () => {
      const encodedList = `u${TypedArrayEncoder.toBase64Url(new Uint8Array(16384))}`

      expect(() => decodeBitstringStatusList(encodedList)).toThrow('Unable to decompress the encodedList')
    })

    test('throws when the decompressed encodedList is larger than the limit', () => {
      // A list of 64 MiB that compresses to a few kilobytes
      const encodedList = encodeBitstringStatusList(new Uint8Array(64 * 1024 * 1024))

      expect(encodedList.length).toBeLessThan(100_000)
      expect(() => decodeBitstringStatusList(encodedList)).toThrow(
        'The decompressed encodedList is larger than 16777216 bytes'
      )
      expect(() => decodeBitstringStatusList(specificationEncodedList, { maxBytes: 1024 })).toThrow(
        'The decompressed encodedList is larger than 1024 bytes'
      )
    })
  })

  describe('getBitstringStatus and setBitstringStatus', () => {
    test('index 0 is the left-most bit of the bitstring', () => {
      const bitstring = new Uint8Array(2)

      setBitstringStatus(bitstring, 0, 1)
      expect(bitstring).toEqual(new Uint8Array([0b10000000, 0]))

      setBitstringStatus(bitstring, 7, 1)
      setBitstringStatus(bitstring, 9, 1)
      expect(bitstring).toEqual(new Uint8Array([0b10000001, 0b01000000]))

      expect([0, 1, 7, 8, 9].map((index) => getBitstringStatus(bitstring, index))).toEqual([1, 0, 1, 0, 1])

      setBitstringStatus(bitstring, 0, 0)
      expect(bitstring).toEqual(new Uint8Array([0b00000001, 0b01000000]))
    })

    test('reads and writes statuses of more than one bit, most significant bit first', () => {
      const bitstring = new Uint8Array(2)

      setBitstringStatus(bitstring, 1, 0b10, 2)
      expect(bitstring).toEqual(new Uint8Array([0b00100000, 0]))

      // A status of 3 bits that spans two bytes
      setBitstringStatus(bitstring, 2, 0b101, 3)
      expect(bitstring).toEqual(new Uint8Array([0b00100010, 0b10000000]))

      expect(getBitstringStatus(bitstring, 1, 2)).toBe(0b10)
      expect(getBitstringStatus(bitstring, 2, 3)).toBe(0b101)
      expect(getBitstringStatus(bitstring, 0, 2)).toBe(0)

      setBitstringStatus(bitstring, 2, 0b010, 3)
      expect(getBitstringStatus(bitstring, 2, 3)).toBe(0b010)
      expect(bitstring).toEqual(new Uint8Array([0b00100001, 0]))
    })

    test('throws when the index is out of range', () => {
      const bitstring = new Uint8Array(2)

      expect(getBitstringStatus(bitstring, 15)).toBe(0)
      expect(() => getBitstringStatus(bitstring, 16)).toThrow(
        'The index 16 is out of range of the status list with 16 statuses'
      )
      expect(() => getBitstringStatus(bitstring, -1)).toThrow('out of range')
      expect(() => getBitstringStatus(bitstring, 1.5)).toThrow('out of range')
      expect(() => getBitstringStatus(bitstring, Number('123456789012345678901234567890'))).toThrow('out of range')

      // 16 bits hold 5 statuses of 3 bits
      expect(getBitstringStatus(bitstring, 4, 3)).toBe(0)
      expect(() => getBitstringStatus(bitstring, 5, 3)).toThrow('out of range of the status list with 5 statuses')
      expect(() => setBitstringStatus(bitstring, 16, 1)).toThrow('out of range')
    })

    test('throws when the status size is not an integer greater than zero', () => {
      const bitstring = new Uint8Array(2)

      expect(() => getBitstringStatus(bitstring, 0, 0)).toThrow(
        'The statusSize must be an integer greater than zero, found 0'
      )
      expect(() => getBitstringStatus(bitstring, 0, 1.5)).toThrow('The statusSize must be an integer')
    })

    test('throws when the status does not fit in the status size', () => {
      const bitstring = new Uint8Array(2)

      expect(() => setBitstringStatus(bitstring, 0, 2)).toThrow("The status 2 doesn't fit in 1 bits")
      expect(() => setBitstringStatus(bitstring, 0, 4, 2)).toThrow("The status 4 doesn't fit in 2 bits")
      expect(() => setBitstringStatus(bitstring, 0, -1)).toThrow("The status -1 doesn't fit")
      expect(bitstring).toEqual(new Uint8Array(2))
    })
  })
})
