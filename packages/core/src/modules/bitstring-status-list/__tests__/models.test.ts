import { ClassValidationError } from '../../../error'
import { JsonTransformer } from '../../../utils'
import { BitstringStatusList, BitstringStatusListEntry } from '../models'

const entryJson = {
  id: 'https://example.com/credentials/status/3#94567',
  type: 'BitstringStatusListEntry',
  statusPurpose: 'revocation',
  statusListIndex: '94567',
  statusListCredential: 'https://example.com/credentials/status/3',
}

describe('BitstringStatusListEntry', () => {
  test('parses an entry', () => {
    const entry = BitstringStatusListEntry.fromJson(entryJson)

    expect(entry).toBeInstanceOf(BitstringStatusListEntry)
    expect(JsonTransformer.toJSON(entry)).toEqual(entryJson)
  })

  test('parses an entry with statuses of more than one bit', () => {
    const json = {
      ...entryJson,
      statusPurpose: 'message',
      statusSize: 2,
      statusMessage: [
        { status: '0x0', message: 'pending_review' },
        { status: '0x1', message: 'accepted' },
        { status: '0x2', message: 'rejected' },
        { status: '0x3', message: 'undefined' },
      ],
      statusReference: ['https://example.org/status-dictionary/'],
    }

    expect(JsonTransformer.toJSON(BitstringStatusListEntry.fromJson(json))).toEqual(json)
  })

  test('creates an entry', () => {
    const entry = new BitstringStatusListEntry({
      statusPurpose: 'suspension',
      statusListIndex: '1',
      statusListCredential: 'https://example.com/credentials/status/4',
      statusSize: 1,
    })

    expect(JsonTransformer.toJSON(entry)).toEqual({
      type: 'BitstringStatusListEntry',
      statusPurpose: 'suspension',
      statusListIndex: '1',
      statusListCredential: 'https://example.com/credentials/status/4',
      statusSize: 1,
    })
  })

  test.each([
    ['the type is not BitstringStatusListEntry', { type: 'StatusList2021Entry' }],
    ['the id is the url of the status list', { id: entryJson.statusListCredential }],
    ['the statusListIndex is not a base 10 integer', { statusListIndex: '0x1' }],
    ['the statusListIndex is negative', { statusListIndex: '-1' }],
    ['the statusListIndex is a number', { statusListIndex: 94567 }],
    ['the statusListCredential is missing', { statusListCredential: undefined }],
    ['the statusPurpose is missing', { statusPurpose: undefined }],
    ['the statusSize is zero', { statusSize: 0 }],
    ['the statusSize is a string', { statusSize: '2' }],
    ['the statusSize is more than 1 without a statusMessage', { statusSize: 2 }],
    [
      'the statusMessage does not have a message for each status',
      { statusSize: 2, statusMessage: [{ status: '0x0' }, { status: '0x1' }] },
    ],
    [
      'a status in the statusMessage is not hexadecimal',
      { statusSize: 1, statusMessage: [{ status: '0' }, { status: '1' }] },
    ],
    ['the statusReference is not a url', { statusReference: 'not a url' }],
  ])('throws when %s', (_, change) => {
    expect(() => BitstringStatusListEntry.fromJson({ ...entryJson, ...change })).toThrow(ClassValidationError)
  })
})

describe('BitstringStatusList', () => {
  const statusListJson = {
    id: 'https://example.com/status/3#list',
    type: 'BitstringStatusList',
    statusPurpose: 'revocation',
    encodedList: 'uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA',
    ttl: 300000,
  }

  test('parses a status list with one or more status purposes', () => {
    const statusList = JsonTransformer.fromJSON(statusListJson, BitstringStatusList)
    expect(statusList.statusPurposes).toEqual(['revocation'])

    const multiPurposeStatusList = JsonTransformer.fromJSON(
      { ...statusListJson, statusPurpose: ['revocation', 'suspension'] },
      BitstringStatusList
    )
    expect(multiPurposeStatusList.statusPurposes).toEqual(['revocation', 'suspension'])
  })

  test.each([
    ['the type is not BitstringStatusList', { type: 'StatusList2021' }],
    ['the statusPurpose is an empty array', { statusPurpose: [] }],
    ['the statusPurpose is missing', { statusPurpose: undefined }],
    ['the encodedList is missing', { encodedList: undefined }],
    ['the ttl is negative', { ttl: -1 }],
  ])('throws when %s', (_, change) => {
    expect(() => JsonTransformer.fromJSON({ ...statusListJson, ...change }, BitstringStatusList)).toThrow(
      ClassValidationError
    )
  })
})
