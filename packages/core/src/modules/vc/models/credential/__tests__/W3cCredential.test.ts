import { JsonTransformer } from '../../../../../utils'
import { W3cCredential } from '../W3cCredential'
import { W3cCredentialStatus } from '../W3cCredentialStatus'

const validCredential = {
  '@context': ['https://www.w3.org/2018/credentials/v1', 'https://www.w3.org/2018/credentials/examples/v1'],
  id: 'http://example.edu/credentials/1872',
  type: ['VerifiableCredential', 'AlumniCredential'],
  issuer: 'https://example.edu/issuers/14',
  issuanceDate: '2010-01-01T19:23:24Z',
  credentialSubject: {
    id: 'did:example:ebfeb1f712ebc6f1c276e12ec21',
    alumniOf: {
      id: 'did:example:c276e12ec21ebfeb1f712ebc6f1',
      name: [
        {
          value: 'Example University',
          lang: 'en',
        },
      ],
    },
  },
  credentialSchema: {
    id: 'https://example.org/examples/degree.json',
    type: 'JsonSchemaValidator2018',
  },
}

describe('W3cCredential', () => {
  test('throws an error when verifiable credential context is missing or not the first entry', () => {
    expect(() => JsonTransformer.fromJSON({ ...validCredential, '@context': [] }, W3cCredential)).toThrow(
      /context must be an array of strings or objects, where the first item is the verifiable credential context URL./
    )

    expect(() =>
      JsonTransformer.fromJSON(
        {
          ...validCredential,
          '@context': ['https://www.w3.org/2018/credentials/examples/v1', 'https://www.w3.org/2018/credentials/v1'],
        },
        W3cCredential
      )
    ).toThrow(
      /context must be an array of strings or objects, where the first item is the verifiable credential context URL./
    )

    expect(() =>
      JsonTransformer.fromJSON({ ...validCredential, '@context': { some: 'property' } }, W3cCredential)
    ).toThrow(
      /context must be an array of strings or objects, where the first item is the verifiable credential context URL./
    )
  })

  test('throws an error when id is present and it is not an uri', () => {
    expect(() =>
      JsonTransformer.fromJSON({ ...validCredential, id: 'f8c7d9c9-3f9f-4d1d-9c0d-5b3b5d7b8f5c' }, W3cCredential)
    ).toThrow(/id must be an URI/)

    expect(() => JsonTransformer.fromJSON({ ...validCredential, id: 10 }, W3cCredential)).toThrow(/id must be an URI/)
  })

  test('throws an error when type is not an array of string or does not include VerifiableCredential', () => {
    expect(() => JsonTransformer.fromJSON({ ...validCredential, type: [] }, W3cCredential)).toThrow(
      /type must be "VerifiableCredential" or an array of strings which includes "VerifiableCredential"/
    )

    expect(() => JsonTransformer.fromJSON({ ...validCredential, type: ['AnotherType'] }, W3cCredential)).toThrow(
      /type must be "VerifiableCredential" or an array of strings which includes "VerifiableCredential"/
    )

    expect(() => JsonTransformer.fromJSON({ ...validCredential, type: { some: 'prop' } }, W3cCredential)).toThrow(
      /type must be "VerifiableCredential" or an array of strings which includes "VerifiableCredential"/
    )
  })

  test('throws an error when issuer is not a valid uri or object with id', () => {
    expect(() =>
      JsonTransformer.fromJSON({ ...validCredential, issuer: 'f8c7d9c9-3f9f-4d1d-9c0d-5b3b5d7b8f5c' }, W3cCredential)
    ).toThrow(/issuer must be an URI or an object with an id property which is an URI/)

    expect(() =>
      JsonTransformer.fromJSON(
        { ...validCredential, issuer: { id: 'f8c7d9c9-3f9f-4d1d-9c0d-5b3b5d7b8f5c' } },
        W3cCredential
      )
    ).toThrow(/issuer must be an URI or an object with an id property which is an URI/)

    expect(() => JsonTransformer.fromJSON({ ...validCredential, issuer: 10 }, W3cCredential)).toThrow(
      /issuer must be an URI or an object with an id property which is an URI/
    )

    // Valid cases
    expect(() =>
      JsonTransformer.fromJSON({ ...validCredential, issuer: { id: 'urn:uri' } }, W3cCredential)
    ).not.toThrow()
    expect(() => JsonTransformer.fromJSON({ ...validCredential, issuer: 'uri:uri' }, W3cCredential)).not.toThrow()
  })

  test('throws an error when issuanceDate is not a valid date', () => {
    expect(() => JsonTransformer.fromJSON({ ...validCredential, issuanceDate: '2020' }, W3cCredential)).toThrow(
      /property issuanceDate has failed the following constraints: issuanceDate must be RFC 3339 date/
    )
  })

  test('throws an error when expirationDate is present and it is not a valid date', () => {
    expect(() => JsonTransformer.fromJSON({ ...validCredential, expirationDate: '2020' }, W3cCredential)).toThrow(
      /property expirationDate has failed the following constraints: expirationDate must be RFC 3339 date/
    )
  })

  test('throws an error when credentialSchema is present and it is not a valid credentialSchema object/array', () => {
    expect(() => JsonTransformer.fromJSON({ ...validCredential, credentialSchema: {} }, W3cCredential)).toThrow(
      /property credentialSchema\./
    )

    expect(() => JsonTransformer.fromJSON({ ...validCredential, credentialSchema: [{}] }, W3cCredential)).toThrow(
      /property credentialSchema\[0\]\./
    )

    expect(() =>
      JsonTransformer.fromJSON(
        { ...validCredential, credentialSchema: [{ id: 'some-random-value', type: 'valid' }] },
        W3cCredential
      )
    ).toThrow(/property credentialSchema\[0\]\.id has failed the following constraints/)

    expect(() =>
      JsonTransformer.fromJSON(
        { ...validCredential, credentialSchema: [validCredential.credentialSchema, validCredential.credentialSchema] },
        W3cCredential
      )
    ).not.toThrow()

    expect(() => JsonTransformer.fromJSON({ ...validCredential, credentialSchema: [] }, W3cCredential)).not.toThrow()
  })

  test('throws an error when credentialSubject is present and it is not a valid credentialSubject object/array', () => {
    expect(() => JsonTransformer.fromJSON({ ...validCredential, credentialSubject: [] }, W3cCredential)).toThrow()

    expect(() =>
      JsonTransformer.fromJSON(
        {
          ...validCredential,
          credentialSubject: [
            {
              id: 'some-random-value',
            },
          ],
        },
        W3cCredential
      )
    ).not.toThrow()

    expect(() =>
      JsonTransformer.fromJSON(
        {
          ...validCredential,
          credentialSubject: { id: 'urn:uri' },
        },
        W3cCredential
      )
    ).not.toThrow()

    expect(() =>
      JsonTransformer.fromJSON(
        {
          ...validCredential,
          credentialSubject: { id: 'urn:uri', claims: { some: 'value', someOther: { nested: 'value' } } },
        },
        W3cCredential
      )
    ).not.toThrow()

    expect(() =>
      JsonTransformer.fromJSON(
        [
          {
            ...validCredential,
            credentialSubject: { id: 'urn:uri', claims: { some: 'value1', someOther: { nested: 'value1' } } },
          },
        ],
        W3cCredential
      )
    ).not.toThrow()

    expect(() =>
      JsonTransformer.fromJSON(
        [
          {
            ...validCredential,
            credentialSubject: { id: 'urn:uri', claims: { some: 'value2', someOther: { nested: 'value2' } } },
          },
        ],
        W3cCredential
      )
    ).not.toThrow()

    expect(() =>
      JsonTransformer.fromJSON(
        {
          ...validCredential,
          credentialSubject: [
            {
              id: 'urn:uri',
            },
          ],
        },
        W3cCredential
      )
    ).not.toThrow()
  })

  it('should transform from JSON to a class instance and back', () => {
    const credential = JsonTransformer.fromJSON(validCredential, W3cCredential)
    expect(credential).toBeInstanceOf(W3cCredential)

    const transformedJson = JsonTransformer.toJSON(credential)
    expect(transformedJson).toEqual(validCredential)
  })

  describe('credentialStatus', () => {
    const revocationEntry = {
      id: 'https://example.com/credentials/status/3#94567',
      type: 'BitstringStatusListEntry',
      statusPurpose: 'revocation',
      statusListIndex: '94567',
      statusListCredential: 'https://example.com/credentials/status/3',
    }
    const messageEntry = {
      id: 'https://example.com/credentials/status/4#12',
      type: 'BitstringStatusListEntry',
      statusPurpose: 'message',
      statusListIndex: '12',
      statusListCredential: 'https://example.com/credentials/status/4',
      statusSize: 2,
      statusMessage: [
        { status: '0x0', message: 'pending_review' },
        { status: '0x1', message: 'accepted' },
        { status: '0x2', message: 'rejected' },
        { status: '0x3', message: 'undefined' },
      ],
    }

    test('keeps all properties of each entry, when parsed from JSON', () => {
      const json = { ...validCredential, credentialStatus: [revocationEntry, messageEntry] }
      const credential = JsonTransformer.fromJSON(json, W3cCredential)

      expect(credential.credentialStatus).toEqual([expect.any(W3cCredentialStatus), expect.any(W3cCredentialStatus)])
      expect(JsonTransformer.toJSON(credential)).toEqual(json)
    })

    test('keeps all properties of each entry, when created with the constructor', () => {
      const credential = new W3cCredential({
        type: ['VerifiableCredential'],
        issuer: 'https://example.edu/issuers/14',
        issuanceDate: '2010-01-01T19:23:24Z',
        credentialSubject: { id: 'did:example:ebfeb1f712ebc6f1c276e12ec21' },
        credentialStatus: revocationEntry,
      })

      expect(credential.credentialStatus).toBeInstanceOf(W3cCredentialStatus)
      expect(JsonTransformer.toJSON(credential).credentialStatus).toEqual(revocationEntry)

      const credentialWithEntries = new W3cCredential({
        type: ['VerifiableCredential'],
        issuer: 'https://example.edu/issuers/14',
        issuanceDate: '2010-01-01T19:23:24Z',
        credentialSubject: { id: 'did:example:ebfeb1f712ebc6f1c276e12ec21' },
        credentialStatus: [revocationEntry, new W3cCredentialStatus(messageEntry)],
      })

      expect(JsonTransformer.toJSON(credentialWithEntries).credentialStatus).toEqual([revocationEntry, messageEntry])
    })

    test('throws an error when an entry has no id or type', () => {
      expect(() =>
        JsonTransformer.fromJSON(
          { ...validCredential, credentialStatus: [revocationEntry, { ...messageEntry, type: undefined }] },
          W3cCredential
        )
      ).toThrow(/credentialStatus\[1\]\.type/)

      expect(() =>
        JsonTransformer.fromJSON(
          { ...validCredential, credentialStatus: { ...revocationEntry, id: undefined } },
          W3cCredential
        )
      ).toThrow(/credentialStatus\.id/)
    })
  })
})
