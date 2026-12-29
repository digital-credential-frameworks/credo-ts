import { getAgentConfig, getAgentContext, mockDereferenceVerificationMethod } from '../../../../tests/helpers'
import { AgentContext } from '../../../agent/context'
import { Hasher } from '../../../crypto'
import { MultiBaseEncoder, TypedArrayEncoder } from '../../../utils'
import { DidKey, DidResolverService, DidsApi } from '../../dids'
import { KeyManagementApi, PublicJwk } from '../../kms'
import { defaultDocumentLoader } from '../../vc/jsonld/documentLoader'
import { JsonLdModuleConfig } from '../../vc/jsonld/JsonLdModuleConfig'
import { EddsaRdfc2022Cryptosuite } from '../cryptosuites/eddsa-rdfc-2022/EddsaRdfc2022Cryptosuite'
import { W3cDataIntegrityProcessingError, W3cDataIntegrityProcessingErrorCode } from '../W3cDataIntegrityError'
import type {
  W3cDataIntegrityCryptosuiteProofOptions,
  W3cDataIntegrityUnsecuredDocument,
} from '../W3cDataIntegrityProof'
import { RDFC_SPEC_VECTOR_CONTEXTS } from './fixtures/rdfcSpecVectorContexts'

const sha256Hex = (data: string) =>
  TypedArrayEncoder.toHex(Hasher.hash(TypedArrayEncoder.fromUtf8String(data), 'sha-256'))

async function expectProcessingError(
  promise: Promise<unknown>,
  errorCode: W3cDataIntegrityProcessingErrorCode,
  message: string
) {
  const error = await promise.then(
    () => undefined,
    (error: unknown) => error
  )
  expect(error).toBeInstanceOf(W3cDataIntegrityProcessingError)
  expect((error as W3cDataIntegrityProcessingError).issue.type).toBe(errorCode)
  expect((error as W3cDataIntegrityProcessingError).message).toContain(message)
}

// W3C VC DI EdDSA v1.0, Appendix B.1 Example 7 and B.2 Example 18: the key of both test vectors
const specFingerprint = 'z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2'
const specVerificationMethod = `did:key:${specFingerprint}#${specFingerprint}`
// secretKeyMultibase z3u2en7t5... without the 'z' multibase prefix and the 2-byte multicodec prefix [0x80, 0x26]
const specPrivateKeyBytes = TypedArrayEncoder.fromBase58('3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq').slice(2)

// A P-256 key, which eddsa-rdfc-2022 does not support
const p256Fingerprint = 'zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP'
const p256VerificationMethod = `did:key:${p256Fingerprint}#${p256Fingerprint}`

const specProofOptions: W3cDataIntegrityCryptosuiteProofOptions = {
  type: 'DataIntegrityProof',
  cryptosuite: 'eddsa-rdfc-2022',
  created: '2023-02-24T23:36:38Z',
  verificationMethod: specVerificationMethod,
  proofPurpose: 'assertionMethod',
}

// Appendix B.1 Example 8
const alumniCredential: W3cDataIntegrityUnsecuredDocument = {
  '@context': ['https://www.w3.org/ns/credentials/v2', 'https://www.w3.org/ns/credentials/examples/v2'],
  id: 'urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33',
  type: ['VerifiableCredential', 'AlumniCredential'],
  name: 'Alumni Credential',
  description: 'A minimum viable example of an Alumni Credential.',
  issuer: 'https://vc.example/issuers/5678',
  validFrom: '2023-01-01T00:00:00Z',
  credentialSubject: {
    id: 'did:example:abcdefgh',
    alumniOf: 'The School of Examples',
  },
}

// Appendix B.2 Example 19
const employmentAuthorizationCredential: W3cDataIntegrityUnsecuredDocument = {
  '@context': ['https://www.w3.org/ns/credentials/v2', 'https://w3id.org/citizenship/v4rc1'],
  type: ['VerifiableCredential', 'EmploymentAuthorizationDocumentCredential'],
  issuer: {
    id: 'did:key:zDnaegE6RR3atJtHKwTRTWHsJ3kNHqFwv7n9YjTgmU7TyfU76',
    image:
      'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIW2NgUPr/HwADaAIhG61j/AAAAABJRU5ErkJggg==',
  },
  credentialSubject: {
    type: ['Person', 'EmployablePerson'],
    givenName: 'JOHN',
    additionalName: 'JACOB',
    familyName: 'SMITH',
    image:
      'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIW2Ng+M/wHwAEAQH/7yMK/gAAAABJRU5ErkJggg==',
    gender: 'Male',
    residentSince: '2015-01-01',
    birthCountry: 'Bahamas',
    birthDate: '1999-07-17',
    employmentAuthorizationDocument: {
      type: 'EmploymentAuthorizationDocument',
      identifier: '83627465',
      lprCategory: 'C09',
      lprNumber: '999-999-999',
    },
  },
  name: 'Employment Authorization Document',
  description: 'Example Employment Authorization Document.',
  validFrom: '2019-12-03T00:00:00Z',
  validUntil: '2029-12-03T00:00:00Z',
}

const specVectors = [
  {
    name: 'Appendix B.1 Representation: eddsa-rdfc-2022',
    document: alumniCredential,
    // Example 9
    canonicalDocument: [
      '<did:example:abcdefgh> <https://www.w3.org/ns/credentials/examples#alumniOf> "The School of Examples" .',
      '<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .',
      '<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/ns/credentials/examples#AlumniCredential> .',
      '<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <https://schema.org/description> "A minimum viable example of an Alumni Credential." .',
      '<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <https://schema.org/name> "Alumni Credential" .',
      '<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <https://www.w3.org/2018/credentials#credentialSubject> <did:example:abcdefgh> .',
      '<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <https://www.w3.org/2018/credentials#issuer> <https://vc.example/issuers/5678> .',
      '<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <https://www.w3.org/2018/credentials#validFrom> "2023-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .',
    ],
    // Example 10
    documentHashHex: '517744132ae165a5349155bef0bb0cf2258fff99dfe1dbd914b938d775a36017',
    // Example 13
    proofConfigHashHex: 'bea7b7acfbad0126b135104024a5f1733e705108f42d59668b05c0c50004c6b0',
    // Example 15
    signatureHex:
      '4d8e53c2d5b3f2a7891753eb16ca993325bdb0d3cfc5be1093d0a18426f5ef85' +
      '78cadc0fd4b5f4dd0d1ce0aefd15ab120b7a894d0eb094ffda4e6553cd1ed50d',
    // Example 16
    proofValue: 'z2YwC8z3ap7yx1nZYCg4L3j3ApHsF8kgPdSb5xoS1VR7vPG3F561B52hYnQF9iseabecm3ijx4K1FBTQsCZahKZme',
  },
  {
    name: 'Appendix B.2 Enhanced Example for Representation: eddsa-rdfc-2022',
    document: employmentAuthorizationCredential,
    // Example 20
    canonicalDocument: [
      '<did:key:zDnaegE6RR3atJtHKwTRTWHsJ3kNHqFwv7n9YjTgmU7TyfU76> <https://schema.org/image> <data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIW2NgUPr/HwADaAIhG61j/AAAAABJRU5ErkJggg==> .',
      '_:c14n0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://w3id.org/citizenship#EmploymentAuthorizationDocumentCredential> .',
      '_:c14n0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .',
      '_:c14n0 <https://schema.org/description> "Example Employment Authorization Document." .',
      '_:c14n0 <https://schema.org/name> "Employment Authorization Document" .',
      '_:c14n0 <https://www.w3.org/2018/credentials#credentialSubject> _:c14n1 .',
      '_:c14n0 <https://www.w3.org/2018/credentials#issuer> <did:key:zDnaegE6RR3atJtHKwTRTWHsJ3kNHqFwv7n9YjTgmU7TyfU76> .',
      '_:c14n0 <https://www.w3.org/2018/credentials#validFrom> "2019-12-03T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .',
      '_:c14n0 <https://www.w3.org/2018/credentials#validUntil> "2029-12-03T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .',
      '_:c14n1 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://schema.org/Person> .',
      '_:c14n1 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://w3id.org/citizenship#EmployablePerson> .',
      '_:c14n1 <https://schema.org/additionalName> "JACOB" .',
      '_:c14n1 <https://schema.org/birthDate> "1999-07-17"^^<http://www.w3.org/2001/XMLSchema#dateTime> .',
      '_:c14n1 <https://schema.org/familyName> "SMITH" .',
      '_:c14n1 <https://schema.org/gender> "Male" .',
      '_:c14n1 <https://schema.org/givenName> "JOHN" .',
      '_:c14n1 <https://schema.org/image> <data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIW2Ng+M/wHwAEAQH/7yMK/gAAAABJRU5ErkJggg==> .',
      '_:c14n1 <https://w3id.org/citizenship#birthCountry> "Bahamas" .',
      '_:c14n1 <https://w3id.org/citizenship#employmentAuthorizationDocument> _:c14n2 .',
      '_:c14n1 <https://w3id.org/citizenship#residentSince> "2015-01-01"^^<http://www.w3.org/2001/XMLSchema#dateTime> .',
      '_:c14n2 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://w3id.org/citizenship#EmploymentAuthorizationDocument> .',
      '_:c14n2 <https://schema.org/identifier> "83627465" .',
      '_:c14n2 <https://w3id.org/citizenship#lprCategory> "C09" .',
      '_:c14n2 <https://w3id.org/citizenship#lprNumber> "999-999-999" .',
    ],
    // Example 21
    documentHashHex: '03f59e5b04ab575b1172cb684f22eede72f0e9033e0b5c67d0e2506768d6ce11',
    // Example 24
    proofConfigHashHex: 'bea7b7acfbad0126b135104024a5f1733e705108f42d59668b05c0c50004c6b0',
    // Example 26
    signatureHex:
      '20b1a944960b75ca69ba070af4820de6e6acae1afe827d8c566c0f7b932d1bd3' +
      'abde3222b3095088051439a8b4e7a5356c7ba6d246774f875ebb6ddee1577003',
    // Example 27
    proofValue: 'zeuuS9pi2ZR8Q41bFFJKS9weSWkwa7pRcxHTHzxjDEHtVSZp3D9Rm3JdzT82EQpmXMb9wvfFJLuDPeSXZaRX1q1c',
  },
]

// Appendix B.1 Example 12 and B.2 Example 23: the canonical proof configuration does not depend on the document
const specCanonicalProofConfig = [
  '_:c14n0 <http://purl.org/dc/terms/created> "2023-02-24T23:36:38Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .',
  '_:c14n0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://w3id.org/security#DataIntegrityProof> .',
  '_:c14n0 <https://w3id.org/security#cryptosuite> "eddsa-rdfc-2022"^^<https://w3id.org/security#cryptosuiteString> .',
  '_:c14n0 <https://w3id.org/security#proofPurpose> <https://w3id.org/security#assertionMethod> .',
  `_:c14n0 <https://w3id.org/security#verificationMethod> <${specVerificationMethod}> .`,
]

// Terms that index values, for data that JSON-LD keeps but RDF does not have
const indexContext = {
  id: '@id',
  role: '@index',
  name: 'https://schema.org/name',
  knows: 'https://schema.org/knows',
  job: 'https://schema.org/jobTitle',
  json: { '@id': 'https://example.org/json', '@type': '@json' },
  member: { '@id': 'https://schema.org/member', '@container': '@index' },
  memberByJob: { '@id': 'https://schema.org/member', '@container': '@index', '@index': 'job' },
}

const toNQuads = (lines: string[]) => `${lines.join('\n')}\n`

describe('EddsaRdfc2022Cryptosuite', () => {
  let agentContext: AgentContext
  let cryptosuite: EddsaRdfc2022Cryptosuite
  let keyManagementApi: KeyManagementApi

  beforeAll(async () => {
    const resolveDidDocument = async (didUrl: string) => DidKey.fromDid(didUrl.split('#')[0]).didDocument
    const didsApi = {
      getCreatedDids: vi.fn().mockResolvedValue([]),
      resolveDidDocument: vi.fn(resolveDidDocument),
      dereferenceVerificationMethod: mockDereferenceVerificationMethod(resolveDidDocument),
    }

    agentContext = getAgentContext({
      agentConfig: getAgentConfig('EddsaRdfc2022CryptosuiteTest'),
      registerInstances: [
        [DidsApi, didsApi],
        [DidResolverService, {}],
        [
          JsonLdModuleConfig,
          new JsonLdModuleConfig({
            documentLoader: (agentContext) =>
              defaultDocumentLoader(agentContext, {
                ...RDFC_SPEC_VECTOR_CONTEXTS,
                'https://only-in-the-configured-loader.example/v1': {
                  '@context': { TenantCredential: 'https://only-in-the-configured-loader.example#TenantCredential' },
                },
              }),
          }),
        ],
      ],
    })
    keyManagementApi = agentContext.dependencyManager.resolve(KeyManagementApi)

    // The key of the test vectors, under the KMS key ID that createProof uses for a did:key without a DID record
    const specPublicJwk = PublicJwk.fromFingerprint(specFingerprint)
    await keyManagementApi.importKey({
      privateJwk: {
        kty: 'OKP',
        crv: 'Ed25519',
        x: (specPublicJwk.toJson() as { x: string }).x,
        d: TypedArrayEncoder.toBase64Url(specPrivateKeyBytes),
        kid: specPublicJwk.legacyKeyId,
      },
    })

    cryptosuite = new EddsaRdfc2022Cryptosuite(agentContext)
  })

  describe.each(specVectors)('$name', (vector) => {
    // Spec: section 3.2.3 step 2 converts the document to RDF and canonicalizes it with RDFC-1.0.
    it('transformation() produces the canonical credential', async () => {
      const canonicalDocument = await cryptosuite.transformation(vector.document, specProofOptions)

      expect(canonicalDocument).toBe(toNQuads(vector.canonicalDocument))
      expect(sha256Hex(canonicalDocument)).toBe(vector.documentHashHex)
    })

    // Spec: section 3.2.5 steps 4 and 5 canonicalize the proof options with the @context of the document.
    it('proofConfiguration() produces the canonical proof options', async () => {
      const canonicalProofConfig = await cryptosuite.proofConfiguration(vector.document, specProofOptions)

      expect(canonicalProofConfig).toBe(toNQuads(specCanonicalProofConfig))
      expect(sha256Hex(canonicalProofConfig)).toBe(vector.proofConfigHashHex)
    })

    // Spec: section 3.2.4 concatenates the proof configuration hash and the document hash, in that order.
    it('hashing() combines the hashes, proof configuration first', async () => {
      const hashData = cryptosuite.hashing(
        toNQuads(vector.canonicalDocument),
        toNQuads(specCanonicalProofConfig),
        PublicJwk.fromFingerprint(specFingerprint)
      )

      expect(TypedArrayEncoder.toHex(hashData)).toBe(vector.proofConfigHashHex + vector.documentHashHex)
    })

    // Ed25519 is deterministic, so the key of the test vector must produce the same signature and proof value.
    it('createProof() produces the proof of the signed credential', async () => {
      const proof = await cryptosuite.createProof(vector.document, specProofOptions)

      expect(proof).toEqual({ ...specProofOptions, proofValue: vector.proofValue })
      expect(TypedArrayEncoder.toHex(MultiBaseEncoder.decode(proof.proofValue).data)).toBe(vector.signatureHex)
    })

    it('verifyProof() verifies the signed credential', async () => {
      const result = await cryptosuite.verifyProof({
        unsecuredDocument: vector.document,
        proof: { ...specProofOptions, proofValue: vector.proofValue },
      })

      expect(result).toEqual({ verified: true, verifiedDocument: vector.document })
    })
  })

  describe('3.2.1 Create Proof and 3.2.2 Verify Proof (eddsa-rdfc-2022)', () => {
    const document = alumniCredential

    // Spec: section 3.2.1 step 1 clones the options; unlike the JCS cryptosuites, @context is only added to the proof
    // configuration.
    it('does not add @context to the proof and does not mutate the options', async () => {
      const options = { ...specProofOptions }
      const proof = await cryptosuite.createProof(document, options)

      expect(proof).not.toHaveProperty('@context')
      expect(options).toEqual(specProofOptions)
    })

    it('verifies a proof over a document whose members are in another order', async () => {
      const proof = await cryptosuite.createProof(document, specProofOptions)
      const reordered = Object.fromEntries(Object.entries(document).reverse())

      await expect(cryptosuite.verifyProof({ unsecuredDocument: reordered, proof })).resolves.toMatchObject({
        verified: true,
      })
    })

    it.each([
      ['a changed claim', { credentialSubject: { id: 'did:example:abcdefgh', alumniOf: 'Another School' } }],
      ['an added claim', { validUntil: '2030-01-01T00:00:00Z' }],
      ['a changed issuer', { issuer: 'https://vc.example/issuers/1234' }],
      [
        'a @context that maps the claims to other IRIs',
        { '@context': ['https://www.w3.org/ns/credentials/v2', { '@vocab': 'https://other.example/vocab#' }] },
      ],
    ])('does not verify a document with %s', async (_, change) => {
      const proof = await cryptosuite.createProof(document, specProofOptions)

      await expect(cryptosuite.verifyProof({ unsecuredDocument: { ...document, ...change }, proof })).resolves.toEqual({
        verified: false,
        verifiedDocument: null,
      })
    })

    it.each([
      ['created', { created: '2023-02-24T23:36:39Z' }],
      ['proofPurpose', { proofPurpose: 'authentication' }],
    ])('does not verify a proof with a changed %s', async (_, change) => {
      const proof = await cryptosuite.createProof(document, specProofOptions)

      await expect(
        cryptosuite.verifyProof({ unsecuredDocument: document, proof: { ...proof, ...change } })
      ).resolves.toEqual({ verified: false, verifiedDocument: null })
    })

    it('does not verify a proof with a changed signature', async () => {
      const proof = await cryptosuite.createProof(document, specProofOptions)
      const signature = MultiBaseEncoder.decode(proof.proofValue).data
      signature[0] ^= 1

      await expect(
        cryptosuite.verifyProof({
          unsecuredDocument: document,
          proof: { ...proof, proofValue: MultiBaseEncoder.encode(signature, 'base58btc') },
        })
      ).resolves.toEqual({ verified: false, verifiedDocument: null })
    })

    it('does not verify a signature that is not 64 bytes', async () => {
      await expect(
        cryptosuite.verifyProof({
          unsecuredDocument: document,
          proof: { ...specProofOptions, proofValue: MultiBaseEncoder.encode(new Uint8Array(63), 'base58btc') },
        })
      ).resolves.toEqual({ verified: false, verifiedDocument: null })
    })

    it('throws PROOF_GENERATION_ERROR when signing with a key that is not Ed25519', async () => {
      await expectProcessingError(
        cryptosuite.createProof(document, { ...specProofOptions, verificationMethod: p256VerificationMethod }),
        W3cDataIntegrityProcessingErrorCode.ProofGenerationError,
        "The 'eddsa-rdfc-2022' cryptosuite only supports Ed25519 keys, found EC key with crv 'P-256'"
      )
    })

    it('throws PROOF_VERIFICATION_ERROR when verifying with a key that is not Ed25519', async () => {
      await expectProcessingError(
        cryptosuite.verifyProof({
          unsecuredDocument: document,
          proof: {
            ...specProofOptions,
            verificationMethod: p256VerificationMethod,
            proofValue: MultiBaseEncoder.encode(new Uint8Array(64), 'base58btc'),
          },
        }),
        W3cDataIntegrityProcessingErrorCode.ProofVerificationError,
        "The 'eddsa-rdfc-2022' cryptosuite only supports Ed25519 keys"
      )
    })

    it('throws PROOF_VERIFICATION_ERROR when verifying a proof of another cryptosuite', async () => {
      await expectProcessingError(
        cryptosuite.verifyProof({
          unsecuredDocument: document,
          proof: { ...specProofOptions, cryptosuite: 'eddsa-jcs-2022', proofValue: 'z1' },
        }),
        W3cDataIntegrityProcessingErrorCode.ProofVerificationError,
        "cryptosuite must be 'eddsa-rdfc-2022'"
      )
    })
  })

  // An index is not converted to RDF, so a proof can not cover it.
  describe('@index', () => {
    const document = { '@context': ['https://www.w3.org/ns/credentials/v2', indexContext], id: 'urn:a' }

    it('createProof() rejects a document with an @index', async () => {
      await expect(
        cryptosuite.createProof({ ...document, member: { admin: { id: 'urn:b', name: 'Bob' } } }, specProofOptions)
      ).rejects.toMatchObject({
        issue: {
          type: W3cDataIntegrityProcessingErrorCode.ProofTransformationError,
          detail: expect.stringContaining("@index 'admin'"),
        },
      })
    })

    it('verifyProof() rejects an index that was added after signing', async () => {
      const signed = { ...document, member: [{ id: 'urn:b', name: 'Bob' }] }
      const injected = { ...document, member: { admin: { id: 'urn:b', name: 'Bob' } } }
      const proof = await cryptosuite.createProof(signed, specProofOptions)

      await expect(cryptosuite.verifyProof({ unsecuredDocument: signed, proof })).resolves.toMatchObject({
        verified: true,
      })
      await expect(cryptosuite.verifyProof({ unsecuredDocument: injected, proof })).rejects.toMatchObject({
        issue: {
          type: W3cDataIntegrityProcessingErrorCode.ProofTransformationError,
          detail: expect.stringContaining("@index 'admin'"),
        },
      })
    })

    it('signs and verifies a property-based index, whose keys are converted to RDF', async () => {
      const signed = { ...document, memberByJob: { chef: { id: 'urn:b', name: 'Bob' } } }
      const changed = { ...document, memberByJob: { admin: { id: 'urn:b', name: 'Bob' } } }
      const proof = await cryptosuite.createProof(signed, specProofOptions)

      await expect(cryptosuite.verifyProof({ unsecuredDocument: signed, proof })).resolves.toMatchObject({
        verified: true,
      })
      await expect(cryptosuite.verifyProof({ unsecuredDocument: changed, proof })).resolves.toMatchObject({
        verified: false,
      })
    })
  })

  describe('3.2.3 Transformation (eddsa-rdfc-2022)', () => {
    it.each([
      ['type', { type: 'Ed25519Signature2020' }],
      ['cryptosuite', { cryptosuite: 'eddsa-jcs-2022' }],
    ])('throws PROOF_TRANSFORMATION_ERROR for another proof %s', async (_, change) => {
      await expectProcessingError(
        cryptosuite.transformation(alumniCredential, {
          ...specProofOptions,
          ...change,
        } as W3cDataIntegrityCryptosuiteProofOptions),
        W3cDataIntegrityProcessingErrorCode.ProofTransformationError,
        "Proof type must be 'DataIntegrityProof' AND cryptosuite must be 'eddsa-rdfc-2022'"
      )
    })

    // VC Data Integrity v1.0 section 2.4.3 (Securing Data Losslessly): data that the JSON-LD processor would drop must be an error.
    // The error names what would be dropped, so the context that has to define it can be found.
    it.each([
      [
        'an undefined term',
        { '@context': { name: 'https://schema.org/name' }, name: 'Name', undefinedTerm: 'value' },
        "property 'undefinedTerm'",
      ],
      [
        'an undefined type',
        { '@context': ['https://www.w3.org/ns/credentials/v2'], type: ['VerifiableCredential', 'UndefinedType'] },
        "type 'UndefinedType'",
      ],
      ['a document without @context', { name: 'Name' }, "property 'name'"],
      [
        'a relative IRI',
        { '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'relative/iri' },
        "id 'relative/iri'",
      ],
      ['an @index', { '@context': indexContext, id: 'urn:a', name: 'Name', '@index': 'admin' }, "@index 'admin'"],
      ['an alias of @index', { '@context': indexContext, id: 'urn:a', name: 'Name', role: 'admin' }, "@index 'admin'"],
      [
        'an @index in a nested object',
        { '@context': indexContext, id: 'urn:a', knows: { id: 'urn:b', name: 'Bob', '@index': 'admin' } },
        "@index 'admin'",
      ],
      [
        'an index map',
        { '@context': indexContext, id: 'urn:a', member: { admin: { id: 'urn:b', name: 'Bob' } } },
        "@index 'admin'",
      ],
    ])('throws PROOF_TRANSFORMATION_ERROR instead of dropping data for %s', async (_, unsecuredDocument, detail) => {
      const error = await cryptosuite.transformation(unsecuredDocument, specProofOptions).then(
        () => undefined,
        (error: unknown) => error
      )

      expect(error).toBeInstanceOf(W3cDataIntegrityProcessingError)
      expect((error as W3cDataIntegrityProcessingError).issue).toMatchObject({
        type: W3cDataIntegrityProcessingErrorCode.ProofTransformationError,
        title: 'RDF Dataset Canonicalization (RDFC-1.0) of the document failed',
        detail: expect.stringContaining(detail),
      })
    })

    it('accepts @index as a key in a JSON literal, which the RDF includes', async () => {
      const canonicalDocument = await cryptosuite.transformation(
        { '@context': indexContext, id: 'urn:a', json: { '@index': 'admin' } },
        specProofOptions
      )

      expect(canonicalDocument).toContain('@index')
      expect(canonicalDocument).toContain('admin')
    })

    // RDFC-1.0 escapes control characters in literals that URDNA2015, its draft, left as they were.
    it('escapes control characters in literals as RDFC-1.0 requires', async () => {
      const canonicalDocument = await cryptosuite.transformation(
        {
          '@context': { name: 'https://schema.org/name' },
          '@id': 'urn:example:escaping',
          name: 'tab\tform feed\fbell\u0007',
        },
        specProofOptions
      )

      expect(canonicalDocument).toBe(
        '<urn:example:escaping> <https://schema.org/name> "tab\\tform feed\\fbell\\u0007" .\n'
      )
    })

    // A tenant's agent context has a child container, and the JSON-LD module is registered in the parent.
    it('uses the document loader of the JSON-LD module in a child container', async () => {
      const tenantContext = new AgentContext({
        contextCorrelationId: 'tenant',
        dependencyManager: agentContext.dependencyManager.createChild(),
      })

      const canonicalDocument = await new EddsaRdfc2022Cryptosuite(tenantContext).transformation(
        {
          '@context': ['https://www.w3.org/ns/credentials/v2', 'https://only-in-the-configured-loader.example/v1'],
          type: 'TenantCredential',
        },
        specProofOptions
      )

      expect(canonicalDocument).toContain('<https://only-in-the-configured-loader.example#TenantCredential>')
    })

    it('throws PROOF_TRANSFORMATION_ERROR for a poisoned dataset instead of spending unbounded work on it', async () => {
      // Blank nodes that are all linked to each other can only be told apart by trying every order of them.
      const ids = Array.from({ length: 10 }, (_, index) => `_:n${index}`)
      const poisonedDocument = {
        '@context': { knows: { '@id': 'https://example.org/knows', '@type': '@id' } },
        '@graph': ids.map((id) => ({ '@id': id, knows: ids.filter((other) => other !== id) })),
      }

      await expect(cryptosuite.transformation(poisonedDocument, specProofOptions)).rejects.toMatchObject({
        issue: {
          type: W3cDataIntegrityProcessingErrorCode.ProofTransformationError,
          detail: expect.stringContaining('Maximum deep iterations exceeded'),
        },
      })
    })

    it('throws PROOF_TRANSFORMATION_ERROR when a context cannot be loaded', async () => {
      await expectProcessingError(
        cryptosuite.transformation(
          { '@context': ['https://www.w3.org/ns/credentials/v2', 'http://insecure.example/context'], name: 'Name' },
          specProofOptions
        ),
        W3cDataIntegrityProcessingErrorCode.ProofTransformationError,
        'RDF Dataset Canonicalization (RDFC-1.0) of the document failed'
      )
    })
  })

  describe('3.2.5 Proof Configuration (eddsa-rdfc-2022)', () => {
    it.each([
      ['type', { type: 'Ed25519Signature2020' }],
      ['cryptosuite', { cryptosuite: 'eddsa-jcs-2022' }],
    ])('throws PROOF_GENERATION_ERROR for another proof %s', async (_, change) => {
      await expectProcessingError(
        cryptosuite.proofConfiguration(alumniCredential, {
          ...specProofOptions,
          ...change,
        } as W3cDataIntegrityCryptosuiteProofOptions),
        W3cDataIntegrityProcessingErrorCode.ProofGenerationError,
        "Proof type must be 'DataIntegrityProof' AND cryptosuite must be 'eddsa-rdfc-2022'"
      )
    })

    it.each(['2023-02-24', '2023-02-24T23:36:38', '2023-02-30T00:00:00Z'])(
      'throws PROOF_GENERATION_ERROR for created %s',
      async (created) => {
        await expectProcessingError(
          cryptosuite.proofConfiguration(alumniCredential, { ...specProofOptions, created }),
          W3cDataIntegrityProcessingErrorCode.ProofGenerationError,
          'Proof created must be a valid dateTimeStamp'
        )
      }
    )

    // Spec: section 3.2.5 step 4 sets the @context of the proof configuration to the @context of the document.
    it('uses the @context of the document instead of a @context of the proof options', async () => {
      const canonicalProofConfig = await cryptosuite.proofConfiguration(alumniCredential, {
        ...specProofOptions,
        '@context': 'https://w3id.org/security/data-integrity/v2',
      })

      expect(canonicalProofConfig).toBe(toNQuads(specCanonicalProofConfig))
    })

    it('throws PROOF_GENERATION_ERROR when the document has no @context to define the proof terms', async () => {
      await expectProcessingError(
        cryptosuite.proofConfiguration({ id: 'urn:example:no-context' }, specProofOptions),
        W3cDataIntegrityProcessingErrorCode.ProofGenerationError,
        'RDF Dataset Canonicalization (RDFC-1.0) of the document failed'
      )
    })
  })

  describe('3.2.6 Proof Serialization and 3.2.7 Proof Verification (eddsa-rdfc-2022)', () => {
    const hashData = TypedArrayEncoder.fromHex(specVectors[0].proofConfigHashHex + specVectors[0].documentHashHex)

    it('signs the hash data with Ed25519', async () => {
      const publicJwk = PublicJwk.fromFingerprint(specFingerprint)
      publicJwk.keyId = publicJwk.legacyKeyId

      const proofBytes = await cryptosuite.proofSerialization(hashData, specProofOptions, publicJwk)
      expect(TypedArrayEncoder.toHex(proofBytes)).toBe(specVectors[0].signatureHex)
    })

    it('verifies the signature over the hash data', async () => {
      const publicJwk = PublicJwk.fromFingerprint(specFingerprint)
      const proofBytes = TypedArrayEncoder.fromHex(specVectors[0].signatureHex)

      await expect(cryptosuite.proofVerification(hashData, proofBytes, specProofOptions, publicJwk)).resolves.toBe(true)
      await expect(
        cryptosuite.proofVerification(hashData.slice().fill(0, 0, 1), proofBytes, specProofOptions, publicJwk)
      ).resolves.toBe(false)
    })
  })
})
