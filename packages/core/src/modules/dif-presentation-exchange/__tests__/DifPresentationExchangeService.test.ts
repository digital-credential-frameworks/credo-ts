import { Subject } from 'rxjs'

import { InMemoryStorageService } from '../../../../../../tests/InMemoryStorageService'
import { InMemoryWalletModule } from '../../../../../../tests/InMemoryWalletModule'
import { agentDependencies, getAgentContext } from '../../../../tests'
import type { AgentContext } from '../../../agent'
import { Agent } from '../../../agent/Agent'
import { InjectionSymbols } from '../../../constants'
import { JsonEncoder, JsonTransformer } from '../../../utils'
import {
  DidDocumentBuilder,
  DidKey,
  getEd25519VerificationKey2020,
  getMultikey,
  VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2018,
  VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2020,
  VerificationMethod,
} from '../../dids'
import { Ed25519PublicJwk, KeyManagementApi, PublicJwk } from '../../kms'
import { SdJwtVcRecord, SdJwtVcRepository } from '../../sd-jwt-vc'
import {
  ClaimFormat,
  defaultDocumentLoader,
  JsonLdModuleConfig,
  SignatureSuiteRegistry,
  W3cCredential,
  W3cCredentialRecord,
  W3cCredentialRepository,
  W3cCredentialService,
  W3cCredentialSubject,
  W3cIssuer,
  W3cJsonLdVerifiableCredential,
  W3cJsonLdVerifiablePresentation,
  W3cJwtVerifiablePresentation,
  w3cDate,
} from '../../vc'
import { Ed25519Signature2018, Ed25519Signature2020 } from '../../vc/linked-data-proofs/signature-suites'
import { DifPresentationExchangeError } from '../DifPresentationExchangeError'
import { DifPresentationExchangeService } from '../DifPresentationExchangeService'
import type { IAnonCredsW3cCredentialService } from '../IAnonCredsW3cCredentialService'
import type { DifPresentationExchangeDefinitionV2 } from '../models'

const agentContext = getAgentContext({
  registerInstances: [
    [InjectionSymbols.StorageService, new InMemoryStorageService()],
    [InjectionSymbols.AgentDependencies, agentDependencies],
    [InjectionSymbols.Stop$, new Subject<boolean>()],
    [SignatureSuiteRegistry, new SignatureSuiteRegistry()],
    [JsonLdModuleConfig, new JsonLdModuleConfig({ documentLoader: defaultDocumentLoader })],
  ],
})

const _kms = agentContext.resolve(KeyManagementApi)

const sdJwtVcRecord = new SdJwtVcRecord({
  credentialInstances: [
    {
      compactSdJwtVc:
        'eyJ4NWMiOlsiTUlJQ2REQ0NBaHVnQXdJQkFnSUJBakFLQmdncWhrak9QUVFEQWpDQmlERUxNQWtHQTFVRUJoTUNSRVV4RHpBTkJnTlZCQWNNQmtKbGNteHBiakVkTUJzR0ExVUVDZ3dVUW5WdVpHVnpaSEoxWTJ0bGNtVnBJRWR0WWtneEVUQVBCZ05WQkFzTUNGUWdRMU1nU1VSRk1UWXdOQVlEVlFRRERDMVRVRkpKVGtRZ1JuVnVhMlVnUlZWRVNTQlhZV3hzWlhRZ1VISnZkRzkwZVhCbElFbHpjM1ZwYm1jZ1EwRXdIaGNOTWpRd05UTXhNRGd4TXpFM1doY05NalV3TnpBMU1EZ3hNekUzV2pCc01Rc3dDUVlEVlFRR0V3SkVSVEVkTUJzR0ExVUVDZ3dVUW5WdVpHVnpaSEoxWTJ0bGNtVnBJRWR0WWtneENqQUlCZ05WQkFzTUFVa3hNakF3QmdOVkJBTU1LVk5RVWtsT1JDQkdkVzVyWlNCRlZVUkpJRmRoYkd4bGRDQlFjbTkwYjNSNWNHVWdTWE56ZFdWeU1Ga3dFd1lIS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRU9GQnE0WU1LZzR3NWZUaWZzeXR3QnVKZi83RTdWaFJQWGlObTUyUzNxMUVUSWdCZFh5REsza1Z4R3hnZUhQaXZMUDN1dU12UzZpREVjN3FNeG12ZHVLT0JrRENCalRBZEJnTlZIUTRFRmdRVWlQaENrTEVyRFhQTFcyL0owV1ZlZ2h5dyttSXdEQVlEVlIwVEFRSC9CQUl3QURBT0JnTlZIUThCQWY4RUJBTUNCNEF3TFFZRFZSMFJCQ1l3SklJaVpHVnRieTV3YVdRdGFYTnpkV1Z5TG1KMWJtUmxjMlJ5ZFdOclpYSmxhUzVrWlRBZkJnTlZIU01FR0RBV2dCVFVWaGpBaVRqb0RsaUVHTWwyWXIrcnU4V1F2akFLQmdncWhrak9QUVFEQWdOSEFEQkVBaUFiZjVUemtjUXpoZldvSW95aTFWTjdkOEk5QnNGS20xTVdsdVJwaDJieUdRSWdLWWtkck5mMnhYUGpWU2JqVy9VLzVTNXZBRUM1WHhjT2FudXNPQnJvQmJVPSIsIk1JSUNlVENDQWlDZ0F3SUJBZ0lVQjVFOVFWWnRtVVljRHRDaktCL0gzVlF2NzJnd0NnWUlLb1pJemowRUF3SXdnWWd4Q3pBSkJnTlZCQVlUQWtSRk1ROHdEUVlEVlFRSERBWkNaWEpzYVc0eEhUQWJCZ05WQkFvTUZFSjFibVJsYzJSeWRXTnJaWEpsYVNCSGJXSklNUkV3RHdZRFZRUUxEQWhVSUVOVElFbEVSVEUyTURRR0ExVUVBd3d0VTFCU1NVNUVJRVoxYm10bElFVlZSRWtnVjJGc2JHVjBJRkJ5YjNSdmRIbHdaU0JKYzNOMWFXNW5JRU5CTUI0WERUSTBNRFV6TVRBMk5EZ3dPVm9YRFRNME1EVXlPVEEyTkRnd09Wb3dnWWd4Q3pBSkJnTlZCQVlUQWtSRk1ROHdEUVlEVlFRSERBWkNaWEpzYVc0eEhUQWJCZ05WQkFvTUZFSjFibVJsYzJSeWRXTnJaWEpsYVNCSGJXSklNUkV3RHdZRFZRUUxEQWhVSUVOVElFbEVSVEUyTURRR0ExVUVBd3d0VTFCU1NVNUVJRVoxYm10bElFVlZSRWtnVjJGc2JHVjBJRkJ5YjNSdmRIbHdaU0JKYzNOMWFXNW5JRU5CTUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFWUd6ZHdGRG5jNytLbjVpYkF2Q09NOGtlNzdWUXhxZk1jd1pMOElhSUErV0NST2NDZm1ZL2dpSDkycU1ydTVwL2t5T2l2RTBSQy9JYmRNT052RG9VeWFObU1HUXdIUVlEVlIwT0JCWUVGTlJXR01DSk9PZ09XSVFZeVhaaXY2dTd4WkMrTUI4R0ExVWRJd1FZTUJhQUZOUldHTUNKT09nT1dJUVl5WFppdjZ1N3haQytNQklHQTFVZEV3RUIvd1FJTUFZQkFmOENBUUF3RGdZRFZSMFBBUUgvQkFRREFnR0dNQW9HQ0NxR1NNNDlCQU1DQTBjQU1FUUNJR0VtN3drWktIdC9hdGI0TWRGblhXNnlybndNVVQydTEzNmdkdGwxMFk2aEFpQnVURnF2Vll0aDFyYnh6Q1AweFdaSG1RSzlrVnl4bjhHUGZYMjdFSXp6c3c9PSJdLCJraWQiOiJNSUdVTUlHT3BJR0xNSUdJTVFzd0NRWURWUVFHRXdKRVJURVBNQTBHQTFVRUJ3d0dRbVZ5YkdsdU1SMHdHd1lEVlFRS0RCUkNkVzVrWlhOa2NuVmphMlZ5WldrZ1IyMWlTREVSTUE4R0ExVUVDd3dJVkNCRFV5QkpSRVV4TmpBMEJnTlZCQU1NTFZOUVVrbE9SQ0JHZFc1clpTQkZWVVJKSUZkaGJHeGxkQ0JRY205MGIzUjVjR1VnU1hOemRXbHVaeUJEUVFJQkFnPT0iLCJ0eXAiOiJ2YytzZC1qd3QiLCJhbGciOiJFUzI1NiJ9.eyJwbGFjZV9vZl9iaXJ0aCI6eyJfc2QiOlsiVS01ZlVXLU5EM1laajZTcUdyQXV4NXJWYWZOalhqZ2hvMmRUUmpQX3hOTSJdfSwiX3NkIjpbIjlFaUpQNEw2NDI0bEtTVGs5NHpIOWhaWVc5UjNuS1R3V0V5TVBJN2dvWHciLCJHVlhRWEtFMmpWR1d0VEF6T1d5ck85TTZySW1qYkZJWGFnRkMyWElMbGhJIiwiUUV2bHpNd0ozZS1tOEtpWEk5bGx2bnVQblh5UHRXN2VCSF9GcXFVTnk3WSIsImljWkpTRkFqLVg3T29Sam5vRFRReXFwU1dNQUVuaTcydWZDZmFFWC1uQkUiLCJsUHJqb3BqbEN5bFdHWVo0cmh4S1RUTUsxS3p1Sm5ISUtybzNwUUhlUXF3IiwicjJORHZtRFY3QmU3TlptVFR0VE9fekdZX3RTdWdYVXoxeDJBXzZuOFhvdyIsInJPbjFJUkpUQWtEV1pSTGc3MUYzaDVsbFpPc1ZPMl9aemlOUy1majNEUFUiXSwiYWRkcmVzcyI6eyJfc2QiOlsiQnI1aVZtZnZlaTloQ01mMktVOGRFVjFER2hrdUtsQ1pUeGFEQ0FMb3NJbyIsIkx6czJpR09SNHF0clhhYmdwMzFfcjFFUFNmazlaUDJQRElJUTRQaHlPT00iLCJadUV5cG41Y0s0WVpWdHdkeGFoWXJqMjZ1MFI2UmxpOVVJWlNjUGhoWTB3Iiwidi1rMzl2VGI5NFI5a25VWTZtbzlXUVdEQkNJS3lya0J4bExTQVl3T2MyNCJdfSwiaXNzdWluZ19jb3VudHJ5IjoiREUiLCJ2Y3QiOiJodHRwczovL2V4YW1wbGUuYm1pLmJ1bmQuZGUvY3JlZGVudGlhbC9waWQvMS4wIiwiaXNzdWluZ19hdXRob3JpdHkiOiJERSIsIl9zZF9hbGciOiJzaGEtMjU2IiwiaXNzIjoiaHR0cHM6Ly9kZW1vLnBpZC1pc3N1ZXIuYnVuZGVzZHJ1Y2tlcmVpLmRlL2MxIiwiY25mIjp7Imp3ayI6eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6IkhzS194Tl95SVU4eWlqdW9BWlhsbndFRU00ZlhZenVNRmd5TTE5SmRYMUkiLCJ5IjoiQUR2NnplVDl3YmgxU0ZxMG14TkcxMUZueC05eFdSRFcwR18xN1dSRXpRSSJ9fSwiZXhwIjoxNzMzNTcxMzI3LCJpYXQiOjE3MzIzNjE3MjcsImFnZV9lcXVhbF9vcl9vdmVyIjp7Il9zZCI6WyJLRDF0U0hnYWotZi1qbkZURkRDMW1sZ0RwNzhMZE1KcHlqWnRRU0k4a1ZnIiwiTDRjTTMtZU1mRHg0Znc2UEw3OVRTVFBnM042VXdzOGNPc3JOYmNqaEEtYyIsImRYUFBQX2lmNFM3XzBzcXZXNTBwZEdlMWszbS1wMnM3M1JicDlncThGaDAiLCJtYnllcU05YUkzRkVvWmFoODA5eTN0dlRCV1NvZTBMSlRUYTlONGNjdmlZIiwicm1zd0dEZnhvS0ZFYlFsNzZ4S1ZVT0hrX0MyQlVpVnQ5RDlvMTFrMmZNSSIsInZsY2Y4WTNhQnNTeEZBeVZfYk9NTndvX3FTT1pHc3ViSVZiY0FVSWVBSGMiXX19.gruqjNOuJBgHXEnG9e60wOoqiyEaL1K9pdL215a0ffZCjtIZ_kICDrO5vBiTrEmvjjd6w_N_thEYLhzob77Epg~WyJWRXlWQWF0LXoyNU8tbkQ0MVBaOGdnIiwiZmFtaWx5X25hbWUiLCJNVVNURVJNQU5OIl0~WyJLcnRPei1lRk9hMU9JYmpmUHUxcHRBIiwiZ2l2ZW5fbmFtZSIsIkVSSUtBIl0~WyJQQUVjSHp0NWk5bFFzNUZlRmFGUS1RIiwiYmlydGhkYXRlIiwiMTk2NC0wOC0xMiJd~',
    },
  ],
})
const sdJwtVcRepository = agentContext.dependencyManager.resolve(SdJwtVcRepository)
const w3cCredentialRepository = agentContext.dependencyManager.resolve(W3cCredentialRepository)

// pex selects credentials without verifying them, so the proof is not a real signature
const degreeCredential = (degreeType: string, proofValue: string) => ({
  '@context': ['https://www.w3.org/2018/credentials/v1'],
  type: ['VerifiableCredential'],
  issuer: 'did:example:issuer',
  issuanceDate: '2025-01-01T00:00:00Z',
  credentialSubject: { id: 'did:example:holder', degree: { type: degreeType } },
  proof: {
    type: 'Ed25519Signature2018',
    created: '2025-01-01T00:00:00Z',
    proofPurpose: 'assertionMethod',
    verificationMethod: 'did:example:issuer#key-1',
    jws: proofValue,
  },
})
const phd = degreeCredential('PhDDegree', 'phd-proof')
const bsc = degreeCredential('BachelorDegree', 'bsc-proof')
const phdCredentialRecord = W3cCredentialRecord.fromCredential(
  JsonTransformer.fromJSON(phd, W3cJsonLdVerifiableCredential)
)

const degreeDefinition: DifPresentationExchangeDefinitionV2 = {
  id: 'degree-definition',
  name: 'Degree and licence',
  purpose: 'To check your qualifications',
  input_descriptors: [
    {
      id: 'licence',
      group: ['A'],
      constraints: {
        fields: [{ path: ['$.credentialSubject.licence.type'], filter: { type: 'string', const: 'DriverLicence' } }],
      },
    },
    {
      id: 'phd',
      group: ['B'],
      constraints: {
        fields: [{ path: ['$.credentialSubject.degree.type'], filter: { type: 'string', const: 'PhDDegree' } }],
      },
    },
  ],
}

const pexService = new DifPresentationExchangeService()

const presentationDefinition: DifPresentationExchangeDefinitionV2 = {
  id: '1ad8ea6e-ec51-4e14-b316-dd76a6275480',
  name: 'PID and MDL - Rent a Car (vc+sd-jwt)',
  purpose: 'To secure your car reservations and finalize the transaction, we require the following attributes',
  input_descriptors: [
    {
      id: 'bf8669f4-0cf3-4d16-b72b-b47eb702a7cd',
      format: {
        'vc+sd-jwt': {
          'sd-jwt_alg_values': ['ES256'],
          'kb-jwt_alg_values': ['ES256'],
        },
      },
      group: ['A'],
      constraints: {
        limit_disclosure: 'required',
        fields: [
          { path: ['$.document_number'] },
          { path: ['$.portrait'] },
          { path: ['$.issue_date'] },
          { path: ['$.expiry_date'] },
          { path: ['$.issuing_country'] },
          { path: ['$.issuing_authority'] },
          { path: ['$.driving_priviliges'] },
          {
            path: ['$.vct'],
            filter: {
              type: 'string',
              enum: ['https://example.eudi.ec.europa.eu/mdl/1'],
            },
          },
        ],
      },
    },
    {
      id: '99fce09b-a0d3-415b-b8a7-3eab8829babc',
      format: {
        'vc+sd-jwt': {
          'sd-jwt_alg_values': ['ES256'],
          'kb-jwt_alg_values': ['ES256'],
        },
      },
      group: ['B'],
      constraints: {
        limit_disclosure: 'required',
        fields: [
          { path: ['$.given_name'] },
          { path: ['$.family_name'] },
          { path: ['$.birthdate'] },
          {
            path: ['$.vct'],
            filter: {
              type: 'string',
              enum: ['https://example.bmi.bund.de/credential/pid/1.0', 'urn:eu.europa.ec.eudi:pid:1'],
            },
          },
          {
            path: ['$.iss'],
            filter: {
              type: 'string',
              enum: [
                'https://demo.pid-issuer.bundesdruckerei.de/c',
                'https://demo.pid-issuer.bundesdruckerei.de/c1',
                'https://demo.pid-issuer.bundesdruckerei.de/b1',
              ],
            },
          },
        ],
      },
    },
  ],
}

describe('DifPresentationExchangeService', () => {
  beforeAll(async () => {
    await sdJwtVcRepository.save(agentContext, sdJwtVcRecord)
    await w3cCredentialRepository.save(agentContext, phdCredentialRecord)
  })

  test('handles request where two credentials are requested but only one available', async () => {
    const credentialsForRequest = await pexService.getCredentialsForRequest(agentContext, degreeDefinition)
    expect(credentialsForRequest).toEqual({
      requirements: [
        {
          rule: 'pick',
          needsCount: 1,
          submissionEntry: [
            {
              inputDescriptorId: 'licence',
              name: undefined,
              purpose: undefined,
              verifiableCredentials: [],
            },
          ],
          isRequirementSatisfied: false,
        },
        {
          rule: 'pick',
          needsCount: 1,
          submissionEntry: [
            {
              inputDescriptorId: 'phd',
              name: undefined,
              purpose: undefined,
              verifiableCredentials: [
                {
                  credentialRecord: await w3cCredentialRepository.getById(agentContext, phdCredentialRecord.id),
                  claimFormat: 'ldp_vc',
                },
              ],
            },
          ],
          isRequirementSatisfied: true,
        },
      ],
      areRequirementsSatisfied: false,
      name: 'Degree and licence',
      purpose: 'To check your qualifications',
    })
  })

  test('handles request with submission requirements where two credentials are requested but only one available', async () => {
    const credentialsForRequest = await pexService.getCredentialsForRequest(agentContext, {
      ...degreeDefinition,
      submission_requirements: [
        {
          rule: 'pick',
          count: 1,
          from: 'A',
        },
        {
          rule: 'all',
          from: 'B',
        },
      ],
    })
    expect(credentialsForRequest).toEqual({
      requirements: [
        {
          rule: 'pick',
          needsCount: 1,
          submissionEntry: [
            {
              inputDescriptorId: 'licence',
              name: undefined,
              purpose: undefined,
              verifiableCredentials: [],
            },
          ],
          isRequirementSatisfied: false,
        },
        {
          rule: 'all',
          needsCount: 1,
          submissionEntry: [
            {
              inputDescriptorId: 'phd',
              name: undefined,
              purpose: undefined,
              verifiableCredentials: [
                {
                  credentialRecord: await w3cCredentialRepository.getById(agentContext, phdCredentialRecord.id),
                  claimFormat: 'ldp_vc',
                },
              ],
            },
          ],
          isRequirementSatisfied: true,
        },
      ],
      areRequirementsSatisfied: false,
      name: 'Degree and licence',
      purpose: 'To check your qualifications',
    })
  })

  test('does not offer SD-JWT credentials', async () => {
    const credentialsForRequest = await pexService.getCredentialsForRequest(agentContext, presentationDefinition)

    expect(credentialsForRequest.areRequirementsSatisfied).toBe(false)
    expect(
      credentialsForRequest.requirements.flatMap((requirement) =>
        requirement.submissionEntry.flatMap((entry) => entry.verifiableCredentials)
      )
    ).toEqual([])
  })

  describe('AnonCreds credentials', () => {
    const anonCredsCredentialRecord = W3cCredentialRecord.fromCredential(
      JsonTransformer.fromJSON(
        {
          '@context': ['https://www.w3.org/2018/credentials/v1', 'https://w3id.org/security/data-integrity/v2'],
          type: ['VerifiableCredential'],
          issuer: 'did:example:anoncreds-issuer',
          issuanceDate: '2025-01-01T00:00:00Z',
          credentialSubject: { id: 'did:example:holder' },
          proof: {
            type: 'DataIntegrityProof',
            cryptosuite: 'anoncreds-2023',
            proofPurpose: 'assertionMethod',
            verificationMethod: 'did:example:anoncreds-issuer#keys-1',
            proofValue: 'zProofValue',
          },
        },
        W3cJsonLdVerifiableCredential
      )
    )
    const anonCredsDefinition: DifPresentationExchangeDefinitionV2 = {
      id: 'anoncreds-definition',
      input_descriptors: [
        {
          id: 'anoncreds',
          constraints: {
            fields: [{ path: ['$.issuer'], filter: { type: 'string', const: 'did:example:anoncreds-issuer' } }],
          },
        },
      ],
    }
    // pex selects credentials without calling the AnonCreds service
    const pexServiceWithAnonCreds = new DifPresentationExchangeService({
      anonCreds: {} as IAnonCredsW3cCredentialService,
    })

    beforeAll(async () => {
      await w3cCredentialRepository.save(agentContext, anonCredsCredentialRecord)
    })

    afterAll(async () => {
      await w3cCredentialRepository.delete(agentContext, anonCredsCredentialRecord)
    })

    test('are offered only with the anonCreds option', async () => {
      const withoutOption = await pexService.getCredentialsForRequest(agentContext, anonCredsDefinition)
      expect(withoutOption.areRequirementsSatisfied).toBe(false)
      expect(withoutOption.requirements[0].submissionEntry[0].verifiableCredentials).toEqual([])

      const withOption = await pexServiceWithAnonCreds.getCredentialsForRequest(agentContext, anonCredsDefinition)
      expect(withOption.areRequirementsSatisfied).toBe(true)
      expect(withOption.requirements[0].submissionEntry[0].verifiableCredentials).toEqual([
        {
          claimFormat: ClaimFormat.LdpVc,
          credentialRecord: expect.objectContaining({ id: anonCredsCredentialRecord.id }),
        },
      ])
    })

    test('cannot be presented without the anonCreds option', async () => {
      await expect(
        pexService.createPresentation(agentContext, {
          presentationDefinition: anonCredsDefinition,
          credentialsForInputDescriptor: {
            anoncreds: [{ claimFormat: ClaimFormat.LdpVc, credentialRecord: anonCredsCredentialRecord }],
          },
          challenge: 'challenge',
        })
      ).rejects.toThrow('AnonCreds credentials can only be presented with the anonCreds option')
    })
  })

  test('selects the anoncreds W3C credential only for LDP presentations', () => {
    const anoncredsCredentialCredential = JsonTransformer.fromJSON(
      {
        '@context': ['https://www.w3.org/2018/credentials/v1', 'https://w3id.org/security/data-integrity/v2'],
        id: 'did:example:vc-1',
        type: ['VerifiableCredential'],
        issuer: 'did:example:issuer',
        issuanceDate: '2025-01-01T00:00:00Z',
        credentialSubject: {
          id: 'did:example:subject',
        },
        proof: {
          type: 'DataIntegrityProof',
          cryptosuite: 'anoncreds-2023',
          proofPurpose: 'assertionMethod',
          verificationMethod: 'did:example:issuer#keys-1',
          proofValue: 'zProofValue',
        },
      },
      W3cJsonLdVerifiableCredential
    )

    const bridgeEligiblePresentationToCreate = {
      claimFormat: ClaimFormat.LdpVp,
      verifiableCredentials: [
        {
          credential: {
            firstCredential: anoncredsCredentialCredential,
          },
        },
      ],
    }

    expect(
      (
        pexService as unknown as {
          shouldSignWithAnonCredsW3cService: (
            presentationToCreate: typeof bridgeEligiblePresentationToCreate
          ) => boolean
        }
      ).shouldSignWithAnonCredsW3cService(bridgeEligiblePresentationToCreate)
    ).toBe(true)

    expect(
      (
        pexService as unknown as {
          shouldSignWithAnonCredsW3cService: (
            presentationToCreate: typeof bridgeEligiblePresentationToCreate
          ) => boolean
        }
      ).shouldSignWithAnonCredsW3cService({
        ...bridgeEligiblePresentationToCreate,
        claimFormat: ClaimFormat.DiVp,
      })
    ).toBeUndefined()
  })

  test('validate w3c presentation', () => {
    pexService.validatePresentation(
      {
        id: '5591656f-5b5d-40f8-ab5c-9041c8e3a6a0',
        name: 'Age Verification',
        purpose: 'We need to verify your age before entering a bar',
        input_descriptors: [
          {
            id: 'age-verification',
            name: 'A specific type of VC + Issuer',
            purpose: 'We want a VC of this type generated by this issuer',
            schema: [
              {
                uri: 'https://www.w3.org/2018/credentials/v1',
              },
            ],
            constraints: {
              limit_disclosure: 'required',
              fields: [
                {
                  path: ['$.issuer'],
                  filter: {
                    type: 'string',
                    const: 'did:indy:local:LjgpST2rjsoxYegQDRm7EL',
                  },
                },
                {
                  path: ['$.credentialSubject.name'],
                },
                {
                  path: ['$.credentialSubject.height'],
                },
                {
                  path: ['$.credentialSubject.age'],
                  predicate: 'required',
                  filter: {
                    type: 'number',
                    minimum: 18,
                  },
                },
              ],
            },
          },
        ],
      },
      JsonTransformer.fromJSON(
        {
          '@context': [
            'https://www.w3.org/2018/credentials/v1',
            'https://w3id.org/security/data-integrity/v2',
            {
              '@vocab': 'https://www.w3.org/ns/credentials/issuer-dependent#',
            },
          ],
          type: ['VerifiablePresentation'],
          verifiableCredential: [
            {
              '@context': [
                'https://www.w3.org/2018/credentials/v1',
                'https://w3id.org/security/data-integrity/v2',
                {
                  '@vocab': 'https://www.w3.org/ns/credentials/issuer-dependent#',
                },
              ],
              type: ['VerifiableCredential'],
              issuer: 'did:indy:local:LjgpST2rjsoxYegQDRm7EL',
              credentialSubject: {
                height: 173,
                age: true,
                name: 'John',
              },
              proof: {
                cryptosuite: 'anoncreds-2023',
                type: 'DataIntegrityProof',
                proofPurpose: 'assertionMethod',
                verificationMethod: 'did:indy:local:LjgpST2rjsoxYegQDRm7EL/anoncreds/v0/CLAIM_DEF/82229/default',
                proofValue:
                  'ukgKDqXNjaGVtYV9pZNlpZGlkOmluZHk6bG9jYWw6TGpncFNUMnJqc294WWVnUURSbTdFTC9hbm9uY3JlZHMvdjAvU0NIRU1BL1NjaGVtYSBmZGJlN2NlOS1kYjE1LTQyZjktYTg2My1lOTVhOTgwOWEyMTIvMS4wq2NyZWRfZGVmX2lk2UpkaWQ6aW5keTpsb2NhbDpMamdwU1Qycmpzb3hZZWdRRFJtN0VML2Fub25jcmVkcy92MC9DTEFJTV9ERUYvODIyMjkvZGVmYXVsdKlzdWJfcHJvb2aCrXByaW1hcnlfcHJvb2aCqGVxX3Byb29mhq5yZXZlYWxlZF9hdHRyc4KmaGVpZ2h0kcytpG5hbWXcACDMqMzPzM10zIMgBMyVG0QIzM3MsMylzNvMzcyMflLM1D9_zOJEzL9yBcyCzOBSQczap2FfcHJpbWXcAQECzMfM58yCKwLMwcyQzP_Mqi3Mtl7MwxdfzM7M5TvM83xizJ3MwsyxFjtszKHM8xFONcyROszhSlDM78z5zPHMijfM4czVzIwvzLluzPbM8szVQcyYzNHMnj8lOipNzMTM3MzvWTTMgszLBTJCAkvM-cz7ZMzzzN7MpMyFNMyozPvMpszrdm83SMzTzI_Mkw1nzMxVzK7MqXFqZMzDzP1GzPrMqTTMm8y6zJk3zJ7MzwoNzKNUbMyNdAZfzKjMi8yyzL8zzLg2zKbMlszxzM_MscyIMMy_zKTMvF3MxMyxzNbM7kwqFFISzO7Mrz9kzJ1QbsynzI3M5MzDzMDMhwcczPzMpczHzPbMjMyHbczVzJzM23HM4Cx6AnIQTcz-RUF7asyOe0AUzKw2KczOMcz4zPjMpVDM9MyPbczXzIXM8gHMoXzMshfMlhAzYQTM-cyNzP46zIjM6jDMm3VsF25PzLzMojTMlsyRf8yEzPE9zKnMkl8-Kzd6BMzszLkDAWfM2Xw3zI4Ra6Fl3AA5eTJ6zOTM2AMrzPLM8My4zIHM5lFQFiVYzPJ7c8yWzNTM6isbCQRhzNfMhiHMyGHMlkA4CXsJzJZmzJjM9MynbgQgzN93dsz-PczZLczaEczwoXbcAX8DUcy7zP1uP31xO3N5zOzM3WLMoczezP7MxMzBzNRhEsz0zLdwZcyOF8z1zI7MhMy6zMfMo0HMx3Usd2bMkszZzOTMmAAQzP59zLsBzJbMkszDzIFoEWLMvsz1zJ_MlcyMR2XMicyuKMyIfMyLI1HMlMyeKcy_DMz7zJnMysyCN0rM68znzKVEzNnMxljMtMz_aMzEzNxhC8zcDQgaTcz-zMfMy8zmzNhYzOxrzLV-zKPMvjZbU8zLzPRMzNLMsMyXMMyTPcz9zOpLRW4SzLHM6czrQ2Ioc8zMcyDMr3U4zM8xzLnM7S3Mo8y6zKpPBlIwzLlsKQsyzIDMrsyHzKzM0MzSzIDMr8zbI8yCQC3M6cyDUTJELFJ8zP_Mj8zaNg1lzNHMvW8vzJFGzMsYdHBOzPPM5WzMvszrWiELI8yEbDHMh1fM6wxKzInMoMyuzKpycMzqRiFLzNXMncyoX8zIUMzyzL82Y3dazOHMjCIkFHjMuczWIQ3M9cy_AjpnzIvMzMz5zPLM9MzSXMzKPCNezNPM3Mz8FcyrQnbM7MzmzNfMlszczOrM7kHM1syBzJnM0syrzPHM0AfM81RwTMzAzJHMyxHM58yCTUpOPiVpzJLMqCs4zKBGQCfMjsy2zPTMyczuesykUj7MlszKCmFQzOxxzJDMt8yDVsykXszRFQLM_cyYzIrMpjbMgMznzJNqzK0AJDjM6k3M8syQYDvMjBrMtyskcszcYCrMmknMw8zgW8yOdnJUzK4bzJ3M9cyOzJPM_m3M6KFtg61tYXN0ZXJfc2VjcmV03ABKATHMzMzRzKzMjcy-MczKe8yAXirM_H3MgXLM-8zzPy1WGFw5OU_M_8y9zPslzP1hHWfMn0QoVczeKBTM08ygbHbMiGdMOjZDXToLzLvMpDYeBsyKKGY2zMXMtQPMsjTM8mt0HGiiaWTcAEoBzLFbaczmzKfMvQx3zOrM_8ziS8ytRszGzJDM6AbMq8y9zJ_MpczcM38sCczVGszQQMz8D8z2zJnMhA7Mu8yiGEMTzIJEGszwLMy9dQLM6cyazNDM7EcezOpizM9cS8yrzIDMo8zCK8y7zL_M8TgAV8zVo2FnZdwASszqzKHMzjwPIczsCnjMkszRbE03H2TM7g8pWS3M1MynzK4TzPjMrk5YdmIgzNHM7hXMnEt9M1IuHDYqzO3MtsybzI0WXEkEC8yHzOvMinVYzLTM42AzzNgyzJMHYMy4zIPM6TtrUMylom0y3AEwzJsUzMlocz3MjE9BDgdGzJ8rzIhZLsyazOXM4szRzKR0zPTM80cdeE3Mi1w4I8zfzKIizJVbzL8xzJ9uzJTMjHBaNszhf8ygzMnMiDVeTszqzKnMs8yzzJA0zMPM7MzlzMzM28y7FMyXzLhPzMXM1MyAzJDM5mnM2Myab8yKF0ljzKHM_sy_zMnMjczuzI_M0Mzva8zmIHLMhsyhzO8gzNvM28yPzN0mzLxazMgbzJDMtCQrzO3MqQzM0czzzIMSJGQzzLbM5MygJArM48z7zKzMzi5Afcy0zI5tE8yqzIgazKRBEszwzN_M9syYPmcgzP4bzJl7a8ysUczMDB8cGMyozL9izN3M3gRSDD5kZznM3FQJzIDMpCgtzM_M8MyJzMnMsR1iQMztzM3MqMzQzJnMtsymzMHM_RBZZMyWzIlczOxmzPTMnW7MsxFPZ0pPZTLMmsyAzItBBTjM6cyAX8zGzOvMwxbM2sy_YczozNsdzMYfzOo7J8yczObMxczVVsyeZszkYcyddcyjzIvM9GPM28z_Vw9-zLXMn8z7zI1OCFgUzIFazNjMsszzXszszPwvJMzjzNvMwGrM5TcszOfMlxLMz3YWzJLMnsz0zNtXcBFtzNOpZ2VfcHJvb2ZzkYahdYShMdwASgrM4G0NzNQ_GQnM8syRKEbM7HULJMzpzOZDzJhyzIfMk8zkISwWzPY2EcyszMt6zOZQzP7Mmn0NQ1HMncziK8y7zKHM_cySOMyeY8ysGDPMiXbMu8yQKszUzLlSOl_MoszLzN_MwjvMscyLzLrM6CGhMtwASl8JJXVsCB4MzPAhDxPM4sy7Rz0BXEXM11ZbzK3MhWLMyGfMiczqzPIwzM7M9UXM5My2bnfMugVTbx7MtMyWzOfMlsy1zOVLzMhASy_M28y0DGAmzLlTzMbMpCVnXX7M6cynBsywzNjMlcy1oTDcAEoVzI9HYczzzOR0zJ5VzKBKzIzM5szZNwRCzO_M78zsCczzzL0szIDMiFQdzPrMkMyczN3Mv8yqzMvMw8zHW8zFzNM-ajRdDMzhzLfM5lPMtMy3MgvM_sz4zNkWzKt6zNwoYsywzOTMilI2e3EqIgPM40yhM9wASiwJzPhQzIcAGsyLK31zPmHM9jVKF3ZRXMy0GV3MgMyaMcy3PczbdTAwzJzM_DjM0zPM0mvM9FLMmszFYczOzNkWzLFLD8ylzNMtzKzMyznMxWHMwjFTMMySzN3MtBtkJ03M-nvMuT84oXKFpURFTFRB3AEqGg_Mj8zszNTM91MfCsylzOLMisy7zLzMjcyIzJ7M7n7M9kgBzOXMlcy9GcyOMcz3L8z-dxMPOUTM1sypcn3MmFHMrwPMlEBDPszJzIHMl8zVWxwszK7MpsyyzLpDcczYzOtkZ3TMoszrzJtwzOgxCszTUsz8zMrM1MzAzJM_PVnMlsyYzPwAbszUzNzM_wctfcz_RRPM4czRzK7MqMz0zOnM8xTMrznMv2EqT8y1zJt5zJxdzP3MqMyazLDMysz9zNvMxV1SfMyfzNMzzJlSzLhYzMZIzI8XMABWzLBSzN_M4xvM8n7M9cyfNszrzOLM_syZzJ4gzPEwzLhCzJTMw8ykzMfMpMyfzJrMgVbMoMz9PMyhIcz2zL8lYDFAf8yXRQ8RzL4wzJNqzN1_zL_M_QdrzLFvSczmGszRV0DMpszNzMrM6czabMyNOT09zJNGX8zqzKbM6HM0zPQgNszTRczfKzpbzLxJP0BHzJZtzMIPzM_MlcyRaA_MkczFzMnM3sz6zMwXJ8yhzJZIzI_M28yxzLvM-DzM6sz1zL_Mg3_MiMy6zLtvzO8oZcynasz7DsztzPN7LUHM4UXMsk0GzNLMnszPzNA7zMXMtMyDzOhJoTLcASpHzLbM9MyhzMlNzIkfzJXMx8yXzOnMz250CcyQG37MlAMSzK4ezJQLzLHMwMyazKBuc1PM9QUwzKhia8y_zOQhzOPMgMzuA8zZzIwtzJsTzK_Mk2TM48zrzPQozKAeIVsFzIHM5MzHbcymzMg0PUHM8xbM0VpazMw4zNgvY8y0dcz7GTfM2sz-zJfMm07MyR1yzN5IzN7M0xLMk8yrzN5iTkXMoczXPFx0TMy0zKTM68zXZcyrSETMssyIC0_M6QfMxms6zOjMxszkVszPb8yezLFkzJk2bjHMwS82eszmMVAFb8zFzItyzNM0PS9rCh8cWczrzNdLzPzMxMzazKgjzMsnAC0mzN_Mj8zqYGdkzK8izPt6TgUNzIgKG3DM48zCYX_M8UrMkMzBQSR7BiLM1V_MtANZexDMkcyszP3M2szje8zIzIU-zIXMx8yIY1LMkMySIGo6zMfM9S7MvczZUwhzST9QzMQwfMzRzIQpJjRDzIjMln_M4TxOS8yxfsyhzIHM-hNPzPE8enjM-h87P8ykAsy8zO9SDczHzNRUWsyazIXMnMzDzJDM1DVHzJHMq2fMuMyzQqEz3AEqH3nM1lXMrsyPzKHM0sz1zPxQQcyLzKjM62pRzM3M63gCzPvMlMyDCcyaUXDMmsyWfHESzOTM4jQrMUgOzKDMj8yczPvM6MykGyFXzPBtzPNvKg7Mq3fMicy_zMAYajLMiArMqczZRMzuzOrM9iPMmV17zOHM2cy3AMy3Lsy5AGbM_Mz6zLtLzJ_MxczxzKHMmRsHLMzCzM7Mw2Y0zITMsEFPzIHM4jzMlMzBX2RKFjHMi8zJzPkIPsyjzMgkzMk1OcyZzLA9QTIzZXUYV8yJzLXM6My0zP7M58z8Zx42LcyZzL0tXgUDzIvMmsyCzIXM28zuzL44dMzDa8zSWALMoczrYlHMkMzOKcyLXsy_zPNNzPs2zJTMs8zTzODM7cyCU0_MhczAC8zZSG5kQsybURs6zKojdcyezMAxacytzLxaP0NSzIfMocybzNxXcg9hzKPM0UrM5cyGJA5TzJM3RVN1zPdLUMzazNU9zN_M5syzzPLMjSDM78zNMszPzPDMzG_M-My_LDdcC0sFzKTM3lRUG8zHbsyszPZFzN7Mscz_K8ygQcz2Dj48zPFTf8zOzKMFzJ4mUFQozOEdzJBRLqEw3AEqEDXMjszzMyQPzLbM1kLMxzV1asyKzIs5TMzSzMbM6xrM0nPMkszlR3vMjsyIzLFYzIQWYMz8zN7M1szBNMzQecybVwcVzOzMuCt_zLJvzMnM5z3M8kDMtnMzHyUtEgk1dMzQzMI9zPpZzKR_zPZEfsyvzIANzPIxYzTMh8yczOo4zOLMwGlcKQgSzMjMnszYzPQBzO9qzJYVzOcjEMzrdcyBJyp9IcyVeszEBHp-zNQXzOjM7nkuU8yXXl3M1cyEOczlzMLM4MzdMnYiTQ1URMyIzMrMsxfM3szIzPt4JhzMhDJzBczuPhbMjSjMhz7Mgsz_UszcNszxzJHMiCAzLMymzPLMoszHMMzwzNbMtcyBWszjzOAIzO_MvjgGzIlbWszTzOcyF8yLzMELY8yqzKAdzLnM9syJzKglZEVHBszZcl7M6BlePU7MmSNwXjkrzOXMwsyNS8zuEnbMvMy-KszdKGPM_syYzMHM3syzzL0RzN0vN8y_zJbM5EHMrMz2WncPdszzM8yKY8ySaSZ0zMgpYsz1Z8zLCXrM5MzcUBXM7cyNzMTMicy4QjLMtMyvzMnMrczDXE_M4aEx3AEqHlTMyczPzJbMo8y1T8yPAUk0XsySCXUEzKhTzPIDMThnzN_Mhsz0IcyAzNLMjHjMkAsvzLXMq8zTVhzM3szuzPN_zK_MpkzMshM6zLHMyczWzPXMtMysXcyYd8zVzLlXI0rMyszszKJQzI_MlmXM7n1gzKUpO8y3KkXM78zgF8y_zPXMmDzM3MzEDCrMwMzWNA5HzIvM4i7MiMzYzLjMpCAqMsyIfHrMu8y-zOfM8i3M9CvM839jzOImzPTM28zQzMdwzL3Mnj7MtMzkzKzMz1bM52xOD8y0NGZnzP3M6czmzMIzzIvMxUfM_zLMrUo6Dh1UzKx1AkDMi3bM8DZJzIvMmn1UzPXM4cygNcz2zJjMwgwmzMrM-szxzMjM9EIlKcyMzJjMtsyrzLoXzI3MgBTMuRrM6QzM1wlhzIsOPx9-zI_M7mDMw1rMwT7MkTjMsMy2zJxWKUPMosyAfkdtAQbMmyTMmMyXWQ7M1czCzI1iQsync242zK3M9sz_zOvMj3F0zLDMzTAZdszZCChNIGTMy8y8zO49P0JTOh5YzMbMvsydJMzuzLUpzPPMv8z9zIDMhszQzIA4CsztzLTM4Xx0TMyMzPaibWrcAErM6syhzM48DyHM7Ap4zJLM0WxNNx9kzO4PKVktzNTMp8yuE8z4zK5OWHZiIMzRzO4VzJxLfTNSLhw2KsztzLbMm8yNFlxJBAvMh8zrzIp1WMy0zONgM8zYMsyTB2DMuMyDzOk7a1DMpaVhbHBoYdwBXQZTTszGe8z6zKXMo0FWIzvMjsyEHmZObHMpAmE_zNDMg2B-KxzMjcyezJHM6cyazL4fzJXMnkpDzL7MzcyLzN5GzNtgGsyyzL7M119rX8ztbh0azMHMw8zeI3zMm8ySXxIHzOPMk1UibRB_BMyaTTfMmMzuLHdjzLFyTcyozLfMqQsIU0_M2yLMqMzhzJRWN3EXRxnMiSVSBxPMisz7zIbM-3nMr8yANVnMtszTRVzM71PMuszSzJDMt8yeGkABGsycGMy3zKjM3nzMusyqzJY9TMz-zMnMvH8XzOZMf8zMzILM5WrM5wIvzPgDLczGzJrMyMzHZSzM6TTMny1rzLU4zIPMxB7M-8z1Tcy7zJLM4MzsNDt7zJHMlcyaP8ykzLZpzP3M4FZkaszAzORgzMDMscysIMz-XcyczOAdSFDMwMzMPBQ_zPzM2czqzMDMiD3MtcyxB8yrX8zZzOJNKDjMt0wKKcz3V8ytAQ5PzIHM7nhrzNLMzczEzITM28yAzLxbansozODMpczozN3MzU3Mr3LM9czie8yuF3hyzNh6zP_MzmxhDknM2mnM18z-zOrM8UMZZAnM-mHMoFjMv8ygzMfMt3xmzMHMqsyJbsyFXMyNdVfMkXV8zN0hzMhiDczydlnM0MznzOfM7H7Mwx8HGjwRfszwG8yqzJPMuk8qzIMVzK3Mlsz_zPehdIWhMtwBAQLM1A5oSQNBb8yWc8zBzIbM_lMoHnnMwcyEzOIizJLMscz8fcy-zIvMmRN1zL7Mxg5nzLNGdE_M5mPMpcyezK7MmDrMoj_M5xogzPImzOAAzNYCzITMsThsDcy5Bcy_zJV7zNnMsMyAGnYHb8yjzMzM-3bM60zMi8z8zNbMuy7Mw8z_zI7MyczzV8yjVTF-zNVkKsyyHczazJ3MllbMwDvMlBATzIJjzIcQzJ_M32AIzKJ-A8zHzK7MwTNFzNBaIEjMrsyFIMzlMXZ3zPMLzM5MzPHM6MzBzPxHB8yzNEgIaszmzJLM0cydzMxnO8yBWcz0zKVlzPYbzOjMpxrMhXhuzKsPM8yhQmzMuszMzObMlEHM2ELMmMyMQ8zOzIUdBsydHGNwT8yne394zPLM98zSzLnM4EzM8jheNTN1EczlzMRIN1rM68yQAT3MlgtZRAbMkMz9AczrzMPMsHpvzNUVzIHMx8y4zM4pzMYFb3hAGczVelTMrFbMqQbMpGAUoTHcAQDMs8z3zIAadsyrZyVEHVkKSMzHzPLMqcyDzNYnzPPMwsyTzMxOzIxZRk3MqW4ZzOrMinHM48yzC3jMzczKMC4YzKzMpcyNzI_M3WLM8krM2QEyLBXMuE4ZzLXMjMySzOjM6TjM-DTM_QkRfh3M6MyozN5lbMyBCTVgcMyNzPwKzPPM5cyTMcyezKF2PszCzM9aWB3MuMzZzNVDIB_MmMyxBy53QjEozJ5AJjdpzKk7zL7My8y-zNR4TszRzPxnEwrM0szAK11JMR_MsGnMhczFV8zhzJbMv8yiWXc-eMyczL5UKsyKzMHM_1EvzMZ2zN0HzOsxzNrMn8z_zJMyzODMs8zBMsyezJ_MwDINzN4yzN8pzLbMkMyhzLrMwDDM1wnMiirMvk8LccyFzI9azMLMp3XMzMzxzN44zPDMiszCIcz2zNgVzMHM4syaYcz5AMzDzOlJEszHzK_M08zoIsy4zKjM2cy1Q1lzzJnM68zEzNhIzLcVzKnMvcyWzJBIzNvM7ifM78zUUMyHbqVERUxUQdwBAMy7zLFDaE0aG8y0zMgUKGTM_lN2N2g6VszkzJg2JUHMqHN6zNfM7FPMj8yaCn86bMzcCTVzzKDMqMykCCbMmjjMkk_Mucz3I1PM7nDMyQjM7mc_CcybE8zPbQ_M22pvKz_Mgsy3zLcVzJXM0syDIszlzMrMsczJMcykf8z9zNF6B1BjzLXMvszzSsy9zKDMm3DMtcy0BEIVzOBezN3MiHfM6szfb8ybKw_MpifMksy6NkFnzOrMs1MMH8z1zNLMlszezKRTzLMbzLXMmsyszOhczJLMqMyTzK3MoW1ozIsGzIHMihpfzKnM4XJicMzFfcy-V8y3eDbM98zLMWzMqcySMF3MvsyMAGZbAmTMhMyyzItoQ8z8Dcy4AFjM0MzgQkTMnCvM98zoYcykzN9_zNrM5AzMxczwYczzzJRBAcy-zPQezKwOVsy0EGkYHFnM7cy5zO4PzM10QszBRczEHMz_SsyczPYuTkxYzIQwDMzcNzxuzNLMhcytFMy-oTPcAQEBd8ysf8yAzJLM2GvMmUnMkkcizMHMlsyvzPA2zJYqzN0uzLXMgcymzMMBGsy6SnHMiVbM6czOPcywzLbMv8yDUyLMp0kvSMyGNk93zKFIBS1kS8yBYlnMlWpQDMyPA1bM8kp8LSnMlhcsT8zBFGrMn8yAzLfM6Mz2zJ8_zLkFcSw2zLpqzKQ3ACrMqczXWXfM6MzIzNNLVszEzLXMx3R5QMzzzJ3MiRxLzJ4azNl8zI4NJHHM2sySzKfMm8zMzPPM0szfVH7Mn2bM2cyGzJQvblAGSMyszILM8cz4EczEzKsxJWYiMcy8zKXMg8zILMzYb0PM8cy1zK9SCMyGS8zqzPrMoRbM7szeWAINzL4pRzgyzMjM-3HMv8ztEifM_QPM-MzfTszAzOtiZcyszIxBzJzM9WAtzLHMxszjzMnM1jvMtMyTQ37MoMyRzPMEzOE1KQHMoMyEMczEXzVZzNZezPItBsy9fszzZQ5xzNFCzLbMusyrAMzHzKLMpczazJECDqEw3AEBAgYLa8yazLYwEMzCXzcmCcyizPJyzK3MlwUsb8zWzLULzKTMgW3MuRjMlEoZHcyuzNnMpRTMw2PM2UZ0zPLMn0TM_8y8zOXM3j9czI_M0sz3zKbM28zmDxYbzPPM1lfMzgcJzLdAzM_M7jDMoszzzIvMsFxpzM3MlczUeMy-zIRAzLUzzI_M3MzEbgQazJ5KzKHMiTgLKQHMs8zXzLIOzKXMt3oEaDNDa8zvJsytzLEPzJDMr1dkbMzXVS1_PRsXzNDMzczxfsz4EBwLIMybKsy7zJ_M4MzKzM_MvszOzOTMlMyUazrM58ywNcz9zM_M9mgJzPR9zKXMgVpszJQhM8yQCczlzPs5A8yszOJLaczwe8zdzKTMm3l5Lyh9HWHM7gxyzMvMqSoIF2rMrczFRczfzNMgzKkAFMyhzKhscsyyzM3M72DM78zFzIM2zMXMpsy8zJhXSszBdczNzJMvExoJOszLXgbMzGLMpMyLMszRzMsBFVAwFczGZQvMpVZtqXByZWRpY2F0ZYOpYXR0cl9uYW1lo2FnZaZwX3R5cGWiR0WldmFsdWUSr25vbl9yZXZvY19wcm9vZsA',
              },
              issuanceDate: '2025-04-10T09:58:01.373519Z',
            },
          ],
          proof: {
            cryptosuite: 'anoncreds-2023',
            type: 'DataIntegrityProof',
            proofPurpose: 'authentication',
            verificationMethod: 'did:indy:local:LjgpST2rjsoxYegQDRm7EL/anoncreds/v0/CLAIM_DEF/82229/default',
            proofValue:
              'ukgOBqmFnZ3JlZ2F0ZWSCpmNfaGFzaNwAIFrMyWLM-8yhzNd7MMzrzL3MoSXMzRfM_nbMgHbM6VjMxMybzK_MtmzM_MzJzKRfdczqUqZjX2xpc3SW3AEBAszHzOfMgisCzMHMkMz_zKotzLZezMMXX8zOzOU7zPN8YsydzMLMsRY7bMyhzPMRTjXMkTrM4UpQzO_M-czxzIo3zOHM1cyML8y5bsz2zPLM1UHMmMzRzJ4_JToqTczEzNzM71k0zILMywUyQgJLzPnM-2TM88zezKTMhTTMqMz7zKbM63ZvN0jM08yPzJMNZ8zMVcyuzKlxamTMw8z9Rsz6zKk0zJvMusyZN8yezM8KDcyjVGzMjXQGX8yozIvMssy_M8y4NsymzJbM8czPzLHMiDDMv8ykzLxdzMTMsczWzO5MKhRSEszuzK8_ZMydUG7Mp8yNzOTMw8zAzIcHHMz8zKXMx8z2zIzMh23M1cyczNtxzOAsegJyEE3M_kVBe2rMjntAFMysNinMzjHM-Mz4zKVQzPTMj23M18yFzPIBzKF8zLIXzJYQM2EEzPnMjcz-OsyIzOowzJt1bBduT8y8zKI0zJbMkX_MhMzxPcypzJJfPis3egTM7My5AwFnzNl8N8yOEWvcAQECBgtrzJrMtjAQzMJfNyYJzKLM8nLMrcyXBSxvzNbMtQvMpMyBbcy5GMyUShkdzK7M2cylFMzDY8zZRnTM8syfRMz_zLzM5czeP1zMj8zSzPfMpszbzOYPFhvM88zWV8zOBwnMt0DMz8zuMMyizPPMi8ywXGnMzcyVzNR4zL7MhEDMtTPMj8zczMRuBBrMnkrMocyJOAspAcyzzNfMsg7Mpcy3egRoM0NrzO8mzK3MsQ_MkMyvV2RszNdVLX89GxfM0MzNzPF-zPgQHAsgzJsqzLvMn8zgzMrMz8y-zM7M5MyUzJRrOsznzLA1zP3Mz8z2aAnM9H3MpcyBWmzMlCEzzJAJzOXM-zkDzKzM4ktpzPB7zN3MpMybeXkvKH0dYczuDHLMy8ypKggXasytzMVFzN_M0yDMqQAUzKHMqGxyzLLMzczvYMzvzMXMgzbMxcymzLzMmFdKzMF1zM3Mky8TGgk6zMteBszMYsykzIsyzNHMywEVUDAVzMZlC8ylVm3cAQDMs8z3zIAadsyrZyVEHVkKSMzHzPLMqcyDzNYnzPPMwsyTzMxOzIxZRk3MqW4ZzOrMinHM48yzC3jMzczKMC4YzKzMpcyNzI_M3WLM8krM2QEyLBXMuE4ZzLXMjMySzOjM6TjM-DTM_QkRfh3M6MyozN5lbMyBCTVgcMyNzPwKzPPM5cyTMcyezKF2PszCzM9aWB3MuMzZzNVDIB_MmMyxBy53QjEozJ5AJjdpzKk7zL7My8y-zNR4TszRzPxnEwrM0szAK11JMR_MsGnMhczFV8zhzJbMv8yiWXc-eMyczL5UKsyKzMHM_1EvzMZ2zN0HzOsxzNrMn8z_zJMyzODMs8zBMsyezJ_MwDINzN4yzN8pzLbMkMyhzLrMwDDM1wnMiirMvk8LccyFzI9azMLMp3XMzMzxzN44zPDMiszCIcz2zNgVzMHM4syaYcz5AMzDzOlJEszHzK_M08zoIsy4zKjM2cy1Q1lzzJnM68zEzNhIzLcVzKnMvcyWzJBIzNvM7ifM78zUUMyHbtwBAQLM1A5oSQNBb8yWc8zBzIbM_lMoHnnMwcyEzOIizJLMscz8fcy-zIvMmRN1zL7Mxg5nzLNGdE_M5mPMpcyezK7MmDrMoj_M5xogzPImzOAAzNYCzITMsThsDcy5Bcy_zJV7zNnMsMyAGnYHb8yjzMzM-3bM60zMi8z8zNbMuy7Mw8z_zI7MyczzV8yjVTF-zNVkKsyyHczazJ3MllbMwDvMlBATzIJjzIcQzJ_M32AIzKJ-A8zHzK7MwTNFzNBaIEjMrsyFIMzlMXZ3zPMLzM5MzPHM6MzBzPxHB8yzNEgIaszmzJLM0cydzMxnO8yBWcz0zKVlzPYbzOjMpxrMhXhuzKsPM8yhQmzMuszMzObMlEHM2ELMmMyMQ8zOzIUdBsydHGNwT8yne394zPLM98zSzLnM4EzM8jheNTN1EczlzMRIN1rM68yQAT3MlgtZRAbMkMz9AczrzMPMsHpvzNUVzIHMx8y4zM4pzMYFb3hAGczVelTMrFbMqQbMpGAU3AEBAXfMrH_MgMySzNhrzJlJzJJHIszBzJbMr8zwNsyWKszdLsy1zIHMpszDARrMukpxzIlWzOnMzj3MsMy2zL_Mg1MizKdJL0jMhjZPd8yhSAUtZEvMgWJZzJVqUAzMjwNWzPJKfC0pzJYXLE_MwRRqzJ_MgMy3zOjM9syfP8y5BXEsNsy6asykNwAqzKnM11l3zOjMyMzTS1bMxMy1zMd0eUDM88ydzIkcS8yeGszZfMyODSRxzNrMksynzJvMzMzzzNLM31R-zJ9mzNnMhsyUL25QBkjMrMyCzPHM-BHMxMyrMSVmIjHMvMylzIPMyCzM2G9DzPHMtcyvUgjMhkvM6sz6zKEWzO7M3lgCDcy-KUc4MszIzPtxzL_M7RInzP0DzPjM307MwMzrYmXMrMyMQcyczPVgLcyxzMbM48zJzNY7zLTMk0N-zKDMkczzBMzhNSkBzKDMhDHMxF81WczWXszyLQbMvX7M82UOcczRQsy2zLrMqwDMx8yizKXM2syRAg7cAQDMu8yxQ2hNGhvMtMzIFChkzP5TdjdoOlbM5MyYNiVBzKhzeszXzOxTzI_Mmgp_OmzM3Ak1c8ygzKjMpAgmzJo4zJJPzLnM9yNTzO5wzMkIzO5nPwnMmxPMz20PzNtqbys_zILMt8y3FcyVzNLMgyLM5czKzLHMyTHMpH_M_czRegdQY8y1zL7M80rMvcygzJtwzLXMtARCFczgXszdzIh3zOrM32_MmysPzKYnzJLMujZBZ8zqzLNTDB_M9czSzJbM3sykU8yzG8y1zJrMrMzoXMySzKjMk8ytzKFtaMyLBsyBzIoaX8ypzOFyYnDMxX3MvlfMt3g2zPfMyzFszKnMkjBdzL7MjABmWwJkzITMssyLaEPM_A3MuABYzNDM4EJEzJwrzPfM6GHMpMzff8zazOQMzMXM8GHM88yUQQHMvsz0HsysDlbMtBBpGBxZzO3MuczuD8zNdELMwUXMxBzM_0rMnMz2Lk5MWMyEMAzM3Dc8bszSzIXMrRTMvg',
            challenge: '71274858652825095395',
          },
          presentation_submission: {
            id: 'yv4krfh8tIMF73h_82RrM',
            definition_id: '5591656f-5b5d-40f8-ab5c-9041c8e3a6a0',
            descriptor_map: [
              {
                id: 'age-verification',
                format: 'di_vp',
                path: '$.verifiableCredential[0]',
              },
            ],
          },
        },
        W3cJsonLdVerifiablePresentation
      )
    )
  })

  // The createPresentation tests below cover the supported types; this case needs a method type no suite lists
  test('throws when no suite supports the verification method type of an ldp_vc presentation', () => {
    const did = 'did:example:holder'
    const multikey = new VerificationMethod(
      getMultikey({
        did,
        verificationMethodId: `${did}#key-1`,
        publicJwk: PublicJwk.fromFingerprint('z6MkvBpZTRb7tjuUF5AkmhG1JDV928hZbg5KAQJcogvhz9ax'),
      })
    )
    const registryAgentContext = {
      dependencyManager: {
        resolve: () =>
          new SignatureSuiteRegistry([
            {
              suiteClass: Ed25519Signature2018,
              proofType: 'Ed25519Signature2018',
              verificationMethodTypes: [VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2018],
              supportedPublicJwkTypes: [Ed25519PublicJwk],
            },
            {
              suiteClass: Ed25519Signature2020,
              proofType: 'Ed25519Signature2020',
              verificationMethodTypes: [VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2020],
              supportedPublicJwkTypes: [Ed25519PublicJwk],
            },
          ]),
      },
    } as unknown as AgentContext
    const definition: DifPresentationExchangeDefinitionV2 = {
      id: 'ldp-definition',
      input_descriptors: [{ id: 'ldp', constraints: { fields: [{ path: ['$.type'] }] } }],
    }

    const getProofTypeForLdpVc = () =>
      // biome-ignore lint/complexity/useLiteralKeys: bracket access calls the private method with its real types
      pexService['getProofTypeForLdpVc'](registryAgentContext, definition, multikey)

    expect(getProofTypeForLdpVc).toThrow(DifPresentationExchangeError)
    expect(getProofTypeForLdpVc).toThrow("No signature suite supports the verification method type 'Multikey'")
  })

  test('evaluates the credential that the submission in the presentation points at', () => {
    const definition: DifPresentationExchangeDefinitionV2 = {
      id: 'degree-definition',
      input_descriptors: [degreeDefinition.input_descriptors[1]],
    }
    const presentation = (verifiableCredential: unknown[]) =>
      JsonTransformer.fromJSON(
        {
          '@context': ['https://www.w3.org/2018/credentials/v1'],
          type: ['VerifiablePresentation'],
          holder: 'did:example:holder',
          verifiableCredential,
          presentation_submission: {
            id: 'submission',
            definition_id: definition.id,
            descriptor_map: [{ id: 'phd', format: 'ldp_vc', path: '$.verifiableCredential[1]' }],
          },
          proof: {
            type: 'Ed25519Signature2018',
            created: '2025-01-01T00:00:00Z',
            proofPurpose: 'authentication',
            verificationMethod: 'did:example:holder#key-1',
            challenge: 'challenge',
            jws: 'vp-proof',
          },
        },
        W3cJsonLdVerifiablePresentation
      )

    expect(() => pexService.validatePresentation(definition, presentation([phd, bsc]))).toThrow(
      DifPresentationExchangeError
    )
    expect(() => pexService.validatePresentation(definition, presentation([bsc, phd]))).not.toThrow()
  })

  test('evaluates the jwt_vp credential that the submission in the vp claim points at', () => {
    const definition: DifPresentationExchangeDefinitionV2 = {
      id: 'degree-definition',
      input_descriptors: [
        {
          id: 'phd',
          constraints: {
            fields: [{ path: ['$.vc.credentialSubject.degree.type'], filter: { type: 'string', const: 'PhDDegree' } }],
          },
        },
      ],
    }
    // Not signed, because pex doesn't verify signatures
    const jwt = (payload: Record<string, unknown>) =>
      `${JsonEncoder.toBase64Url({ alg: 'EdDSA', typ: 'JWT' })}.${JsonEncoder.toBase64Url(payload)}.c2lnbmF0dXJl`
    const jwtCredential = ({ proof: _proof, ...vc }: typeof phd) =>
      jwt({ iss: vc.issuer, sub: vc.credentialSubject.id, nbf: Date.parse(vc.issuanceDate) / 1000, vc })
    const presentation = (verifiableCredential: Array<typeof phd>) =>
      W3cJwtVerifiablePresentation.fromSerializedJwt(
        jwt({
          iss: 'did:example:holder',
          nonce: 'challenge',
          vp: {
            '@context': ['https://www.w3.org/2018/credentials/v1'],
            type: ['VerifiablePresentation'],
            verifiableCredential: verifiableCredential.map(jwtCredential),
            presentation_submission: {
              id: 'submission',
              definition_id: definition.id,
              descriptor_map: [{ id: 'phd', format: 'jwt_vc', path: '$.verifiableCredential[1]' }],
            },
          },
        })
      )

    expect(() => pexService.validatePresentation(definition, presentation([phd, bsc]))).toThrow(
      DifPresentationExchangeError
    )
    expect(() => pexService.validatePresentation(definition, presentation([bsc, phd]))).not.toThrow()
  })

  test('throws before signing when the credentials need several presentations', async () => {
    const otherSubjectCredentialRecord = W3cCredentialRecord.fromCredential(
      JsonTransformer.fromJSON(
        { ...phd, credentialSubject: { ...phd.credentialSubject, id: 'did:example:other-holder' } },
        W3cJsonLdVerifiableCredential
      )
    )
    const signPresentation = vi.spyOn(W3cCredentialService.prototype, 'signPresentation')

    await expect(
      pexService.createPresentation(agentContext, {
        presentationDefinition: degreeDefinition,
        credentialsForInputDescriptor: {
          licence: [{ claimFormat: ClaimFormat.LdpVc, credentialRecord: otherSubjectCredentialRecord }],
          phd: [{ claimFormat: ClaimFormat.LdpVc, credentialRecord: phdCredentialRecord }],
        },
        challenge: 'challenge',
      })
    ).rejects.toThrow('Invalid amount of verifiable presentations. Only one is allowed.')
    expect(signPresentation).not.toHaveBeenCalled()
    signPresentation.mockRestore()
  })

  describe('createPresentation for ldp_vc with an Ed25519VerificationKey2020 holder method', () => {
    // A real agent, so the suites come from the W3cCredentialsModule registration and signing is not mocked
    const agent = new Agent({
      config: {},
      dependencies: agentDependencies,
      modules: { inMemory: new InMemoryWalletModule() },
    })
    // did:web resolves from the local did record, and its document can hold an Ed25519VerificationKey2020 method
    const holderDid = 'did:web:holder-2020.example.com'
    const holderKid = `${holderDid}#key-1`
    const challenge = 'challenge-123'
    const domain = 'verifier.example.com'
    let credentialRecord: W3cCredentialRecord
    let jwtCredentialRecord: W3cCredentialRecord

    beforeAll(async () => {
      await agent.initialize()

      const holderKey = await agent.kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
      const verificationMethod = getEd25519VerificationKey2020({
        id: holderKid,
        controller: holderDid,
        publicJwk: PublicJwk.fromPublicJwk(holderKey.publicJwk) as PublicJwk<Ed25519PublicJwk>,
      })
      await agent.dids.import({
        did: holderDid,
        didDocument: new DidDocumentBuilder(holderDid)
          .addContext('https://w3id.org/security/suites/ed25519-2020/v1')
          .addVerificationMethod(verificationMethod)
          .addAuthentication(holderKid)
          .build(),
        keys: [{ didDocumentRelativeKeyId: '#key-1', kmsKeyId: holderKey.keyId }],
      })

      const issuerKey = await agent.kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
      const issuerDid = (await agent.dids.create({ method: 'key', options: { keyId: issuerKey.keyId } })).didState
        .did as string
      const credential = await agent.w3cCredentials.signCredential({
        format: ClaimFormat.LdpVc,
        credential: new W3cCredential({
          context: ['https://www.w3.org/2018/credentials/v1'],
          type: ['VerifiableCredential'],
          issuer: new W3cIssuer({ id: issuerDid }),
          credentialSubject: new W3cCredentialSubject({ id: holderDid }),
          issuanceDate: w3cDate(Date.now()),
        }),
        proofType: 'Ed25519Signature2018',
        verificationMethod: `${issuerDid}#${DidKey.fromDid(issuerDid).publicJwk.fingerprint}`,
      })
      credentialRecord = W3cCredentialRecord.fromCredential(credential)

      const jwtCredential = await agent.w3cCredentials.signCredential({
        format: ClaimFormat.JwtVc,
        alg: 'EdDSA',
        credential: new W3cCredential({
          context: ['https://www.w3.org/2018/credentials/v1'],
          type: ['VerifiableCredential'],
          issuer: new W3cIssuer({ id: issuerDid }),
          credentialSubject: new W3cCredentialSubject({ id: holderDid, claims: { degree: { type: 'PhDDegree' } } }),
          issuanceDate: w3cDate(Date.now()),
        }),
        verificationMethod: `${issuerDid}#${DidKey.fromDid(issuerDid).publicJwk.fingerprint}`,
      })
      jwtCredentialRecord = W3cCredentialRecord.fromCredential(jwtCredential)
    })

    afterAll(async () => {
      await agent.shutdown()
    })

    const createPresentation = (proofTypes: { definition?: string[]; inputDescriptor?: string[] }) =>
      agent.dependencyManager.resolve(DifPresentationExchangeService).createPresentation(agent.context, {
        presentationDefinition: {
          id: 'ldp-definition',
          format: proofTypes.definition ? { ldp_vc: { proof_type: proofTypes.definition } } : undefined,
          input_descriptors: [
            {
              id: 'ldp',
              format: proofTypes.inputDescriptor ? { ldp_vc: { proof_type: proofTypes.inputDescriptor } } : undefined,
              constraints: { fields: [{ path: ['$.type'] }] },
            },
          ],
        },
        credentialsForInputDescriptor: { ldp: [{ claimFormat: ClaimFormat.LdpVc, credentialRecord }] },
        challenge,
        domain,
      })

    test.each([
      ['without a proof_type restriction', {}],
      [
        'with proof_type 2018 and 2020 in the definition',
        { definition: ['Ed25519Signature2018', 'Ed25519Signature2020'] },
      ],
      ['with proof_type 2020 in the input descriptor', { inputDescriptor: ['Ed25519Signature2020'] }],
    ])('signs with Ed25519Signature2020 %s', async (_, proofTypes) => {
      const { verifiablePresentation } = await createPresentation(proofTypes)
      const presentation = verifiablePresentation as W3cJsonLdVerifiablePresentation

      expect(presentation.proof).toMatchObject({ type: 'Ed25519Signature2020', verificationMethod: holderKid })
      const verification = await agent.w3cCredentials.verifyPresentation({ presentation, challenge, domain })
      expect(verification.isValid).toBe(true)
    })

    test('creates a jwt_vp that validatePresentation accepts', async () => {
      const service = agent.dependencyManager.resolve(DifPresentationExchangeService)
      const presentationDefinition: DifPresentationExchangeDefinitionV2 = {
        id: 'jwt-definition',
        input_descriptors: [
          {
            id: 'phd',
            constraints: {
              fields: [
                { path: ['$.vc.credentialSubject.degree.type'], filter: { type: 'string', const: 'PhDDegree' } },
              ],
            },
          },
        ],
      }

      const { verifiablePresentation } = await service.createPresentation(agent.context, {
        presentationDefinition,
        credentialsForInputDescriptor: {
          phd: [{ claimFormat: ClaimFormat.JwtVc, credentialRecord: jwtCredentialRecord }],
        },
        challenge,
        domain,
      })

      expect(verifiablePresentation).toBeInstanceOf(W3cJwtVerifiablePresentation)
      expect(() => service.validatePresentation(presentationDefinition, verifiablePresentation)).not.toThrow()
      const verification = await agent.w3cCredentials.verifyPresentation({
        presentation: verifiablePresentation as W3cJwtVerifiablePresentation,
        challenge,
        domain,
      })
      expect(verification.isValid).toBe(true)
    })

    test.each([
      ['in the definition', { definition: ['Ed25519Signature2018'] }],
      ['in the input descriptor', { inputDescriptor: ['Ed25519Signature2018'] }],
    ])('throws before signing when only Ed25519Signature2018 is allowed %s', async (_, proofTypes) => {
      await expect(createPresentation(proofTypes)).rejects.toThrow(
        /No possible signature suite found for the given verification method\.\nVerification method type: Ed25519VerificationKey2020/
      )
    })
  })
})
