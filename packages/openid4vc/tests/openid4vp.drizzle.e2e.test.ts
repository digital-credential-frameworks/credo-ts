import {
  ClaimFormat,
  DateOnly,
  type DcqlQuery,
  type GetTrustedIssuersForVerification,
  Kms,
  MdocDeviceResponse,
  MdocRecord,
  parseDid,
  type SdJwtVc,
  SdJwtVcRecord,
  type VerificationSigner,
  W3cCredential,
  W3cCredentialRecord,
  W3cCredentialSubject,
  W3cIssuer,
  w3cDate,
  X509Module,
  X509Service,
} from '@credo-ts/core'
import express, { type Express } from 'express'
import { InMemoryWalletModule } from '../../../tests/InMemoryWalletModule'
import { setupNockToExpress } from '../../../tests/nockToExpress'
import { DrizzleStorageModule } from '../../drizzle-storage/src'
import { openid4vcBundle } from '../../drizzle-storage/src/openid4vc/bundle'
import { tenantsBundle } from '../../drizzle-storage/src/tenants/bundle'
import {
  createDrizzlePostgresTestDatabase,
  type DrizzlePostgresTestDatabase,
  inMemoryDrizzleSqliteDatabase,
  pushDrizzleSchema,
} from '../../drizzle-storage/tests/testDatabase'
import { TenantsModule } from '../../tenants/src'
import {
  OpenId4VcModule,
  OpenId4VcVerificationSessionState,
  type OpenId4VcVerificationTypes,
  type OpenId4VcVerifierModuleConfigOptions,
} from '../src'

import type { AgentType, TenantType } from './utils'
import { createAgentFromModules, createTenantForAgent, waitForVerificationSessionRecordSubject } from './utils'
import { openBadgeDcqlQuery, universityDegreeDcqlQuery } from './utilsVp'

const serverPort = 1234
const baseUrl = `http://localhost:${serverPort}`
const verificationBaseUrl = `${baseUrl}/oid4vp`

// Create ISO 18013-5 compliant root and leaf certificates
const getNextMonth = () => {
  const now = new Date()
  let nextMonth = new Date(now.getFullYear(), now.getMonth() + 1, 1)
  if (now.getMonth() === 11) {
    nextMonth = new Date(now.getFullYear() + 1, 0, 1)
  }
  return nextMonth
}

describe('OpenID4VP 1.0 with drizzle storage', () => {
  let expressApp: Express
  let clearNock: () => void

  let holderPostgresDatabase: DrizzlePostgresTestDatabase

  let holder: AgentType<{
    openid4vc: OpenId4VcModule
    tenants: TenantsModule<{ openid4vc: OpenId4VcModule }>
  }>
  let holder1: TenantType

  let verifier: AgentType<{
    openid4vc: OpenId4VcModule<undefined, OpenId4VcVerifierModuleConfigOptions>
    tenants: TenantsModule<{ openid4vc: OpenId4VcModule<undefined, OpenId4VcVerifierModuleConfigOptions> }>
  }>
  let verifier1: TenantType
  let verifier2: TenantType

  let holderDrizzleModule: DrizzleStorageModule
  let verifierDrizzleModule: DrizzleStorageModule

  beforeAll(async () => {
    holderPostgresDatabase = await createDrizzlePostgresTestDatabase()
    holderDrizzleModule = new DrizzleStorageModule({
      database: holderPostgresDatabase.drizzle,
      bundles: [openid4vcBundle, tenantsBundle],
    })

    // Use SQLite for verifier
    verifierDrizzleModule = new DrizzleStorageModule({
      database: await inMemoryDrizzleSqliteDatabase(),
      bundles: [openid4vcBundle, tenantsBundle],
    })

    await pushDrizzleSchema(holderDrizzleModule)
    await pushDrizzleSchema(verifierDrizzleModule)
  })

  beforeEach(async () => {
    expressApp = express()

    holder = (await createAgentFromModules(
      {
        openid4vc: new OpenId4VcModule(),
        inMemory: new InMemoryWalletModule({ enableStorage: false }),
        holderDrizzleModule,
        tenants: new TenantsModule(),
        x509: new X509Module({
          trustedCertificates: [
            `-----BEGIN CERTIFICATE-----
MIIBdTCCARugAwIBAgIUHsSmbGuWAVZVXjqoidqAVClGx4YwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQR2VybWFuIFJlZ2lzdHJhcjAeFw0yNTAzMzAxOTU4NTFaFw0y
NjAzMzAxOTU4NTFaMBsxGTAXBgNVBAMMEEdlcm1hbiBSZWdpc3RyYXIwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAASQWCESFd0Ywm9sK87XxqxDP4wOAadEKgcZFVX7
npe3ALFkbjsXYZJsTGhVp0+B5ZtUao2NsyzJCKznPwTz2wJcoz0wOzAaBgNVHREE
EzARgg9mdW5rZS13YWxsZXQuZGUwHQYDVR0OBBYEFMxnKLkGifbTKrxbGXcFXK6R
FQd3MAoGCCqGSM49BAMCA0gAMEUCIQD4RiLJeuVDrEHSvkPiPfBvMxAXRC6PuExo
pUGCFdfNLQIgHGSa5u5ZqUtCrnMiaEageO71rjzBlov0YUH4+6ELioY=
-----END CERTIFICATE-----`,
          ],
        }),
      },
      '96213c3d7fc8d4d6754c7a0fd969598e',
      global.fetch
    )) as unknown as typeof holder
    holder1 = await createTenantForAgent(holder.agent, 'hTenant1')

    verifier = (await createAgentFromModules(
      {
        openid4vc: new OpenId4VcModule({
          app: expressApp,
          verifier: {
            baseUrl: verificationBaseUrl,
          },
        }),
        inMemory: new InMemoryWalletModule({ enableStorage: false }),
        verifierDrizzleModule,
        tenants: new TenantsModule(),
      },
      '96213c3d7fc8d4d6754c7a0fd969598f',
      global.fetch
    )) as unknown as typeof verifier
    verifier1 = await createTenantForAgent(verifier.agent, 'vTenant1')
    verifier2 = await createTenantForAgent(verifier.agent, 'vTenant2')

    clearNock = setupNockToExpress(baseUrl, expressApp)
  })

  afterEach(async () => {
    clearNock()

    await holder.agent.shutdown()
    await verifier.agent.shutdown()

    // Should we add a public/higher level method to the Credo API to delete the root agent?
    await holder.agent.dependencyManager.deleteAgentContext(holder.agent.context)
    await verifier.agent.dependencyManager.deleteAgentContext(verifier.agent.context)
  })

  afterAll(async () => {
    await holderPostgresDatabase.teardown()
  })

  it('e2e flow with tenants, verifier endpoints verifying a jwt-vc', async () => {
    const holderTenant = await holder.agent.modules.tenants.getTenantAgent({ tenantId: holder1.tenantId })
    const verifierTenant1 = await verifier.agent.modules.tenants.getTenantAgent({ tenantId: verifier1.tenantId })
    const verifierTenant2 = await verifier.agent.modules.tenants.getTenantAgent({ tenantId: verifier2.tenantId })

    const openIdVerifierTenant1 = await verifierTenant1.openid4vc.verifier.createVerifier()
    const openIdVerifierTenant2 = await verifierTenant2.openid4vc.verifier.createVerifier()

    const signedCredential1 = await verifier.agent.w3cCredentials.signCredential({
      format: ClaimFormat.JwtVc,
      credential: new W3cCredential({
        type: ['VerifiableCredential', 'OpenBadgeCredential'],
        issuer: new W3cIssuer({ id: verifier.did }),
        credentialSubject: new W3cCredentialSubject({ id: holder1.did }),
        issuanceDate: w3cDate(Date.now()),
      }),
      alg: Kms.KnownJwaSignatureAlgorithms.EdDSA,
      verificationMethod: verifier.verificationMethod.id,
    })

    const signedCredential2 = await verifier.agent.w3cCredentials.signCredential({
      format: ClaimFormat.JwtVc,
      credential: new W3cCredential({
        type: ['VerifiableCredential', 'UniversityDegreeCredential'],
        issuer: new W3cIssuer({ id: verifier.did }),
        credentialSubject: new W3cCredentialSubject({ id: holder1.did }),
        issuanceDate: w3cDate(Date.now()),
      }),
      alg: Kms.KnownJwaSignatureAlgorithms.EdDSA,
      verificationMethod: verifier.verificationMethod.id,
    })

    await holderTenant.w3cCredentials.store({ record: W3cCredentialRecord.fromCredential(signedCredential1) })
    await holderTenant.w3cCredentials.store({ record: W3cCredentialRecord.fromCredential(signedCredential2) })

    const { authorizationRequest: authorizationRequestUri1, verificationSession: verificationSession1 } =
      await verifierTenant1.openid4vc.verifier.createAuthorizationRequest({
        verifierId: openIdVerifierTenant1.verifierId,
        requestSigner: {
          method: 'did',
          didUrl: verifier1.verificationMethod.id,
        },
        dcql: {
          query: openBadgeDcqlQuery,
        },
        version: 'v1',
      })

    expect(authorizationRequestUri1).toEqual(
      `openid4vp://?client_id=decentralized_identifier%3A${encodeURIComponent(verifier1.did)}&request_uri=${encodeURIComponent(
        verificationSession1.authorizationRequestUri as string
      )}`
    )

    const { authorizationRequest: authorizationRequestUri2, verificationSession: verificationSession2 } =
      await verifierTenant2.openid4vc.verifier.createAuthorizationRequest({
        requestSigner: {
          method: 'did',
          didUrl: verifier2.verificationMethod.id,
        },
        dcql: {
          query: universityDegreeDcqlQuery,
        },
        verifierId: openIdVerifierTenant2.verifierId,
        version: 'v1',
      })

    expect(authorizationRequestUri2).toEqual(
      `openid4vp://?client_id=decentralized_identifier%3A${encodeURIComponent(verifier2.did)}&request_uri=${encodeURIComponent(
        verificationSession2.authorizationRequestUri as string
      )}`
    )

    await verifierTenant1.endSession()
    await verifierTenant2.endSession()

    const resolvedProofRequest1 =
      await holderTenant.openid4vc.holder.resolveOpenId4VpAuthorizationRequest(authorizationRequestUri1)

    expect(resolvedProofRequest1.dcql?.queryResult).toMatchObject({
      can_be_satisfied: true,
      credential_matches: {
        OpenBadgeCredentialDescriptor: {
          success: true,
          valid_credentials: [
            {
              record: {
                credentialInstances: [
                  {
                    credential: expect.stringContaining('ey'),
                  },
                ],
              },
            },
          ],
        },
      },
    })

    // biome-ignore lint/suspicious/noExplicitAny: no explanation
    const validCredential: any =
      resolvedProofRequest1.dcql?.queryResult.credential_matches.OpenBadgeCredentialDescriptor.valid_credentials?.[0]

    expect((validCredential.record as W3cCredentialRecord).firstCredential.type).toEqual([
      'VerifiableCredential',
      'OpenBadgeCredential',
    ])

    const resolvedProofRequest2 =
      await holderTenant.openid4vc.holder.resolveOpenId4VpAuthorizationRequest(authorizationRequestUri2)

    expect(resolvedProofRequest2.dcql?.queryResult).toMatchObject({
      can_be_satisfied: true,
      credential_matches: {
        UniversityDegree: {
          success: true,
          valid_credentials: [
            {
              record: {
                credentialInstances: [
                  {
                    credential: expect.stringContaining('ey'),
                  },
                ],
              },
            },
          ],
        },
      },
    })

    // biome-ignore lint/suspicious/noExplicitAny: no explanation
    const validCredential2: any =
      resolvedProofRequest2.dcql?.queryResult.credential_matches.UniversityDegree.valid_credentials?.[0]

    expect((validCredential2.record as W3cCredentialRecord).firstCredential.type).toEqual([
      'VerifiableCredential',
      'UniversityDegreeCredential',
    ])

    if (!resolvedProofRequest1.dcql || !resolvedProofRequest2.dcql) {
      throw new Error('dcql not defined')
    }

    const selectedCredentials = holder.agent.openid4vc.holder.selectCredentialsForDcqlRequest(
      resolvedProofRequest1.dcql.queryResult
    )

    const { authorizationResponsePayload: authorizationREsponsePayload1, serverResponse: serverResponse1 } =
      await holderTenant.openid4vc.holder.acceptOpenId4VpAuthorizationRequest({
        authorizationRequestPayload: resolvedProofRequest1.authorizationRequestPayload,
        dcql: {
          credentials: selectedCredentials,
        },
      })

    expect(authorizationREsponsePayload1).toEqual({
      state: expect.any(String),
      vp_token: {
        OpenBadgeCredentialDescriptor: [expect.any(String)],
      },
    })
    expect(serverResponse1).toMatchObject({
      status: 200,
    })

    // The RP MUST validate that the aud (audience) Claim contains the value of the client_id
    // that the RP sent in the Authorization Request as an audience.
    // When the request has been signed, the value might be an HTTPS URL, or a Decentralized Identifier.
    const verifierTenant1_2 = await verifier.agent.modules.tenants.getTenantAgent({ tenantId: verifier1.tenantId })
    await waitForVerificationSessionRecordSubject(verifier.replaySubject, {
      contextCorrelationId: verifierTenant1_2.context.contextCorrelationId,
      state: OpenId4VcVerificationSessionState.ResponseVerified,
      verificationSessionId: verificationSession1.id,
    })

    const { dcql } = await verifierTenant1_2.openid4vc.verifier.getVerifiedAuthorizationResponse(
      verificationSession1.id
    )
    expect(dcql).toMatchObject({
      query: openBadgeDcqlQuery,
      presentations: {
        OpenBadgeCredentialDescriptor: [
          {
            verifiableCredential: [
              {
                type: ['VerifiableCredential', 'OpenBadgeCredential'],
                credentialSubject: {
                  id: holder1.did,
                },
              },
            ],
          },
        ],
      },
    })

    const selectedCredentials2 = holder.agent.openid4vc.holder.selectCredentialsForDcqlRequest(
      resolvedProofRequest2.dcql.queryResult
    )

    const { serverResponse: serverResponse2 } = await holderTenant.openid4vc.holder.acceptOpenId4VpAuthorizationRequest(
      {
        authorizationRequestPayload: resolvedProofRequest2.authorizationRequestPayload,
        dcql: {
          credentials: selectedCredentials2,
        },
      }
    )
    expect(serverResponse2).toMatchObject({
      status: 200,
    })

    // The RP MUST validate that the aud (audience) Claim contains the value of the client_id
    // that the RP sent in the Authorization Request as an audience.
    // When the request has been signed, the value might be an HTTPS URL, or a Decentralized Identifier.
    const verifierTenant2_2 = await verifier.agent.modules.tenants.getTenantAgent({ tenantId: verifier2.tenantId })
    await waitForVerificationSessionRecordSubject(verifier.replaySubject, {
      contextCorrelationId: verifierTenant2_2.context.contextCorrelationId,
      state: OpenId4VcVerificationSessionState.ResponseVerified,
      verificationSessionId: verificationSession2.id,
    })
    const { dcql: dcql2 } = await verifierTenant2_2.openid4vc.verifier.getVerifiedAuthorizationResponse(
      verificationSession2.id
    )

    expect(dcql2).toMatchObject({
      query: universityDegreeDcqlQuery,
      presentations: {
        UniversityDegree: [
          {
            verifiableCredential: [
              {
                type: ['VerifiableCredential', 'UniversityDegreeCredential'],
                credentialSubject: {
                  id: holder1.did,
                },
              },
            ],
          },
        ],
      },
    })
  })

  it('e2e flow with verifier endpoints verifying a mdoc and sd-jwt (jarm) (dcql) (transaction data)', async () => {
    const openIdVerifier = await verifier.agent.openid4vc.verifier.createVerifier()

    const signedSdJwtVc = await verifier.agent.sdJwtVc.sign({
      holder: { method: 'did', didUrl: holder.kid },
      issuer: {
        method: 'did',
        didUrl: verifier.kid,
      },
      payload: {
        vct: 'OpenBadgeCredential',
        university: 'innsbruck',
        degree: 'bachelor',
        name: 'John Doe',
      },
      disclosureFrame: {
        _sd: ['university', 'name'],
      },
    })
    await holder.agent.sdJwtVc.store({ record: SdJwtVcRecord.fromSdJwtVc(signedSdJwtVc) })

    const selfSignedCertificate = await X509Service.createCertificate(verifier.agent.context, {
      authorityKey: Kms.PublicJwk.fromPublicJwk(
        (await verifier.agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })).publicJwk
      ),
      issuer: {
        countryName: 'DE',
      },
    })

    verifier.agent.x509.config.setTrustedCertificates([selfSignedCertificate.toString('pem')])

    const parsedDid = parseDid(verifier.kid)
    if (!parsedDid.fragment) {
      throw new Error(`didUrl '${parsedDid.didUrl}' does not contain a '#'. Unable to derive key from did document.`)
    }

    const holderKey = Kms.PublicJwk.fromPublicJwk(
      (
        await holder.agent.kms.createKey({
          type: {
            kty: 'EC',
            crv: 'P-256',
          },
        })
      ).publicJwk
    )

    const date = new DateOnly(new DateOnly().toISOString())

    const signedMdoc = await verifier.agent.mdoc.sign({
      docType: 'org.eu.university',
      validityInfo: { validUntil: getNextMonth() },
      holderKey,
      issuerCertificate: selfSignedCertificate,
      namespaces: {
        'eu.europa.ec.eudi.pid.1': {
          university: 'innsbruck',
          degree: 'bachelor',
          date: date,
          name: 'John Doe',
          not: 'disclosed',
        },
      },
    })

    const certificate = await verifier.agent.x509.createCertificate({
      authorityKey: Kms.PublicJwk.fromPublicJwk(
        (await verifier.agent.kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })).publicJwk
      ),
      issuer: { commonName: 'Test' },
      extensions: {
        subjectAlternativeName: {
          name: [{ type: 'dns', value: 'localhost' }],
        },
      },
    })

    const rawCertificate = certificate.toString('base64')
    signedMdoc.deviceKeyId = holderKey.keyId
    await holder.agent.mdoc.store({
      record: MdocRecord.fromMdoc(signedMdoc),
    })

    holder.agent.x509.config.addTrustedCertificate(rawCertificate)
    verifier.agent.x509.config.addTrustedCertificate(rawCertificate)

    const trustedIssuersQueryIds: Array<string | undefined> = []
    const getTrustedIssuersForVerification: GetTrustedIssuersForVerification<
      VerificationSigner,
      OpenId4VcVerificationTypes
    > = async (_agentContext, { verification }) => {
      if (verification.type === 'openId4VpCredential') {
        trustedIssuersQueryIds.push(verification.dcql?.credentialQueryId)
      }

      // Fall back to the trusted certificates configured above
      return undefined
    }
    verifier.agent.context.config.setTrustedIssuersForVerification(getTrustedIssuersForVerification)

    const dcqlQuery = {
      credentials: [
        {
          id: 'university',
          format: ClaimFormat.MsoMdoc,
          meta: { doctype_value: 'org.eu.university' },
          claims: [
            { path: ['eu.europa.ec.eudi.pid.1', 'name'] },
            { path: ['eu.europa.ec.eudi.pid.1', 'degree'] },
            { path: ['eu.europa.ec.eudi.pid.1', 'date'] },
          ],
        },
        {
          id: 'OpenBadgeCredentialDescriptor',
          format: 'dc+sd-jwt',
          meta: { vct_values: ['OpenBadgeCredential'] },
          claims: [{ path: ['university'] }],
        },
      ],
    } satisfies DcqlQuery

    const { authorizationRequest, verificationSession } =
      await verifier.agent.openid4vc.verifier.createAuthorizationRequest({
        responseMode: 'direct_post.jwt',
        verifierId: openIdVerifier.verifierId,
        requestSigner: {
          method: 'x5c',
          x5c: [certificate],
        },
        dcql: {
          query: dcqlQuery,
        },
        transactionData: [
          {
            type: 'OpenBadgeTx',
            credential_ids: ['OpenBadgeCredentialDescriptor'],
            transaction_data_hashes_alg: ['sha-256'],
          },
        ],
        version: 'v1',
      })

    const resolvedAuthorizationRequest =
      await holder.agent.openid4vc.holder.resolveOpenId4VpAuthorizationRequest(authorizationRequest)

    expect(resolvedAuthorizationRequest.dcql).toEqual({
      queryResult: {
        credentials: [
          {
            multiple: false,
            require_cryptographic_holder_binding: true,
            id: 'university',
            format: 'mso_mdoc',
            claims: [
              { path: ['eu.europa.ec.eudi.pid.1', 'name'] },
              { path: ['eu.europa.ec.eudi.pid.1', 'degree'] },
              { path: ['eu.europa.ec.eudi.pid.1', 'date'] },
            ],
            meta: { doctype_value: 'org.eu.university' },
          },
          {
            multiple: false,
            require_cryptographic_holder_binding: true,
            id: 'OpenBadgeCredentialDescriptor',
            format: 'dc+sd-jwt',
            claims: [{ path: ['university'] }],
            meta: { vct_values: ['OpenBadgeCredential'] },
          },
        ],
        can_be_satisfied: true,
        credential_matches: {
          university: {
            credential_query_id: 'university',
            success: true,
            failed_credentials: expect.any(Array),
            valid_credentials: [
              {
                trusted_authorities: {
                  success: true,
                },
                record: expect.any(MdocRecord),
                input_credential_index: 0,
                success: true,
                meta: {
                  success: true,
                  output: {
                    doctype: 'org.eu.university',
                    credential_format: 'mso_mdoc',
                    cryptographic_holder_binding: true,
                  },
                },
                claims: {
                  success: true,
                  failed_claim_sets: undefined,
                  failed_claims: undefined,
                  valid_claims: expect.any(Array),
                  valid_claim_sets: [
                    {
                      claim_set_index: undefined,
                      success: true,
                      valid_claim_indexes: [0, 1, 2],
                      output: {
                        'eu.europa.ec.eudi.pid.1': {
                          name: 'John Doe',
                          degree: 'bachelor',
                          date,
                        },
                      },
                    },
                  ],
                },
              },
            ],
          },
          OpenBadgeCredentialDescriptor: {
            success: true,
            credential_query_id: 'OpenBadgeCredentialDescriptor',
            failed_credentials: expect.any(Array),

            valid_credentials: [
              {
                record: expect.any(SdJwtVcRecord),
                input_credential_index: 1,
                success: true,
                trusted_authorities: { success: true },
                meta: {
                  output: {
                    credential_format: 'dc+sd-jwt',
                    vct: 'OpenBadgeCredential',
                    cryptographic_holder_binding: true,
                  },
                  success: true,
                },
                claims: {
                  success: true,
                  failed_claim_sets: undefined,
                  failed_claims: undefined,
                  valid_claims: [
                    {
                      output: {
                        university: 'innsbruck',
                      },
                      claim_index: 0,
                      claim_id: undefined,
                      success: true,
                    },
                  ],
                  valid_claim_sets: [
                    {
                      claim_set_index: undefined,
                      valid_claim_indexes: [0],
                      success: true,
                      disclosed_paths: [['vct'], ['degree'], ['cnf'], ['iss'], ['iat'], ['university']],
                      output: {
                        cnf: {
                          kid: 'did:key:z6MkpGR4gs4Rc3Zph4vj8wRnjnAxgAPSxcR8MAVKutWspQzc#z6MkpGR4gs4Rc3Zph4vj8wRnjnAxgAPSxcR8MAVKutWspQzc',
                        },
                        degree: 'bachelor',
                        iat: expect.any(Number),
                        iss: 'did:key:z6MktiQQEqm2yapXBDt1WEVB3dqgvyzi96FuFANYmrgTrKV9',
                        university: 'innsbruck',
                        vct: 'OpenBadgeCredential',
                      },
                    },
                  ],
                },
              },
            ],
          },
        },
        credential_sets: undefined,
      },
    })

    if (!resolvedAuthorizationRequest.dcql) {
      throw new Error('Dcql not defined')
    }

    const selectedCredentials = holder.agent.openid4vc.holder.selectCredentialsForDcqlRequest(
      resolvedAuthorizationRequest.dcql.queryResult
    )

    const { serverResponse, authorizationResponsePayload } =
      await holder.agent.openid4vc.holder.acceptOpenId4VpAuthorizationRequest({
        authorizationRequestPayload: resolvedAuthorizationRequest.authorizationRequestPayload,
        dcql: {
          credentials: selectedCredentials,
        },
        transactionData: [{ credentialId: 'OpenBadgeCredentialDescriptor' }],
      })

    // path_nested should not be used for sd-jwt
    expect(authorizationResponsePayload.presentation_submission).toBeUndefined()
    expect(authorizationResponsePayload).toEqual({ state: expect.any(String), vp_token: expect.any(Object) })
    expect(serverResponse).toMatchObject({ status: 200 })

    // The RP MUST validate that the aud (audience) Claim contains the value of the client_id
    // that the RP sent in the Authorization Request as an audience.
    // When the request has been signed, the value might be an HTTPS URL, or a Decentralized Identifier.
    await waitForVerificationSessionRecordSubject(verifier.replaySubject, {
      contextCorrelationId: verifier.agent.context.contextCorrelationId,
      state: OpenId4VcVerificationSessionState.ResponseVerified,
      verificationSessionId: verificationSession.id,
    })

    const { dcql, transactionData } = await verifier.agent.openid4vc.verifier.getVerifiedAuthorizationResponse(
      verificationSession.id
    )

    expect(trustedIssuersQueryIds.sort()).toEqual(['OpenBadgeCredentialDescriptor', 'university'])

    expect(transactionData).toEqual([
      {
        credentialId: 'OpenBadgeCredentialDescriptor',
        decoded: {
          credential_ids: ['OpenBadgeCredentialDescriptor'],
          transaction_data_hashes_alg: ['sha-256'],
          type: 'OpenBadgeTx',
        },
        encoded:
          'eyJ0eXBlIjoiT3BlbkJhZGdlVHgiLCJjcmVkZW50aWFsX2lkcyI6WyJPcGVuQmFkZ2VDcmVkZW50aWFsRGVzY3JpcHRvciJdLCJ0cmFuc2FjdGlvbl9kYXRhX2hhc2hlc19hbGciOlsic2hhLTI1NiJdfQ',
        presentations: [
          {
            presentationHashIndex: 0,
            hash: 'XwyVd7wFREdVWLpni5QNHggNWXo2J4Ln58t2_ecJ73s',
            hashAlg: 'sha-256',
          },
        ],
        transactionDataIndex: 0,
      },
    ])
    const sdJwtPresentation = dcql?.presentations.OpenBadgeCredentialDescriptor?.[0] as SdJwtVc

    expect(sdJwtPresentation.kbJwt?.payload).toMatchObject({
      transaction_data_hashes: ['XwyVd7wFREdVWLpni5QNHggNWXo2J4Ln58t2_ecJ73s'],
      transaction_data_hashes_alg: 'sha-256',
    })
    expect(sdJwtPresentation.prettyClaims).toEqual({
      vct: 'OpenBadgeCredential',
      degree: 'bachelor',
      cnf: expect.any(Object),
      iss: 'did:key:z6MktiQQEqm2yapXBDt1WEVB3dqgvyzi96FuFANYmrgTrKV9',
      iat: expect.any(Number),
      university: 'innsbruck', // TODO: I Think this should be disclosed
    })

    const presentation = dcql?.presentations.university?.[0] as MdocDeviceResponse
    expect(presentation.deviceResponse.documents).toHaveLength(1)

    expect(presentation.issuerClaims).toEqual({
      'org.eu.university': {
        'eu.europa.ec.eudi.pid.1': {
          date,
          name: 'John Doe',
          degree: 'bachelor',
        },
      },
    })
  })
})
