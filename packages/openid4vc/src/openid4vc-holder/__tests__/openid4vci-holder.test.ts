import '@askar-ts/nodejs'
import {
  Agent,
  ClaimFormat,
  DidKey,
  type KeyDidCreateOptions,
  Kms,
  MdocRecord,
  SdJwtVcRecord,
  TypedArrayEncoder,
  W3cCredential,
  W3cCredentialRecord,
  W3cCredentialSubject,
  W3cIssuer,
  W3cV2Credential,
  W3cV2CredentialRecord,
  W3cV2CredentialSubject,
  W3cV2Issuer,
  w3cDate,
} from '@credo-ts/core'
import { Openid4vciVersion } from '@openid4vc/openid4vci'
import nock from 'nock'
import { InMemoryWalletModule } from '../../../../../tests/InMemoryWalletModule'
import { transformPrivateKeyToPrivateJwk } from '../../../../askar/src'
import { agentDependencies } from '../../../../node/src'
import { OpenId4VcModule } from '../../OpenId4VcModule'
import {
  OpenId4VcCredentialFormatProfile,
  type OpenId4VciCredentialConfigurationSupportedWithFormats,
} from '../../shared'
import { OpenId4VciHolderService } from '../OpenId4VciHolderService'

const holder = new Agent({
  config: {},
  dependencies: agentDependencies,
  modules: {
    openid4vc: new OpenId4VcModule(),
    inMemory: new InMemoryWalletModule(),
  },
})

describe('OpenId4VcHolder', () => {
  let _holderKey: Kms.PublicJwk
  let holderDid: string
  let holderVerificationMethod: string

  beforeEach(async () => {
    await holder.initialize()

    const key = await holder.kms.importKey({
      privateJwk: transformPrivateKeyToPrivateJwk({
        privateKey: TypedArrayEncoder.fromUtf8String('96213c3d7fc8d4d6754c7a0fd969598e'),
        type: {
          kty: 'OKP',
          crv: 'Ed25519',
        },
      }).privateJwk,
    })
    _holderKey = Kms.PublicJwk.fromPublicJwk(key.publicJwk)

    const {
      didState: { did },
    } = await holder.dids.create<KeyDidCreateOptions>({
      method: 'key',
      options: {
        keyId: key.keyId,
      },
    })

    if (!did) throw new Error('expected did')

    const holderDidKey = DidKey.fromDid(did)
    holderDid = holderDidKey.did
    holderVerificationMethod = `${holderDidKey.did}#${holderDidKey.publicJwk.fingerprint}`
  })

  afterEach(async () => {
    await holder.shutdown()
  })

  it('rejects a credential issuer that uses OpenID4VCI draft 11', async () => {
    const credentialIssuer = 'https://draft-11-issuer.example.com'
    nock(credentialIssuer)
      .get('/.well-known/openid-credential-issuer')
      .reply(200, {
        credential_issuer: credentialIssuer,
        credential_endpoint: `${credentialIssuer}/credential`,
        token_endpoint: `${credentialIssuer}/token`,
        credentials_supported: [
          { id: 'UniversityDegree', format: 'jwt_vc_json', types: ['VerifiableCredential', 'UniversityDegree'] },
        ],
      })
      .get('/.well-known/oauth-authorization-server')
      .reply(404)
      .get('/.well-known/openid-configuration')
      .reply(404)

    await expect(holder.openid4vc.holder.resolveIssuerMetadata(credentialIssuer)).rejects.toThrow(
      `Credential issuer '${credentialIssuer}' uses OpenID4VCI draft 11, but only OpenID4VCI 1.0 is supported`
    )
    nock.cleanAll()
  })

  describe('proof of possession requirements', () => {
    const getSupportedSignatureAlgorithms = (proofSigningAlgValuesSupported: string[]) => {
      const holderService = holder.dependencyManager.resolve(OpenId4VciHolderService)

      // biome-ignore lint/complexity/useLiteralKeys: bracket access calls the private method with its real types
      return holderService['getProofOfPossessionRequirements'](holder.context, {
        credentialToRequest: {
          id: 'ldpVc',
          configuration: {
            format: OpenId4VcCredentialFormatProfile.LdpVc,
            credential_definition: { '@context': [], type: ['VerifiableCredential'] },
            proof_types_supported: { jwt: { proof_signing_alg_values_supported: proofSigningAlgValuesSupported } },
          },
        },
        possibleProofOfPossessionSignatureAlgorithms: ['EdDSA', 'ES256'],
      }).proofTypes.jwt?.supportedSignatureAlgorithms
    }

    it('rejects an SD-JWT VC credential configuration with format vc+sd-jwt before requesting any credential', async () => {
      const proofTypesSupported = { jwt: { proof_signing_alg_values_supported: ['EdDSA'] } }
      const credentialConfigurationsSupported = {
        pid: {
          format: OpenId4VcCredentialFormatProfile.SdJwtDc,
          vct: 'Pid',
          proof_types_supported: proofTypesSupported,
        },
        legacySdJwtVc: {
          format: OpenId4VcCredentialFormatProfile.SdJwtW3cVc,
          vct: 'UniversityDegreeCredential',
          proof_types_supported: proofTypesSupported,
        },
      } satisfies Record<string, OpenId4VciCredentialConfigurationSupportedWithFormats>
      const credentialBindingResolver = vi.fn()

      await expect(
        holder.openid4vc.holder.requestCredentials({
          resolvedCredentialOffer: {
            metadata: {
              credentialIssuer: {
                credential_issuer: 'https://issuer.example.com',
                credential_endpoint: 'https://issuer.example.com/credential',
                credential_configurations_supported: credentialConfigurationsSupported,
              },
              authorizationServers: [],
              knownCredentialConfigurations: credentialConfigurationsSupported,
              originalDraftVersion: Openid4vciVersion.V1,
            },
            credentialOfferPayload: {
              credential_issuer: 'https://issuer.example.com',
              credential_configuration_ids: Object.keys(credentialConfigurationsSupported),
            },
            offeredCredentialConfigurations: credentialConfigurationsSupported,
          },
          accessToken: 'access-token',
          cNonce: 'c-nonce',
          credentialBindingResolver,
        })
      ).rejects.toThrow("Requested credential with id 'legacySdJwtVc' has format 'vc+sd-jwt' with a 'vct'.")
      // The 'dc+sd-jwt' credential, which comes first, is not requested
      expect(credentialBindingResolver).not.toHaveBeenCalled()
    })

    it.each([
      [['Ed25519Signature2018'], ['EdDSA']],
      [['Ed25519Signature2020'], ['EdDSA']],
      [['Ed25519Signature2018', 'Ed25519Signature2020'], ['EdDSA']],
      [['EcdsaSecp256r1Signature2019'], []],
    ])('keeps the algorithms for which a suite with an ldp_vc proof type in %j exists', (proofTypes, algorithms) => {
      expect(getSupportedSignatureAlgorithms(proofTypes)).toEqual(algorithms)
    })
  })

  describe('type of an issued credential', () => {
    afterEach(() => {
      nock.cleanAll()
      holder.x509.config.setTrustedCertificates(undefined)
    })

    const handleCredentialResponse = (
      {
        credential,
        jwkThumbprintKmsKeyIdMapping,
      }: { credential: string | Record<string, unknown>; jwkThumbprintKmsKeyIdMapping?: Record<string, string> },
      credentialConfiguration: OpenId4VciCredentialConfigurationSupportedWithFormats
    ) => {
      const holderService = holder.dependencyManager.resolve(OpenId4VciHolderService)

      // biome-ignore lint/complexity/useLiteralKeys: bracket access calls the private method with its real types
      return holderService['handleCredentialResponse'](
        holder.context,
        { credentials: [{ credential }] },
        {
          verifyCredentialStatus: false,
          format: credentialConfiguration.format as OpenId4VcCredentialFormatProfile,
          credentialConfigurationId: 'configurationId',
          credentialConfiguration,
          jwkThumbprintKmsKeyIdMapping,
        }
      )
    }

    it.each([
      ['a credential', { credential: 'ey.ey.S' }, "Credential response returned no 'credentials' parameter."],
      [
        'credentials as strings',
        { credentials: ['ey.ey.S'] },
        "Credential response 'credentials' entries must be objects with a 'credential' parameter.",
      ],
    ])('rejects a credential response from an OpenID4VCI draft with %s', async (_, credentialResponse, error) => {
      const holderService = holder.dependencyManager.resolve(OpenId4VciHolderService)

      await expect(
        // biome-ignore lint/complexity/useLiteralKeys: bracket access calls the private method with its real types
        holderService['handleCredentialResponse'](holder.context, credentialResponse, {
          verifyCredentialStatus: false,
          format: OpenId4VcCredentialFormatProfile.SdJwtDc,
          credentialConfigurationId: 'configurationId',
          credentialConfiguration: { format: OpenId4VcCredentialFormatProfile.SdJwtDc, vct: 'Vct' },
        })
      ).rejects.toThrow(error)
    })

    it('accepts a jwt_vc_json credential for its credential configuration, and rejects it for another type', async () => {
      const issuerKey = await holder.kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
      const {
        didState: { did: issuerDid },
      } = await holder.dids.create<KeyDidCreateOptions>({ method: 'key', options: { keyId: issuerKey.keyId } })
      if (!issuerDid) throw new Error('expected did')
      const issuerDidKey = DidKey.fromDid(issuerDid)

      const { encoded } = await holder.w3cCredentials.signCredential({
        format: ClaimFormat.JwtVc,
        credential: new W3cCredential({
          type: ['VerifiableCredential', 'BarCredential'],
          issuer: new W3cIssuer({ id: issuerDidKey.did }),
          credentialSubject: new W3cCredentialSubject({ id: holderDid, claims: { number: '123456789' } }),
          issuanceDate: w3cDate(Date.now()),
        }),
        verificationMethod: `${issuerDidKey.did}#${issuerDidKey.publicJwk.fingerprint}`,
        alg: Kms.KnownJwaSignatureAlgorithms.EdDSA,
      })

      await expect(
        handleCredentialResponse(
          { credential: encoded },
          {
            format: OpenId4VcCredentialFormatProfile.JwtVcJson,
            credential_definition: { type: ['VerifiableCredential', 'BarCredential'] },
          }
        )
      ).resolves.toMatchObject({ record: expect.any(W3cCredentialRecord) })
      await expect(
        handleCredentialResponse(
          { credential: encoded },
          {
            proof_types_supported: {
              jwt: { proof_signing_alg_values_supported: ['EdDSA', 'ES256', 'ES256K'] },
            },
            format: OpenId4VcCredentialFormatProfile.JwtVcJson,
            credential_definition: { type: ['VerifiableCredential', 'FooCredential'] },
          }
        )
      ).rejects.toThrow(
        "Expected the credential type to include each type of the credential configuration, 'VerifiableCredential', 'FooCredential', received 'VerifiableCredential', 'BarCredential'."
      )
    })

    it('accepts an ldp_vc credential for its credential configuration, and rejects it for another type', async () => {
      const { encoded } = await holder.w3cCredentials.signCredential({
        format: ClaimFormat.LdpVc,
        credential: new W3cCredential({
          type: ['VerifiableCredential'],
          issuer: new W3cIssuer({ id: holderDid }),
          credentialSubject: new W3cCredentialSubject({ id: holderDid }),
          issuanceDate: w3cDate(Date.now()),
        }),
        verificationMethod: holderVerificationMethod,
      })
      const credential = { credential: encoded as Record<string, unknown> }

      await expect(
        handleCredentialResponse(credential, {
          format: OpenId4VcCredentialFormatProfile.LdpVc,
          credential_definition: {
            '@context': ['https://www.w3.org/2018/credentials/v1'],
            type: ['VerifiableCredential'],
          },
        })
      ).resolves.toMatchObject({ record: expect.any(W3cCredentialRecord) })
      await expect(
        handleCredentialResponse(credential, {
          format: OpenId4VcCredentialFormatProfile.LdpVc,
          credential_definition: {
            '@context': ['https://www.w3.org/2018/credentials/v1'],
            type: ['VerifiableCredential', 'OpenBadgeCredential'],
          },
        })
      ).rejects.toThrow(
        "Expected the credential type to include each type of the credential configuration, 'VerifiableCredential', 'OpenBadgeCredential', received 'VerifiableCredential'."
      )
    })

    it('accepts a W3C vc+sd-jwt credential for its credential configuration, and rejects it for another type', async () => {
      const { encoded } = await holder.w3cV2Credentials.signCredential({
        format: ClaimFormat.SdJwtW3cVc,
        credential: new W3cV2Credential({
          type: ['VerifiableCredential', 'OpenBadgeCredential'],
          issuer: new W3cV2Issuer({ id: holderDid }),
          credentialSubject: new W3cV2CredentialSubject({ id: holderDid }),
          validFrom: w3cDate(Date.now()),
        }),
        verificationMethod: holderVerificationMethod,
        alg: Kms.KnownJwaSignatureAlgorithms.EdDSA,
      })

      await expect(
        handleCredentialResponse(
          { credential: encoded },
          {
            format: OpenId4VcCredentialFormatProfile.SdJwtW3cVc,
            credential_definition: { type: ['VerifiableCredential', 'OpenBadgeCredential'] },
          }
        )
      ).resolves.toMatchObject({ record: expect.any(W3cV2CredentialRecord) })
      await expect(
        handleCredentialResponse(
          { credential: encoded },
          {
            format: OpenId4VcCredentialFormatProfile.SdJwtW3cVc,
            credential_definition: { type: ['VerifiableCredential', 'UniversityDegreeCredential'] },
          }
        )
      ).rejects.toThrow(
        "Expected the credential type to include each type of the credential configuration, 'VerifiableCredential', 'UniversityDegreeCredential', received 'VerifiableCredential', 'OpenBadgeCredential'."
      )
    })

    it('accepts an mdoc for its credential configuration, and rejects it for another doctype', async () => {
      const issuerCertificate = await holder.x509.createCertificate({
        authorityKey: Kms.PublicJwk.fromPublicJwk(
          (await holder.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })).publicJwk
        ),
        issuer: 'C=NL',
      })
      holder.x509.config.setTrustedCertificates([issuerCertificate])

      const deviceKey = Kms.PublicJwk.fromPublicJwk(
        (await holder.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })).publicJwk
      )
      const mdoc = await holder.mdoc.sign({
        docType: 'org.iso.18013.5.1.mDL',
        validityInfo: { validUntil: new Date(Date.now() + 60 * 60 * 1000) },
        holderKey: deviceKey,
        issuerCertificate,
        namespaces: { 'org.iso.18013.5.1': { given_name: 'Jane' } },
      })
      const credential = {
        credential: mdoc.base64Url,
        jwkThumbprintKmsKeyIdMapping: {
          [TypedArrayEncoder.toBase64(deviceKey.getJwkThumbprint())]: deviceKey.keyId,
        },
      }

      await expect(
        handleCredentialResponse(credential, {
          format: OpenId4VcCredentialFormatProfile.MsoMdoc,
          doctype: 'org.iso.18013.5.1.mDL',
        })
      ).resolves.toMatchObject({ record: expect.any(MdocRecord) })
      await expect(
        handleCredentialResponse(credential, {
          format: OpenId4VcCredentialFormatProfile.MsoMdoc,
          doctype: 'org.iso.23220.photoid.1',
        })
      ).rejects.toThrow(
        "Expected the credential doctype to be the doctype of the credential configuration, 'org.iso.23220.photoid.1', received 'org.iso.18013.5.1.mDL'."
      )
    })

    const pidConfiguration = {
      format: OpenId4VcCredentialFormatProfile.SdJwtDc,
      vct: 'https://example.com/pid',
    } satisfies OpenId4VciCredentialConfigurationSupportedWithFormats

    const signSdJwtVc = async (vct: string) => ({
      credential: (
        await holder.sdJwtVc.sign({
          payload: { vct },
          holder: { method: 'did', didUrl: holderVerificationMethod },
          issuer: { method: 'did', didUrl: holderVerificationMethod },
        })
      ).compact,
    })

    it('accepts an SD-JWT VC whose vct extends the vct of the credential configuration', async () => {
      nock('https://example.com')
        .get('/pid-extended')
        .reply(200, { vct: 'https://example.com/pid-extended', extends: pidConfiguration.vct })
        .get('/pid')
        .reply(200, { vct: pidConfiguration.vct })

      await expect(
        handleCredentialResponse(await signSdJwtVc('https://example.com/pid-extended'), pidConfiguration)
      ).resolves.toMatchObject({ record: expect.any(SdJwtVcRecord) })
    })

    it('rejects an SD-JWT VC with another vct than the credential configuration', async () => {
      nock('https://example.com').get('/other').reply(200, { vct: 'https://example.com/other' })

      await expect(
        handleCredentialResponse(await signSdJwtVc('https://example.com/other'), pidConfiguration)
      ).rejects.toThrow(
        "Expected the credential vct to be the vct of the credential configuration, 'https://example.com/pid', or one that extends it, received 'https://example.com/other'."
      )
    })
  })
})
