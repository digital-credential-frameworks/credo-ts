import type { Ed25519PublicJwk, X25519PublicJwk } from '../../../kms'
import { PublicJwk } from '../../../kms'
import {
  DidCommV1Service,
  DidDocumentBuilder,
  getEd25519VerificationKey2018,
  getX25519KeyAgreementKey2019,
  NewDidCommV2Service,
  NewDidCommV2ServiceEndpoint,
  VerificationMethod,
} from '../../domain'
import { DidDocumentRole } from '../../domain/DidDocumentRole'
import { DidRecord } from '../DidRecord'
import { DidRecordMetadataKeys } from '../didRecordMetadataTypes'

describe('DidRecord', () => {
  describe('getTags', () => {
    it('stores the fingerprints of recipient keys from the did document when a did document is present', () => {
      const publicJwk = PublicJwk.fromFingerprint(
        'z6MkqRYqQiSgvZQdnBytw86Qbs2ZWUkGv22od935YF4s8M7V'
      ) as PublicJwk<Ed25519PublicJwk>
      const verificationMethod = getEd25519VerificationKey2018({
        publicJwk,
        controller: 'did:example:alice#id',
        id: '#key-1',
      })
      const didDocument = new DidDocumentBuilder('did:example:alice')
        .addVerificationMethod(verificationMethod)
        .addAuthentication(verificationMethod.id)
        .addService(
          new DidCommV1Service({
            id: '#service-0',
            recipientKeys: [verificationMethod.id],
            serviceEndpoint: 'https://example.com',
            accept: ['didcomm/aip2;env=rfc19'],
          })
        )
        .build()

      const didRecord = new DidRecord({
        did: 'did:example:alice',
        role: DidDocumentRole.Received,
        didDocument,
      })

      expect(didRecord.getTags().recipientKeyFingerprints).toEqual([publicJwk.fingerprint])
    })

    it('leaves a keyAgreement key it cannot read, or one of another DID, out of the recipient keys of a DIDComm v2 document', () => {
      const did = 'did:example:bob'
      const publicJwk = PublicJwk.fromFingerprint(
        'z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc'
      ) as PublicJwk<X25519PublicJwk>
      const didDocument = new DidDocumentBuilder(did)
        // A verification method type Credo does not read
        .addKeyAgreement(
          new VerificationMethod({
            id: `${did}#key-2020`,
            type: 'X25519KeyAgreementKey2020',
            controller: did,
            publicKeyMultibase: 'z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc',
          })
        )
        .addKeyAgreement(getX25519KeyAgreementKey2019({ id: `${did}#key-2019`, publicJwk, controller: did }))
        // A reference to a method of another DID, which only DidsApi can dereference
        .addKeyAgreement('did:example:agency#key-agreement-1')
        .addService(
          new NewDidCommV2Service({
            id: '#didcomm',
            serviceEndpoint: new NewDidCommV2ServiceEndpoint({ uri: 'https://example.com', accept: ['didcomm/v2'] }),
          })
        )
        .build()

      const didRecord = new DidRecord({ did, role: DidDocumentRole.Received, didDocument })

      expect(didRecord.getTags().recipientKeyFingerprints).toEqual([publicJwk.fingerprint])
    })

    it('should return default tags', () => {
      const didRecord = new DidRecord({
        did: 'did:example:123456789abcdefghi',
        role: DidDocumentRole.Created,
      })

      didRecord.metadata.set(DidRecordMetadataKeys.LegacyDid, {
        didDocumentString: '{}',
        unqualifiedDid: 'unqualifiedDid',
      })

      expect(didRecord.getTags()).toEqual({
        role: DidDocumentRole.Created,
        method: 'example',
        did: 'did:example:123456789abcdefghi',
        methodSpecificIdentifier: '123456789abcdefghi',
      })
    })
  })
})
