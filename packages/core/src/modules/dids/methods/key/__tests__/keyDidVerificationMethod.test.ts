import { Ed25519PublicJwk, P256PublicJwk, PublicJwk } from '../../../../kms'
import {
  getEd25519VerificationKey2018,
  getEd25519VerificationKey2020,
  getJsonWebKey2020,
  VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2018,
  VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2020,
  VerificationMethod,
} from '../../../domain/verificationMethod'
import { DidKey } from '../DidKey'
import { getKeyDidVerificationMethodOfType } from '../keyDidVerificationMethod'

const ed25519 = PublicJwk.fromFingerprint(
  'z6MkvBpZTRb7tjuUF5AkmhG1JDV928hZbg5KAQJcogvhz9ax'
) as PublicJwk<Ed25519PublicJwk>
const otherEd25519 = PublicJwk.fromFingerprint(
  'z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH'
) as PublicJwk<Ed25519PublicJwk>
const didKey = new DidKey(ed25519)
const keyDidMethod = didKey.didDocument.verificationMethod?.[0] as VerificationMethod

describe('getKeyDidVerificationMethodOfType', () => {
  test('resolves an Ed25519 did:key as Ed25519VerificationKey2018', () => {
    expect(keyDidMethod.type).toBe(VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2018)
  })

  test('returns a method already of a wanted type as it is', () => {
    expect(
      getKeyDidVerificationMethodOfType(keyDidMethod, [VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2018])
    ).toBe(keyDidMethod)
  })

  test('gives a did:key method the Ed25519VerificationKey2020 type, with the same id, controller and key', () => {
    const method = getKeyDidVerificationMethodOfType(keyDidMethod, [
      VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2020,
    ])

    expect(method).toEqual(
      getEd25519VerificationKey2020({ id: keyDidMethod.id, controller: didKey.did, publicJwk: ed25519 })
    )
    expect(method?.publicKeyMultibase).toBe(ed25519.fingerprint)
  })

  test('gives a did:key Ed25519VerificationKey2020 method the Ed25519VerificationKey2018 type', () => {
    const method2020 = getEd25519VerificationKey2020({
      id: keyDidMethod.id,
      controller: didKey.did,
      publicJwk: ed25519,
    })

    expect(
      getKeyDidVerificationMethodOfType(method2020, [VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2018])
    ).toEqual(keyDidMethod)
  })

  test('leaves the methods of other DIDs as their documents state them', () => {
    const method = getEd25519VerificationKey2018({
      id: 'did:example:123#key-1',
      controller: 'did:example:123',
      publicJwk: ed25519,
    })

    expect(getKeyDidVerificationMethodOfType(method, [VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2020])).toBe(
      undefined
    )
  })

  test('refuses a did:key method holding a key other than the did:key', () => {
    const method = getEd25519VerificationKey2018({
      id: keyDidMethod.id,
      controller: didKey.did,
      publicJwk: otherEd25519,
    })

    expect(getKeyDidVerificationMethodOfType(method, [VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2020])).toBe(
      undefined
    )
  })

  test('refuses a type the key cannot take', () => {
    const p256 = PublicJwk.fromFingerprint(
      'zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169'
    ) as PublicJwk<P256PublicJwk>
    const p256DidKey = new DidKey(p256)
    const method = new VerificationMethod(
      getJsonWebKey2020({
        did: p256DidKey.did,
        verificationMethodId: `${p256DidKey.did}#${p256.fingerprint}`,
        publicJwk: p256,
      })
    )

    expect(getKeyDidVerificationMethodOfType(method, [VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2020])).toBe(
      undefined
    )
  })
})
