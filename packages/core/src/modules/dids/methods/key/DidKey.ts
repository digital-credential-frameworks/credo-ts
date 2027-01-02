import { PublicJwk } from '../../../kms'
import { getDidDocumentForPublicJwk, getPublicKeyFormatsForPublicJwk } from '../../domain/keyDidDocument'
import { parseDid } from '../../domain/parse'

export class DidKey {
  public readonly publicJwk: PublicJwk

  public constructor(publicJwk: PublicJwk) {
    this.publicJwk = publicJwk
  }

  public static fromDid(did: string) {
    const parsed = parseDid(did)

    const publicJwk = PublicJwk.fromFingerprint(parsed.id)
    return new DidKey(publicJwk)
  }

  public get did() {
    return `did:key:${this.publicJwk.fingerprint}`
  }

  public get didDocument() {
    return getDidDocumentForPublicJwk(this.did, this.publicJwk)
  }

  /**
   * The did document with the key expressed as the given verification method type, see
   * {@link getPublicKeyFormatsForPublicJwk}. The default type when omitted.
   */
  public getDidDocument({ publicKeyFormat }: { publicKeyFormat?: string } = {}) {
    return getDidDocumentForPublicJwk(this.did, this.publicJwk, publicKeyFormat)
  }

  /** The verification method types the key of this did:key can be resolved as, the default first. */
  public get publicKeyFormats() {
    return getPublicKeyFormatsForPublicJwk(this.publicJwk)
  }
}
