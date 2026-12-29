import type {
  OriginalVerifiableCredential as SphereonOriginalVerifiableCredential,
  OriginalVerifiablePresentation as SphereonOriginalVerifiablePresentation,
} from '@animo-id/pex/dist/main/lib/types/PexCredentialMapper'
import type { W3CVerifiablePresentation as SphereonW3CVerifiablePresentation } from '@sphereon/ssi-types'
import { Jwt } from '../../../crypto'
import { CredoError } from '../../../error'
import { JsonTransformer } from '../../../utils'
import type { W3cCredentialRecord, W3cVerifiablePresentation } from '../../vc'
import { W3cJsonLdVerifiablePresentation, W3cJwtVerifiablePresentation } from '../../vc'
import type { W3cJsonPresentation } from '../../vc/models/presentation/W3cJsonPresentation'

export function getSphereonOriginalVerifiableCredential(
  credentialRecord: W3cCredentialRecord
): SphereonOriginalVerifiableCredential {
  return credentialRecord.encoded as SphereonOriginalVerifiableCredential
}

export function getSphereonOriginalVerifiablePresentation(
  verifiablePresentation: W3cVerifiablePresentation
): SphereonOriginalVerifiablePresentation {
  return verifiablePresentation.encoded as SphereonOriginalVerifiablePresentation
}

// TODO: we might want to move this to some generic vc transformation util
export function getVerifiablePresentationFromEncoded(
  encodedVerifiablePresentation: string | W3cJsonPresentation | SphereonW3CVerifiablePresentation
): W3cVerifiablePresentation {
  if (typeof encodedVerifiablePresentation === 'string' && Jwt.format.test(encodedVerifiablePresentation)) {
    return W3cJwtVerifiablePresentation.fromSerializedJwt(encodedVerifiablePresentation)
  }
  if (typeof encodedVerifiablePresentation === 'object' && '@context' in encodedVerifiablePresentation) {
    return JsonTransformer.fromJSON(encodedVerifiablePresentation, W3cJsonLdVerifiablePresentation)
  }
  throw new CredoError('Unsupported encoded verifiable presentation')
}
