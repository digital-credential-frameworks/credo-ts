import { TypedArrayEncoder } from '../../utils'
import type { X509Certificate } from '../x509/X509Certificate'

export function isDidX509(did: string) {
  return did.startsWith('did:x509:')
}

/**
 * Encodes a certificate chain, leaf first, for the `x509chain` resolution option of a `did:x509` resolver.
 */
export function encodeDidX509Chain(certificateChain: X509Certificate[]) {
  return certificateChain.map((certificate) => TypedArrayEncoder.toBase64Url(certificate.rawCertificate)).join(',')
}
