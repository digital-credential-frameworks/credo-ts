import type { VerifiedClientAttestationJwt } from '@openid4vc/oauth2'
import type { OpenId4VcIssuerModuleConfig } from '../OpenId4VcIssuerModuleConfig'

/**
 * Returns the parsed client attestation that should be verified, or `undefined` if the client attestation
 * is not required and `ignoreWalletAttestationsWhenNotRequired` is enabled.
 */
export function getClientAttestationToVerify<ClientAttestation>(
  config: OpenId4VcIssuerModuleConfig,
  clientAttestation: ClientAttestation | undefined,
  required: boolean | undefined
) {
  if (!required && config.ignoreWalletAttestationsWhenNotRequired) return undefined

  return clientAttestation
}

/**
 * Returns the verified client attestation with its JWT, or `undefined` if no client attestation was verified.
 */
export function getVerifiedClientAttestation(
  parsedClientAttestation: { clientAttestationJwt: string } | undefined,
  verifiedClientAttestation: { clientAttestation: VerifiedClientAttestationJwt } | undefined
) {
  if (!parsedClientAttestation || !verifiedClientAttestation) return undefined

  const { header, payload } = verifiedClientAttestation.clientAttestation
  return { jwt: parsedClientAttestation.clientAttestationJwt, header, payload }
}
