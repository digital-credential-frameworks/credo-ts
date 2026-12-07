import type { AgentContext } from '../../agent/context'
import type { GetTrustedIssuersForCredential, TrustedIssuerDid } from '../../agent/TrustedIssuersForVerification'
import { CredoError } from '../../error'
import type { SingleOrArray } from '../../types'
import type { SingleValidationResult } from './models/W3cVerifyResult'

export interface W3cCredentialStatusEntry {
  type: string
  [property: string]: unknown
}

export interface VerifyW3cCredentialStatusOptions {
  /**
   * The issuer of the credential the status entries belong to. It must be verified and trusted already, as a callback
   * in `trustedIssuers` isn't called for a status list credential it issued.
   */
  credentialIssuerId: string

  credentialStatus: SingleOrArray<W3cCredentialStatusEntry>

  /**
   * Trusted issuers for the verification of a status list credential, or a callback that resolves them. The callback is
   * only called for a status list credential from another issuer than the credential issuer.
   */
  trustedIssuers?: TrustedIssuerDid[] | GetTrustedIssuersForCredential
}

/**
 * Verifies the `credentialStatus` of a W3C credential. Registered under {@link W3cCredentialStatusVerifierToken},
 * so the credential services don't depend on the status list module that verifies credentials itself.
 */
export interface W3cCredentialStatusVerifier {
  verifyCredentialStatus(
    agentContext: AgentContext,
    options: VerifyW3cCredentialStatusOptions
  ): Promise<SingleValidationResult>
}

export const W3cCredentialStatusVerifierToken = Symbol('W3cCredentialStatusVerifier')

/**
 * Verifies the `credentialStatus` of a credential whose proof, issuer and validity were verified by the caller, as
 * verifying the status fetches the status list the credential references.
 */
export async function verifyW3cCredentialStatus(
  agentContext: AgentContext,
  options: VerifyW3cCredentialStatusOptions
): Promise<SingleValidationResult> {
  if (!agentContext.dependencyManager.isRegistered(W3cCredentialStatusVerifierToken, true)) {
    return {
      isValid: false,
      error: new CredoError(
        'Verifying credential status is not supported, as no credential status verifier is registered'
      ),
    }
  }

  return agentContext.dependencyManager
    .resolve<W3cCredentialStatusVerifier>(W3cCredentialStatusVerifierToken)
    .verifyCredentialStatus(agentContext, options)
}

/**
 * Verifies the `credentialStatus` when `verifyCredentialStatus` is enabled and all other validations of the
 * credential passed. A credential that is not valid isn't checked, so its status list isn't fetched.
 */
export async function verifyW3cCredentialStatusIfValid(
  agentContext: AgentContext,
  options: Omit<VerifyW3cCredentialStatusOptions, 'credentialStatus'> & {
    credentialStatus?: SingleOrArray<W3cCredentialStatusEntry>
    verifyCredentialStatus?: boolean
    validations: Record<string, SingleValidationResult | undefined>
  }
): Promise<SingleValidationResult> {
  const { credentialStatus, verifyCredentialStatus, validations, ...verifyOptions } = options
  if (!verifyCredentialStatus || !credentialStatus) return { isValid: true }

  if (!Object.values(validations).every((validation) => validation?.isValid === true)) {
    return {
      isValid: false,
      error: new CredoError('The credential status was not verified, as the credential is not valid'),
    }
  }

  return verifyW3cCredentialStatus(agentContext, { ...verifyOptions, credentialStatus })
}
