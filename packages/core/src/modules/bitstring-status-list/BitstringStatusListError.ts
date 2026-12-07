import { CredoError } from '../../error'

/**
 * Why a status check failed: the credential is `revoked` or `suspended`, or its status is `unverifiable`, for
 * example because the status list credential can't be fetched or isn't valid.
 */
export type BitstringStatusListErrorReason = 'revoked' | 'suspended' | 'unverifiable'

export class BitstringStatusListError extends CredoError {
  public readonly reason: BitstringStatusListErrorReason

  public constructor(message: string, { reason, cause }: { reason: BitstringStatusListErrorReason; cause?: Error }) {
    super(message, { cause })
    this.reason = reason
  }
}
