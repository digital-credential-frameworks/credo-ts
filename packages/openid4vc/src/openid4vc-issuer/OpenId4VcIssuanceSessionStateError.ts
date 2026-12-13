import { Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'

/**
 * Thrown for a request that is rejected without ending the issuance session, for example because the credential was
 * already issued, the session finished, or the `verifiedRequestHandler` rejected it.
 */
export class OpenId4VcIssuanceSessionStateError extends Oauth2ServerErrorResponseError {}
