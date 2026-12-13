import { CredoError } from '../error'

/**
 * Thrown when a JWS cannot be parsed. The message never contains the JWS, as it is untrusted input.
 */
export class JwsMalformedError extends CredoError {}
