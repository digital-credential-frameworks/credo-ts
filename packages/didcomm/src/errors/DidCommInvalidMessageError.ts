import { DidCommProblemReportReason } from '../models/problem-reports/DidCommProblemReportReason'
import { DidCommProblemReportError } from './problem-reports/DidCommProblemReportError'

/**
 * An inbound message the agent can't parse, route or handle because of the message itself, not because of a failure
 * of the agent. Transports answer it with a client error, such as HTTP 400.
 *
 * It is a problem report error, so a message that arrived over a connection is answered with a problem report.
 */
export class DidCommInvalidMessageError extends DidCommProblemReportError {
  public constructor(message: string, { cause }: { cause?: Error } = {}) {
    super(message, { problemCode: DidCommProblemReportReason.MessageParseFailure, cause })
  }
}
