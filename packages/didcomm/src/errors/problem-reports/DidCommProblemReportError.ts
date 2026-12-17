import { CredoError } from '@credo-ts/core'

import { DidCommProblemReportMessage } from '../../messages/problem-reports'

export interface DidCommProblemReportErrorOptions {
  problemCode: string
  cause?: Error
}

export class DidCommProblemReportError extends CredoError {
  public problemReport: DidCommProblemReportMessage

  public constructor(message: string, { problemCode, cause }: DidCommProblemReportErrorOptions) {
    super(message, { cause })
    this.problemReport = new DidCommProblemReportMessage({
      description: {
        en: message,
        code: problemCode,
      },
    })
  }
}
