/**
 * Get the payload for a specific method from a list of ProofFormat interfaces and a method
 *
 * @example
 * ```
 *
 * type CreateRequestProofFormats = ProofFormatPayload<[IndyProofFormat, DidCommDcqlProofFormat], 'createRequest'>
 *
 * // equal to
 * type CreateRequestProofFormats = {
 *  indy: {
 *   // ... params for indy create request ...
 *  },
 *  dcql: {
 *  // ... params for dcql create request ...
 *  }
 * }
 * ```
 */
export type DidCommProofFormatPayload<
  PFs extends DidCommProofFormat[],
  M extends keyof DidCommProofFormat['proofFormats'],
> = {
  [ProofFormat in PFs[number] as ProofFormat['formatKey']]?: ProofFormat['proofFormats'][M]
}

/**
 * Get the input or output for the getCredentialsForRequest and selectCredentialsForRequest method with specific format data
 *
 * @example
 * ```
 *
 * type SelectedCredentialsForRequest = ProofFormatCredentialForRequestPayload<[IndyProofFormat, DidCommDcqlProofFormat], 'selectCredentialsForRequest', 'output'>
 *
 * // equal to
 * type SelectedCredentialsForRequest = {
 *  indy: {
 *   // ... return value for indy selected credentials ...
 *  },
 *  dcql: {
 *  // ... return value for dcql selected credentials ...
 *  }
 * }
 * ```
 */
export type DidCommProofFormatCredentialForRequestPayload<
  PFs extends DidCommProofFormat[],
  M extends 'selectCredentialsForRequest' | 'getCredentialsForRequest',
  IO extends 'input' | 'output',
> = {
  [DidCommProofFormat in PFs[number] as DidCommProofFormat['formatKey']]?: DidCommProofFormat['proofFormats'][M][IO]
}

export interface DidCommProofFormat {
  formatKey: string // e.g. 'dcql', cannot be shared between different formats

  proofFormats: {
    createProposal: unknown
    acceptProposal: unknown
    createRequest: unknown
    acceptRequest: unknown

    getCredentialsForRequest: {
      input: unknown
      output: unknown
    }
    selectCredentialsForRequest: {
      input: unknown
      output: unknown
    }
  }
  formatData: {
    proposal: unknown
    request: unknown
    presentation: unknown
  }
}
