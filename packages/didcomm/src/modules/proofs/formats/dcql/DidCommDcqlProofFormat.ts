import type {
  DcqlCredentialsForRequest,
  DcqlEncodedPresentationsEntry,
  DcqlQuery,
  DcqlQueryResult,
} from '@credo-ts/core'
import type { DidCommProofFormat } from '../DidCommProofFormat'

export interface DcqlProposalAttachment {
  dcql_query: DcqlQuery
}

export interface DcqlRequestAttachment {
  dcql_query: DcqlQuery
  nonce: string
  audience: string
}

/**
 * `vp_token` holds, per Credential Query id, the presentations for that query: a string for `dc+sd-jwt` and
 * `vc+sd-jwt`, a JSON object (a Verifiable Presentation) for `ldp_vc`.
 */
export interface DcqlPresentationAttachment {
  vp_token: Record<string, [DcqlEncodedPresentationsEntry, ...DcqlEncodedPresentationsEntry[]]>
}

export interface DidCommDcqlProofFormat extends DidCommProofFormat {
  formatKey: 'dcql'

  proofFormats: {
    createProposal: {
      dcqlQuery: DcqlQuery
    }

    acceptProposal: {
      dcqlQuery?: DcqlQuery
    }

    createRequest: {
      dcqlQuery: DcqlQuery
      /**
       * The verifier DID for the `audience`. Required without a connection, where it must be the DID of the
       * service of the out-of-band invitation carrying the request (an invitation without a handshake). With a
       * connection, send the request after the connection exists rather than attaching it to the invitation that
       * sets the connection up.
       */
      audienceDid?: string
    }

    acceptRequest: {
      credentials?: DcqlCredentialsForRequest
    }

    getCredentialsForRequest: {
      input: Record<string, never>
      output: DcqlQueryResult
    }

    selectCredentialsForRequest: {
      input: Record<string, never>
      output: {
        credentials: DcqlCredentialsForRequest
      }
    }
  }

  formatData: {
    proposal: DcqlProposalAttachment
    request: DcqlRequestAttachment
    presentation: DcqlPresentationAttachment
  }
}
