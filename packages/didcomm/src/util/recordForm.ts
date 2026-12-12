import { getShortFormDidPeer4 } from '@credo-ts/core'

/**
 * The `to` of a message with each entry that names one of `dids`, in either did:peer:4 form, replaced by that DID.
 * The DIDs have the form of their stored record, so the rest of the agent can compare `to` with them directly. It
 * only compares strings, so a long `to` costs no storage lookups.
 */
export function toRecordFormRecipients<To>(to: To, dids: string[]): To {
  if (!Array.isArray(to)) return to
  const recordFormByForm = new Map(
    dids.flatMap((did) => [[did, did] as const, [getShortFormDidPeer4(did), did] as const])
  )
  return [...new Set(to.map((entry) => (typeof entry === 'string' && recordFormByForm.get(entry)) || entry))] as To
}
