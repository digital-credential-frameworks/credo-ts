---
'@credo-ts/didcomm': minor
---

A DIDComm v2 signed message finds its connection with one query for the connections with its signer, and then by which of our DIDs its `to` names. Before, every short form did:peer:4 in `to` cost a storage lookup with no limit, and with several connections to the signer only the first entry of `to` could select one.

For a DIDComm v2 encrypted message, only our DID or its short form in `to` is converted to the form of its stored record, and a `kid` that names our key but not our DID gives our DID in that form too.

Breaking changes:

- `DidCommV2Envelope.unpackSigned` no longer converts the DIDs in `to` to the form of their stored record, as a signed message has no `kid` to tell it which are ours and each would cost a storage lookup; it only removes duplicates. The message receiver now converts our DID in `to` once it knows the connection.
