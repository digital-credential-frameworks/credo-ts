---
'@credo-ts/didcomm': minor
---

`DidCommRoutingCreatedEvent` now also tells when a DID starts to receive DIDComm v2 messages. Its payload has the created `routing` or the new `recipientDid`, never both, so `routing` is now optional. A listener must check that `routing` is set before it reads the routing keys.
