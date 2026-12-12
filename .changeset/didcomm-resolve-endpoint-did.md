---
'@credo-ts/didcomm': minor
---

A DIDComm v2 service endpoint that is a DID is now resolved, as DIDComm v2.1 describes, instead of decoded as a did:peer:2 or a long form did:peer:4, so a mediator DID of any method, or the short form of a did:peer:4 that the agent has stored, works as an endpoint. The forward goes to the first `DIDCommMessaging` service of that DID, whose `serviceEndpoint` can be a list. A service endpoint whose DID does not resolve is skipped, rather than handed to the transport as a URL.

Breaking changes:

- `DidCommDocumentService.expandV2EndpointIfRoutingDid` is now async.
