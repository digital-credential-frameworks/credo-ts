---
'@credo-ts/tenants': patch
---

A tenant can now receive DIDComm v2 messages. A DIDComm v2 envelope names its recipient by DID, so the tenants module now also stores a `TenantRoutingRecord` for each DID that a tenant receives DIDComm v2 messages at.

A DID that a tenant used for an invitation, as `ourDid` or as `toDid` is stored automatically. Register a DID that can get a first message without an invitation, such as a public DID, with `tenantAgent.didcomm.registerRecipientDidForRouting(did)`.

`TenantRoutingRecord` has a new `recipientDid` property, and `recipientKeyFingerprint` is now optional. A record has one of the two. Code that reads `recipientKeyFingerprint` must handle `undefined`.
