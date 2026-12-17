---
'@credo-ts/didcomm': patch
'@credo-ts/node': patch
'@credo-ts/tenants': patch
---

The DIDComm HTTP inbound transport now answers a message it can't parse, route or handle with a `400` instead of a `500`, and the inbound transports log a body that is not valid JSON as a warning instead of an error. The agent throws the new `DidCommInvalidMessageError` for these messages, for example a malformed envelope, an unknown recipient key or tenant, an unsupported message type or a message that needs a connection without one. An app with its own transport can use it to tell them apart from failures of the agent, which keep a `500`.
