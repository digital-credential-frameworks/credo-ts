---
'@credo-ts/didcomm': patch
---

A DIDComm v2 message that is signed and then anoncrypted now has the signer as its sender, so it reaches the signer's connection. Before this, the signature was verified but then ignored: the message had no sender, and a handler that needs a connection, such as trust ping, failed with `Connection for verkey undefined not found!`.
