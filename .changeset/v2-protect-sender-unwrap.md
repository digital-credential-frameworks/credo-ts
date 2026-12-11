---
'@credo-ts/didcomm': patch
---

A DIDComm v2 message sent with `protect_sender`, an authcrypt envelope inside an anoncrypt envelope, is now unwrapped and processed with the authcrypt sender as its sender. Before this, the inner envelope was read as the plaintext message, which failed with `Invalid message type: undefined`. Other nestings, such as anoncrypt inside anoncrypt or any envelope inside authcrypt, are rejected.
