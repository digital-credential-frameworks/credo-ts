---
'@credo-ts/core': patch
'@credo-ts/didcomm': patch
---

A did:key can now sign and verify with `Ed25519Signature2020`. Credo resolves an Ed25519 did:key with an `Ed25519VerificationKey2018` method, and since #2943 the `Ed25519Signature2020` suite accepts only `Ed25519VerificationKey2020` methods, so a did:key could only use `Ed25519Signature2018`: issuing a JSON-LD credential over DIDComm with `proofType: 'Ed25519Signature2020'` from a did:key issuer failed with `Missing verification method for key type Ed25519VerificationKey2020`, and a credential another library signed that way with a did:key did not verify. A did:key is only its key, and the did:key method leaves the type of its method to the resolver, so its method now also counts as an `Ed25519VerificationKey2020` with the same id and key. Methods of other DIDs are still used only as the types their documents state.
