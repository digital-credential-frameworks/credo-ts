---
'@credo-ts/core': patch
'@credo-ts/didcomm': patch
---

A did:key can now sign and verify with `Ed25519Signature2020`. `KeyDidResolver` takes the `publicKeyFormat` resolution option: an Ed25519 did:key resolves with an `Ed25519VerificationKey2018` method by default, and with an `Ed25519VerificationKey2020` method when asked; a format the key can't take gives the `unsupportedPublicKeyType` error. Where a linked data suite needs another method type than a DID first resolved to, Credo asks for that format: when signing, in the DIDComm JSON-LD issuer's method lookup, and when getting the verification method of a proof to verify. The suites still accept only their own method type.

The verification method of a linked data proof is now dereferenced by the DIDs module when it is a DID URL, and no longer loaded with the configured JSON-LD document loader. A custom document loader that serves DID documents for DIDs the agent can't resolve needs a `DidResolver` for them instead. The document loader is still used for the controller document of the method, contexts and other urls. A verification method DID URL with a parameter that dereferencing does not support (`versionId`, `versionTime`, `service`, `relativeRef` or `hl`) is now rejected when verifying, as it already was when signing.
