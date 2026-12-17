---
'@credo-ts/core': minor
---

`DidDocument.findPublicKeysByPurpose(purposes)` returns the verification methods listed under the purposes with their absolute id and public key, leaving out a method whose key Credo cannot read and a reference to a method of another DID that the document does not hold, which only `DidsApi.dereferenceVerificationMethod` can follow.

`DidDocument.findVerificationMethodsByPurpose` returns a method listed under several of the purposes once.

`DidDocument.findVerificationMethodByPublicKey` returns `undefined` when no method has the key, instead of throwing. It checks each relationship entry as `getVerificationMethod` does, so a method embedded in a relationship whose id has a conflicting definition elsewhere in the document now throws, and it skips a method whose key Credo cannot read or a reference to a method of another DID.

Removed from `DidDocument`, as Credo no longer uses them:

- `findVerificationMethodsByTypeAndPurpose`: filter the result of `findVerificationMethodsByPurpose` by `type`.
- `getServicesByType` and `getServicesByClassType`: filter `service`.

A data integrity proof whose `verificationMethod` has a path or query is looked up by dereferencing, so the path or query names a resource in the current document of its did and no longer reaches the resolver.

A JWT credential or presentation without `kid` is verified with the only key of its `iss` under the purpose whose key type is the one of `alg`. A `JsonWebKey2020` or `Multikey` method with a key of another type no longer counts, so it no longer makes the lookup fail with multiple verification methods.

`DidDocument.allDidCommRecipientKeys`, and so the `recipientKeyFingerprints` tag of a did record, leaves out a `keyAgreement` key of a DIDComm v2 document that Credo cannot read, such as an `X25519KeyAgreementKey2020`, or a reference to a method of another DID, instead of throwing, so such a did record can be stored.
