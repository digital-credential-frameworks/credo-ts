---
'@credo-ts/core': patch
'@credo-ts/openid4vc': patch
---

A DCQL `ldp_vc` query now also matches VC Data Model 2.0 credentials secured with Data Integrity (`di_vc` records). `DcqlService` selects such a credential, which threw before, and presents it in a `di_vp` presentation that is signed with a key from the `authentication` relationship of the holder DID. The OpenID4VP verifier verifies that presentation with `W3cV2CredentialService.verifyPresentation`.

`cryptosuite` is now optional in `W3cV2DiSignPresentationOptions`. When it is omitted, the first registered cryptosuite that supports the key of the verification method is used. `W3cV2CredentialService.getExpandedTypesForCredential` returns the expanded JSON-LD types of a Data Integrity credential. `decodeW3cV2VerifiablePresentation` now also accepts a Data Integrity presentation as a JSON object, and `isW3cV2JsonDocument` is exported.

`W3cV2CredentialService.storeCredential` now sets the `expandedTypes` tag on the record of a Data Integrity credential, and a DCQL `ldp_vc` query reads the types from that tag. A record without the tag still matches: its types are expanded when the query is matched.
