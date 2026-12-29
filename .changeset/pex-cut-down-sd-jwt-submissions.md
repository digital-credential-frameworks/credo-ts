---
'@credo-ts/core': minor
'@credo-ts/didcomm': minor
---

DIF Presentation Exchange now supports only what the DIDComm proof format uses: one `ldp_vp` or `jwt_vp` presentation of W3C credentials, with the presentation submission inside it. This prepares the move of Presentation Exchange to its own package.

- SD-JWT VC credentials are no longer offered for a presentation definition. A request that only an SD-JWT VC credential could satisfy is reported as not satisfiable, where before the holder sent a presentation that the DIDComm verifier rejected.
- `DifPresentationExchangeService.createPresentation` creates one presentation and returns it as `verifiablePresentation`, replacing `verifiablePresentations` and `encodedVerifiablePresentations`. Credentials that need several presentations, because their format or subject differs, now fail before anything is signed. The `presentationSubmissionLocation` option and result field are removed.
- `DifPresentationExchangeService.validatePresentation` takes one presentation and reads the submission from inside it. The `presentationSubmission` parameter is removed.
- `DifPresentationExchangeSubmissionLocation`, `extractPresentationsWithDescriptorsFromSubmission` and `DifPexPresentationWithDescriptor` are no longer exported, and `SubmissionEntryCredential` no longer has an SD-JWT VC variant.
