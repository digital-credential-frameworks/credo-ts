---
'@credo-ts/core': minor
---

Presentation Exchange no longer supports mdocs. Only OpenID4VP created mdoc presentations through Presentation Exchange, and it now uses DCQL; DIDComm has no mdoc session transcript to create one. `DifPresentationExchangeService` no longer selects mdoc records or creates mdoc device responses, and the `mdocSessionTranscript` option of `createPresentation` is removed. `MdocService.createPresentationDefinitionDeviceResponse`, `MdocDeviceResponse.createDeviceResponseWithPresentationDefinition`, `MdocDeviceResponse.limitDisclosureToInputDescriptor` and `MdocDeviceResponsePresentationDefinitionOptions` are removed. Use `DcqlService` or `MdocDeviceResponse.createDeviceResponse` with explicit `documentRequests` to present mdocs.
