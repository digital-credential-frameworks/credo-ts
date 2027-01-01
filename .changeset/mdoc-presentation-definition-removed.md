---
'@credo-ts/core': minor
---

`MdocService.createPresentationDefinitionDeviceResponse`, `MdocDeviceResponse.createDeviceResponseWithPresentationDefinition`, `MdocDeviceResponse.limitDisclosureToInputDescriptor` and `MdocDeviceResponsePresentationDefinitionOptions` are removed. Only OpenID4VP created mdoc device responses from a presentation definition, and it now uses DCQL. Use `DcqlService` or `MdocDeviceResponse.createDeviceResponse` with explicit `documentRequests` to present mdocs.
