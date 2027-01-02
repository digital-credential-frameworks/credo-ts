---
'@credo-ts/core': minor
'@credo-ts/didcomm': minor
'@credo-ts/anoncreds': minor
---

DIF Presentation Exchange is removed from Credo. DCQL is the query mechanism Credo bundles, and Presentation Exchange moves to the maintenance-only `@credo-ts/didcomm-presentation-exchange` package in `credo-ts-didcomm-ext`, which is published for v0.8. Register its proof format in the proof protocol. The package needs no module:

```ts
import { DidCommDifPresentationExchangeProofFormatService } from '@credo-ts/didcomm-presentation-exchange'
import { AnonCredsW3cCredentialService } from '@credo-ts/didcomm-presentation-exchange/anoncreds'

new DidCommDifPresentationExchangeProofFormatService({ anonCreds: new AnonCredsW3cCredentialService() })
```

Compared with Presentation Exchange in 0.7, the package:

- Creates and verifies one `ldp_vp` or `jwt_vp` presentation of W3C credentials, with the presentation submission inside it. SD-JWT VC credentials are not offered for a presentation definition, and credentials that need several presentations fail before anything is signed.
- Presents AnonCreds credentials over Presentation Exchange only with the `anonCreds` option. The AnonCreds proof format (RFC 0771) stays the default route for AnonCreds credentials.
- Provides the Presentation Exchange submission JSON-LD context as `presentationExchangeContexts`, to pass to `defaultDocumentLoader`.

`jwt_vc_json` credentials over DIDComm will be added to the DCQL proof format. Until then, the package is the route for JWT credentials.

Removed from Credo:

- `@credo-ts/core`: the `pex` default agent module, `DifPresentationExchangeService` and every other Presentation Exchange export, `AnonCredsW3cCredentialServiceSymbol` and `IAnonCredsW3cCredentialService`, and the bundled submission JSON-LD context. `W3cJsonPresentation` no longer has a `presentation_submission` member.
- `@credo-ts/didcomm`: `DidCommDifPresentationExchangeProofFormatService` and its types.
- `@credo-ts/anoncreds`: `AnonCredsModule` no longer registers an `AnonCredsW3cCredentialService`, and the AnonCreds verifier no longer removes a `presentation_submission` from a W3C presentation before verifying it.
- The dependencies on `@animo-id/pex`, `@sphereon/pex-models`, `@sphereon/ssi-types` and `@astronautlabs/jsonpath`.

`@credo-ts/anoncreds` now exports `getW3cAnonCredsCredentialMetadata`, `fetchSchemas` and `fetchCredentialDefinitions`.
