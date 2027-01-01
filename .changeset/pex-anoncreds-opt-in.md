---
'@credo-ts/core': minor
'@credo-ts/didcomm': minor
'@credo-ts/anoncreds': minor
---

Presenting AnonCreds credentials as W3C presentations over DIF Presentation Exchange is now opt-in, and neither core nor AnonCreds registers anything for it. Pass an `AnonCredsW3cCredentialService` from `@credo-ts/anoncreds` as the `anonCreds` option of the proof format:

```ts
new DidCommDifPresentationExchangeProofFormatService({ anonCreds: new AnonCredsW3cCredentialService() })
```

Without the option, stored AnonCreds credentials are not offered for a presentation definition, and a Presentation Exchange presentation of them is rejected. AnonCreds credentials are still presented through the AnonCreds proof format (RFC 0771) either way, and issuing and storing them in W3C form is unchanged.

- `AnonCredsModule` no longer registers `AnonCredsW3cCredentialService`, and `AnonCredsW3cCredentialServiceSymbol` is removed.
- `IAnonCredsW3cCredentialService` is now part of DIF Presentation Exchange. `DifPresentationExchangeService` takes the same `anonCreds` option in its constructor, and no longer takes a `W3cCredentialService`.
- `@credo-ts/anoncreds` now exports `AnonCredsW3cCredentialService`, `getW3cAnonCredsCredentialMetadata`, `fetchSchemas` and `fetchCredentialDefinitions`.
