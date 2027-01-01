---
'@credo-ts/core': patch
'@credo-ts/didcomm': patch
---

DIF Presentation Exchange is deprecated. In 0.8, DCQL is the query mechanism Credo bundles, and Presentation Exchange moves to the maintenance-only `@credo-ts/didcomm-presentation-exchange` package, for counterparties that still use it.

The DIDComm route in 0.8 for each credential format:

- `ldp_vc`, `dc+sd-jwt` and `vc+sd-jwt`: the DCQL proof format, which is new in 0.8, so both parties need it.
- AnonCreds: the AnonCreds proof format (RFC 0771, `AnonCredsDidCommProofFormatService`), which 0.7 already supports, including for AnonCreds credentials stored in W3C form.
- `jwt_vc_json`: the package, until the DCQL proof format supports it.

Presenting AnonCreds credentials through the package needs the `anonCreds` option of its proof format, and `AnonCredsW3cCredentialServiceSymbol` and `IAnonCredsW3cCredentialService` are removed.
