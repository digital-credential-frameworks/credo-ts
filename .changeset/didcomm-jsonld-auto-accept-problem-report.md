---
'@credo-ts/didcomm': patch
---

When an issuer automatically responds to a credential request (Issue Credential 2.0) and can't sign the JSON-LD credential the holder requested, it now sends the holder an `issuance-abandoned` problem report with a generic description, and the holder's exchange moves to `abandoned`. The signing error is logged by the issuer rather than sent to the holder. Before, the `W3cJsonLdCredentialSigningNotSupportedError` was only logged, so the exchange stalled. When the issuer can't sign a credential the holder proposes, auto accept logs a warning and leaves the exchange in `proposal-received`, so the issuer can still negotiate the proposal.
