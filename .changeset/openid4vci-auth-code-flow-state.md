---
'@credo-ts/openid4vc': minor
---

The holder can pass an OAuth `state` to `resolveOpenId4VciAuthorizationRequest`. It is sent with the authorization request, so a wallet can match the authorization response to the request that started it.

`@openid4vc/oauth2`, `@openid4vc/openid4vci`, `@openid4vc/openid4vp` and `@openid4vc/utils` are updated to 0.11, which build their JWT handling on `@owf/jose`:

- `getOid4vcCallbacks` returns `signJws` and `verifyJws` instead of `signJwt` and `verifyJwt`, and `getOid4vcJwtSignCallback` and `getOid4vcJwtVerifyCallback` return a `SignJwsCallback` and a `VerifyJwsCallback`. They sign and verify the signing input `@owf/jose` builds, instead of building the JWT themselves.
- For a DC API or IAE request, `authorizationRequest` of `createAuthorizationRequest` is the JSON object to pass to the wallet instead of a URI. Presentation during issuance needs a request URI.
- Signed credential issuer metadata must be signed with `x5c`: a holder rejects metadata signed with a DID.
- JWTs are verified more strictly, with a default skew of 30 seconds. For example, an `x5c` certificate must be standard base64 (RFC 7515 Section 4.1.6), and a JWS header must identify its signer in one way only.
- `client_secret_basic` client authentication form-urlencodes the client id and secret, and encodes them as base64 with padding (RFC 7617).
- Errors no longer include the message of their cause.
