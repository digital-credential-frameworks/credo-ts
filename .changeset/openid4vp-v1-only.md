---
'@credo-ts/openid4vc': minor
---

Only OpenID4VP 1.0 is supported, support for its drafts and Presentation Exchange is removed.

- `OpenId4VpVersion` is only `'v1'`, so the `version` of `createAuthorizationRequest` no longer accepts `v1.draft21` or `v1.draft24`.
- Presentation Exchange is removed, as OpenID4VP 1.0 only has DCQL. `dcql` is required in `createAuthorizationRequest` and `acceptOpenId4VpAuthorizationRequest`, and always set in the verified authorization response, the resolved authorization request and the `verification` of the credential request mapper. `presentationExchange` and `selectCredentialsForPresentationExchangeRequest` are removed.
- The verifier always prefixes the client id, with `decentralized_identifier:` for a DID and `origin:` for an unsigned DC API request, and no longer sets `client_id_scheme`, `vp_formats`, `authorization_encrypted_response_alg` or `authorization_encrypted_response_enc`. A response without the `session` query parameter of the `response_uri` is rejected, instead of being matched to its session by the `apv` header (encrypted) or `state` (unencrypted).
- The holder rejects an authorization request that uses a feature of an OpenID4VP draft, such as `presentation_definition`, `client_id_scheme` or `vp_formats`, with `invalid_request`. A request object without the `oauth-authz-req+jwt` `typ` is no longer accepted, and is rejected with `invalid_request_object` without authenticating the client.
- In a DCQL query `vc+sd-jwt` is only for W3C VCDM 2.0 credentials secured with SD-JWT, as with the DIDComm DCQL proof format. The verifier and holder reject a `vc+sd-jwt` credential query without `meta.type_values`, such as one with `vct_values`; request an SD-JWT VC with `dc+sd-jwt`. Verification sessions from before this change that requested an SD-JWT VC with `vc+sd-jwt` can still be read.
- Verification sessions of a draft version are no longer handled when loaded.
