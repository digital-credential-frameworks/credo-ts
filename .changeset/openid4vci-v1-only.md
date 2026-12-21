---
'@credo-ts/openid4vc': minor
---

Only OpenID4VCI 1.0 is supported, support for its drafts is removed.

- `OpenId4VciVersion` is only `'v1'`, so the `version` of `createCredentialOffer` and dynamic issuance sessions no longer accepts `v1.draft11-14` or `v1.draft15`.
- The issuer serves 1.0 credential issuer metadata only, without `credentials_supported`, `token_endpoint` and `dpop_signing_alg_values_supported`. Token, credential and credential error responses have no `c_nonce`. A credential request with `format` instead of `credential_configuration_id`, or `proof` instead of `proofs`, is rejected with `invalid_credential_request`. A credential request for an unknown `credential_configuration_id` is rejected with `unknown_credential_configuration` instead of `unsupported_credential_format`. `credentialRequestFormat` is removed from the options of the credential request mapper, and the `OpenId4VciCredentialRequestFormatSpecific` and `OpenId4VciCredentialRequestWithFormats` types are removed.
- The holder rejects a credential issuer with draft 11 metadata, and uses 1.0 with other credential issuers, as metadata of drafts 13 to 15 can't be told apart from 1.0 metadata. Without a `cNonce`, it gets a nonce from the nonce endpoint for each credential request. `requestToken` and `refreshToken` no longer return a `cNonce`. A credential response must have `credentials` with an object per credential, a `credential` or `credentials` with strings is rejected.
- An SD-JWT VC over OpenID4VC is issued with format `dc+sd-jwt` only, and always with the `typ` `dc+sd-jwt`. A credential configuration with format `vc+sd-jwt` and a `vct` (the SD-JWT VC format before `dc+sd-jwt`) is rejected by `createIssuer` and `updateIssuerMetadata`, and an issuer record that has one fails when its metadata is loaded. The holder rejects requesting such a credential configuration. `vc+sd-jwt` with `credential_definition` (W3C SD-JWT) stays.
- `OpenId4VciCredentialFormatProfile` is renamed to `OpenId4VcCredentialFormatProfile`, as OpenID4VCI and OpenID4VP (DCQL) share the credential format identifiers, and its `SdJwtVc` to `SdJwtW3cVc`, as `vc+sd-jwt` is a W3C VCDM 2.0 secured with SD-JWT. Use `OpenId4VcCredentialFormatProfile.SdJwtDc` for an SD-JWT VC.
- A key attestation with the draft `typ` `keyattestation+jwt` is rejected, use `key-attestation+jwt`.
- Records from drafts are no longer upgraded when loaded: issuer records with `credentialsSupported` or a display `logo.url`, and issuance sessions of a draft version.
