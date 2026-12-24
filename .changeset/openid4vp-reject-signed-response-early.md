---
'@credo-ts/openid4vc': patch
---

The OpenID4VP verifier now rejects a signed authorization response with an `invalid_request` error before it resolves the signer. Only encrypted responses were supported already, but a signer the verifier couldn't resolve, such as a `kid` that isn't a DID or a `trust_chain`, gave a 500 `server_error`. A JWE that can't be decrypted because its decryption key is missing from the KMS is now logged as an error instead of a warning.
