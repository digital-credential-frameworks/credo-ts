---
'@credo-ts/openid4vc': minor
---

A credential request that fails with `invalid_nonce` no longer moves the issuance session to `Error`, so the wallet can get a new nonce from the nonce endpoint and retry. `invalid_proof` fails the session, and the token response and credential error responses no longer include a `c_nonce`. A credential request on a failed session returns `credential_request_denied` and keeps the error message of the session.
