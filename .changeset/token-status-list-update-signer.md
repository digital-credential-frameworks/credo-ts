---
'@credo-ts/core': patch
---

Updating a JWT token status list no longer keeps a reference to the previous signer. When a list signed with a `did` signer is updated with an `x5c` signer, the DID in the `iss` claim is removed. The header is built from the new signer only, so other key fields of the previous token, such as `jwk`, are not copied. The other claims of the previous token are kept. After a certificate renewal, verifiers that require the status list chain to match the credential chain need the new certificate as a trusted `status` certificate, or you can keep updating with the old certificate until the credentials issued with it expire.
