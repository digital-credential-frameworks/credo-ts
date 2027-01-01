---
'@credo-ts/core': patch
---

`JweService` now supports HPKE integrated encryption (`HPKE-0`, `HPKE-3` and `HPKE-7`) from draft-ietf-jose-hpke-encrypt. `decryptJwe` only decrypts with HPKE when it is the `alg` of the recipient key or in `allowedKeyAgreementAlgorithms`.
