---
'@credo-ts/core': patch
---

Fixed creating X.509 certificates with a P-384 or P-521 authority key, which failed with `Unsupported hash algorithm for ECDSA with P384: SHA-256`. The certificate is now signed with the hash that belongs to the key.
