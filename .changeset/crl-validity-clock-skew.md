---
"@credo-ts/core": patch
---

CRL revocation checks now allow the agent's clock skew (`validitySkewSeconds`, 30 seconds by default) on `thisUpdate` and `nextUpdate`, so a CRL fetched right after it was published no longer fails as not yet valid. When calling `X509CertificateRevocationList.verify` directly, pass the skew as `skewSeconds`, like the other verify methods.
