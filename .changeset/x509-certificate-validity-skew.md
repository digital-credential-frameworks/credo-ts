---
"@credo-ts/core": patch
---

X.509 chain validation now allows `validitySkewSeconds` of clock skew on certificate `notBefore` and `notAfter`. `X509Certificate.verify` takes a `skewSeconds` option that defaults to 30 seconds.
