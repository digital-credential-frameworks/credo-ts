---
'@credo-ts/openid4vc': patch
---

The issuer's authorization server metadata now has `pre-authorized_grant_anonymous_access_supported: false` when `walletAttestationsRequired` is enabled. It was always `true`, although token requests without a client attestation are refused then.
