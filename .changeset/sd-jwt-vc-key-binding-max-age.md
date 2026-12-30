---
'@credo-ts/core': minor
'@credo-ts/openid4vc': minor
---

The OpenID4VP verifier rejects an SD-JWT VC presentation whose key binding JWT is older than 5 minutes, on top of the `validitySkewSeconds` of the agent. Set `keyBindingMaxAgeSeconds` in the `verifier` options of the `OpenId4VcModule` to change this. `sdJwtVc.verify` checks the age when `keyBinding.maxAgeSeconds` is provided.
