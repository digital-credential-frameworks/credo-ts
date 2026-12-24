---
'@credo-ts/openid4vc': patch
---

The OpenID4VCI holder now matches `proof_signing_alg_values_supported` of an `ldp_vc` credential configuration against JWA algorithms, like for the other formats, instead of Linked Data signature suite names. Before, requesting an `ldp_vc` failed when the issuer listed JWA algorithms there.
