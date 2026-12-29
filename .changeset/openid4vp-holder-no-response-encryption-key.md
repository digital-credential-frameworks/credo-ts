---
'@credo-ts/openid4vc': patch
---

`resolveOpenId4VpAuthorizationRequest` now throws an `Openid4vpAuthorizationRequestError` with `invalid_request` when the holder doesn't support any of the response encryption keys and algorithms of the verifier. Before, only `acceptOpenId4VpAuthorizationRequest` failed.
