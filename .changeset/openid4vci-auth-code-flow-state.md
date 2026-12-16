---
'@credo-ts/openid4vc': patch
---

The holder can pass an OAuth `state` to `resolveOpenId4VciAuthorizationRequest`. It is sent with the authorization request, so a wallet can match the authorization response to the request that started it.
