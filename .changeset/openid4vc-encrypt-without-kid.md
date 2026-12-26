---
'@credo-ts/openid4vc': patch
---

The issuer can encrypt a credential response to a key without a `kid`, which is optional in OpenID4VCI. Before, such a request failed with a `server_error`.
