---
'@credo-ts/openid4vc': minor
---

Breaking: removed the `AccessTokenRequested` issuance session state and its event. The session now moves straight to `AccessTokenCreated`, so wait for that state instead. Stored sessions in the removed state are loaded as `Error`.

When creating the token response fails, the session keeps its previous state, so the wallet can retry the token request.
