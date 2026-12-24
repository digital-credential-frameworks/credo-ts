---
'@credo-ts/drizzle-storage': minor
---

Removed `AccessTokenRequested` from the `OpenId4VcIssuanceSessionState` enum in PostgreSQL. The new `openid4vc` migration moves sessions in this state to `Error`. Run it once all instances are upgraded, as a previous version of Credo still writes the removed state.
