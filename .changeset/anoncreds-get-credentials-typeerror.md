---
'@credo-ts/anoncreds': patch
---

Fixed `AnonCredsApi.getCredentials` returning none of the matching AnonCreds credentials stored in W3C form when the query also matched a credential that the 0.4 to 0.5 storage update had not converted. The call threw a `TypeError` instead.
