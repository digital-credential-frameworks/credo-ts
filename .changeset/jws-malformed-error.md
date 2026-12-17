---
'@credo-ts/core': patch
---

`JwsService.verifyJws` now throws a `JwsMalformedError` for a JWS that cannot be parsed. Its message no longer contains the JWS or any part of it, and neither does the error for an invalid JWT in `Jwt.fromSerializedJwt`.
