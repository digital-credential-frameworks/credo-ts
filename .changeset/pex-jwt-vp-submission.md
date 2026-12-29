---
'@credo-ts/core': patch
---

Fixed DIF Presentation Exchange rejecting every `jwt_vp` presentation that Credo creates, so a DIDComm verifier never accepted one. The presentation submission is in the `vp` claim of the JWT, but it was only looked for at the top level of the JWT payload.
