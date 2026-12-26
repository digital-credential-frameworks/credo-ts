---
'@credo-ts/core': patch
'@credo-ts/didcomm': patch
'@credo-ts/anoncreds': patch
---

`DidsApi.getCreatedDids` and `DidRepository.getCreatedDids` accept query options, such as `limit`, as an optional last parameter. Lookups that only use the first matching record now stop at that record instead of loading every match: looking up a created did, and finding the related exchange or message record in the 0.4 to 0.5 storage update.
