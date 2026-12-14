---
'@credo-ts/core': patch
---

`DidsApi.import` clears the cached document of the did, as updating a did through its registrar does. A did resolved before it was imported, such as a did:web, now resolves to the imported document instead of the cached one until the cache expired.
