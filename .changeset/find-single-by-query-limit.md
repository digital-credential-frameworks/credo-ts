---
'@credo-ts/core': patch
---

`Repository.findSingleByQuery` and `Repository.getSingleByQuery` load at most two records, which is enough to throw a `RecordDuplicateError` when more than one matches. Before, they loaded every matching record.
