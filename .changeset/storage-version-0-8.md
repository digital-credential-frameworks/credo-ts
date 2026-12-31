---
'@credo-ts/core': minor
'@credo-ts/tenants': minor
---

The storage version is now 0.8. Credo also starts on storage still at version 0.5 (written by Credo 0.5 to 0.7.x) without updating it first: it reads records in their older form and writes them in their 0.8 form. With `autoUpdateStorageOnStartup` off, such an agent or tenant starts with a warning instead of an error. Storage below 0.5 (written by Credo before 0.5) must still be updated before use, which Credo 0.8 does itself: on startup when `autoUpdateStorageOnStartup` is on, or with the `UpdateAssistant`.

The 0.5 to 0.8 storage update only changes the storage version for now. After Credo 0.8 has started on a store, using it with Credo 0.7.x is not supported, even while it is still at version 0.5, so don't run 0.7.x and 0.8 instances on the same store at the same time. Storage written by a newer version of Credo is now rejected instead of accepted. Support for storage version 0.5 ends in the next minor release.
