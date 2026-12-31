---
'@credo-ts/core': patch
'@credo-ts/tenants': patch
---

An agent or tenant whose storage was written by a newer version of Credo, such as Credo 0.8, now fails to start with an error. Before, it was accepted as up to date and used as if it had the older format.
