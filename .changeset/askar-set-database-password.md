---
'@credo-ts/askar': patch
---

Added `setDatabasePassword` to the Askar API to change the Postgres password, e.g. to refresh an expiring IAM token. It applies to the open stores, including those of tenants, and to the stores opened later. Open connections keep working.

```ts
await agent.modules.askar.setDatabasePassword(newToken)
```
