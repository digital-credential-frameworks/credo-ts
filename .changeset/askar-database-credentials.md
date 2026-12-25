---
'@credo-ts/askar': patch
---

The Postgres `credentials` of the Askar store config can now be a callback. Credo calls it on the first store open, and after that only when Postgres rejects the credentials of a new connection. When you know the credentials changed, push them with `agent.modules.askar.setDatabaseCredentials(credentials)`. Together they handle password rotation, rotation that alternates between two users and AWS IAM tokens.

```ts
database: {
  type: 'postgres',
  config: { host: 'localhost:5432' },
  credentials: async () => ({ account: 'credo', password: await getIamToken() }),
}
```
