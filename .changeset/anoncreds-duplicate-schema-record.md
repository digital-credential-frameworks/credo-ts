---
'@credo-ts/anoncreds': patch
---

Registering a schema again no longer stores a second `AnonCredsSchemaRecord` when the registry returns the id of a schema that is already stored, as the did:webvh registry does for the same schema. Before, the duplicate made `getSchema` and `findBySchemaId` throw a `RecordDuplicateError`, and with Drizzle storage the second registration failed on the unique `schema_id`.

`AnonCredsApi.findCreatedSchemaById` finds a stored schema record by its id, and stops at the first match instead of loading every matching record like `getCreatedSchemas`.
