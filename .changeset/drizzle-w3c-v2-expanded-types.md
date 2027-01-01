---
'@credo-ts/drizzle-storage': patch
---

Add the `expanded_types` column to the `W3cV2Credential` table, for the `expandedTypes` tag of a `W3cV2CredentialRecord`. The new `0008_add_w3c_v2_expanded_types_tag` migration of the `core` bundle adds the column. Run the migrations after upgrading. The column is nullable, and existing rows need no update.
