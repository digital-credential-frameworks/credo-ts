---
'@credo-ts/drizzle-storage': patch
---

Add the `recipient_did` column to the `TenantRouting` table and make `recipient_key_fingerprint` nullable, for the `recipientDid` of a `TenantRoutingRecord`. The new `0002_add-tenant-routing-recipient-did` migration of the `tenants` bundle makes the change. Run the migrations after upgrading. Existing rows need no update.
