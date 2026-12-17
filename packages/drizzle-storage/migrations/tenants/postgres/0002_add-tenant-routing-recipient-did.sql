ALTER TABLE "TenantRouting" ALTER COLUMN "recipient_key_fingerprint" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "TenantRouting" ADD COLUMN "recipient_did" text;