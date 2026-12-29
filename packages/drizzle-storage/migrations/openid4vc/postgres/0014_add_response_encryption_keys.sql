ALTER TABLE "OpenId4VcVerificationSession" ADD COLUMN "response_encryption_keys" jsonb;--> statement-breakpoint
ALTER TABLE "OpenId4VcVerificationSession" DROP COLUMN "response_encryption_key";