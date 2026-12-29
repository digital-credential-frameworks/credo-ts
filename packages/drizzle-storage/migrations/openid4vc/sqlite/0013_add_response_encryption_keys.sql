ALTER TABLE `OpenId4VcVerificationSession` ADD `response_encryption_keys` text;--> statement-breakpoint
ALTER TABLE `OpenId4VcVerificationSession` DROP COLUMN `response_encryption_key`;