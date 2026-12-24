-- A session in the removed state would fail the cast to the new enum, and can't continue anyway
UPDATE "OpenId4VcIssuanceSession" SET "state" = 'Error' WHERE "state" = 'AccessTokenRequested';--> statement-breakpoint
ALTER TABLE "OpenId4VcIssuanceSession" ALTER COLUMN "state" SET DATA TYPE text;--> statement-breakpoint
DROP TYPE "public"."OpenId4VcIssuanceSessionState";--> statement-breakpoint
CREATE TYPE "public"."OpenId4VcIssuanceSessionState" AS ENUM('OfferCreated', 'OfferUriRetrieved', 'AuthorizationInitiated', 'AuthorizationGranted', 'AccessTokenCreated', 'CredentialRequestReceived', 'CredentialsPartiallyIssued', 'Completed', 'Error');--> statement-breakpoint
ALTER TABLE "OpenId4VcIssuanceSession" ALTER COLUMN "state" SET DATA TYPE "public"."OpenId4VcIssuanceSessionState" USING "state"::"public"."OpenId4VcIssuanceSessionState";