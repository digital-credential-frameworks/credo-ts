CREATE TYPE "public"."DidcommPickupInboxState" AS ENUM('pending', 'processed', 'dead');--> statement-breakpoint
CREATE TABLE "DidcommPickupInbox" (
	"context_correlation_id" text NOT NULL,
	"id" text NOT NULL,
	"created_at" timestamp (3) with time zone NOT NULL,
	"updated_at" timestamp (3) with time zone NOT NULL,
	"metadata" jsonb,
	"custom_tags" jsonb,
	"connection_id" text NOT NULL,
	"message_id" text NOT NULL,
	"message" jsonb NOT NULL,
	"received_at" timestamp (3) with time zone,
	"state" "DidcommPickupInboxState" NOT NULL,
	"attempts" integer NOT NULL,
	"last_error" text,
	CONSTRAINT "didcommPickupInbox_pk" PRIMARY KEY("context_correlation_id","id"),
	CONSTRAINT "DidcommPickupInbox_context_correlation_id_connection_id_message_id_unique" UNIQUE("context_correlation_id","connection_id","message_id")
);
--> statement-breakpoint
ALTER TABLE "DidcommPickupInbox" ADD CONSTRAINT "didcommPickupInbox_fk_context" FOREIGN KEY ("context_correlation_id") REFERENCES "public"."Context"("context_correlation_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "DidcommPickupInbox" ADD CONSTRAINT "DidcommPickupInbox_connection_id_context_correlation_id_DidcommConnection_id_context_correlation_id_fk" FOREIGN KEY ("connection_id","context_correlation_id") REFERENCES "public"."DidcommConnection"("id","context_correlation_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "didcommPickupInbox_state_idx" ON "DidcommPickupInbox" USING btree ("context_correlation_id","state");