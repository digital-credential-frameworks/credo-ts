PRAGMA foreign_keys=OFF;--> statement-breakpoint
CREATE TABLE `__new_TenantRouting` (
	`context_correlation_id` text NOT NULL,
	`id` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`metadata` text,
	`custom_tags` text,
	`tenant_id` text NOT NULL,
	`recipient_key_fingerprint` text,
	`recipient_did` text,
	PRIMARY KEY(`context_correlation_id`, `id`),
	FOREIGN KEY (`context_correlation_id`) REFERENCES `Context`(`context_correlation_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`tenant_id`,`context_correlation_id`) REFERENCES `Tenant`(`id`,`context_correlation_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
INSERT INTO `__new_TenantRouting`("context_correlation_id", "id", "created_at", "updated_at", "metadata", "custom_tags", "tenant_id", "recipient_key_fingerprint", "recipient_did") SELECT "context_correlation_id", "id", "created_at", "updated_at", "metadata", "custom_tags", "tenant_id", "recipient_key_fingerprint", NULL FROM `TenantRouting`;--> statement-breakpoint
DROP TABLE `TenantRouting`;--> statement-breakpoint
ALTER TABLE `__new_TenantRouting` RENAME TO `TenantRouting`;--> statement-breakpoint
PRAGMA foreign_keys=ON;