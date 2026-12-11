CREATE TABLE `DidcommPickupInbox` (
	`context_correlation_id` text NOT NULL,
	`id` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`metadata` text,
	`custom_tags` text,
	`connection_id` text NOT NULL,
	`message_id` text NOT NULL,
	`message` text NOT NULL,
	`received_at` integer,
	`state` text NOT NULL,
	`attempts` integer NOT NULL,
	`last_error` text,
	PRIMARY KEY(`context_correlation_id`, `id`),
	FOREIGN KEY (`context_correlation_id`) REFERENCES `Context`(`context_correlation_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`connection_id`,`context_correlation_id`) REFERENCES `DidcommConnection`(`id`,`context_correlation_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `didcommPickupInbox_state_idx` ON `DidcommPickupInbox` (`context_correlation_id`,`state`);--> statement-breakpoint
CREATE UNIQUE INDEX `DidcommPickupInbox_context_correlation_id_connection_id_message_id_unique` ON `DidcommPickupInbox` (`context_correlation_id`,`connection_id`,`message_id`);