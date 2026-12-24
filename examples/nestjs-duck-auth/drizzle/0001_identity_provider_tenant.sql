PRAGMA foreign_keys=OFF;--> statement-breakpoint
CREATE TABLE `__new_auth_identity_providers` (
	`id` text PRIMARY KEY NOT NULL,
	`identity_id` text NOT NULL,
	`provider_id` text NOT NULL,
	`provider_sub` text NOT NULL,
	`tenant_id` text,
	`added_at` integer DEFAULT (cast(unixepoch('subsec') * 1000 as integer)) NOT NULL,
	`added_by` text,
	FOREIGN KEY (`identity_id`) REFERENCES `auth_identities`(`id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "chk_auth_identity_providers_provider_not_blank" CHECK(provider_id <> ''),
	CONSTRAINT "chk_auth_identity_providers_sub_not_blank" CHECK(provider_sub <> ''),
	CONSTRAINT "chk_auth_identity_providers_tenant_not_blank" CHECK(tenant_id IS NULL OR tenant_id <> '')
);
--> statement-breakpoint
-- The old table has no tenant_id, so its rows get NULL. drizzle-kit wrote "tenant_id" here, which SQLite reads as the
-- string 'tenant_id' when no such column exists, and every existing row would have moved into a tenant of that name.
INSERT INTO `__new_auth_identity_providers`("id", "identity_id", "provider_id", "provider_sub", "tenant_id", "added_at", "added_by") SELECT "id", "identity_id", "provider_id", "provider_sub", NULL, "added_at", "added_by" FROM `auth_identity_providers`;--> statement-breakpoint
DROP TABLE `auth_identity_providers`;--> statement-breakpoint
ALTER TABLE `__new_auth_identity_providers` RENAME TO `auth_identity_providers`;--> statement-breakpoint
PRAGMA foreign_keys=ON;--> statement-breakpoint
CREATE UNIQUE INDEX `uq_auth_identity_providers_sub` ON `auth_identity_providers` (`provider_id`,`provider_sub`) WHERE tenant_id is null;--> statement-breakpoint
CREATE UNIQUE INDEX `uq_auth_identity_providers_sub_tenant` ON `auth_identity_providers` (`provider_id`,`provider_sub`,`tenant_id`) WHERE tenant_id is not null;--> statement-breakpoint
CREATE UNIQUE INDEX `uq_auth_identity_providers_owned` ON `auth_identity_providers` (`identity_id`,`provider_id`) WHERE tenant_id is null;--> statement-breakpoint
CREATE UNIQUE INDEX `uq_auth_identity_providers_owned_tenant` ON `auth_identity_providers` (`identity_id`,`provider_id`,`tenant_id`) WHERE tenant_id is not null;--> statement-breakpoint
CREATE INDEX `auth_identity_providers_identity` ON `auth_identity_providers` (`identity_id`,`added_at`);