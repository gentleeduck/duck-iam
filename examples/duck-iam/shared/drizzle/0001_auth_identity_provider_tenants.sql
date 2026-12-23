DROP INDEX "uq_auth_identity_providers_sub";--> statement-breakpoint
DROP INDEX "uq_auth_identity_providers_owned";--> statement-breakpoint
ALTER TABLE "auth_identity_providers" ADD COLUMN "tenant_id" text;--> statement-breakpoint
CREATE UNIQUE INDEX "uq_auth_identity_providers_sub_tenant" ON "auth_identity_providers" USING btree ("provider_id","provider_sub","tenant_id") WHERE tenant_id is not null;--> statement-breakpoint
CREATE UNIQUE INDEX "uq_auth_identity_providers_owned_tenant" ON "auth_identity_providers" USING btree ("identity_id","provider_id","tenant_id") WHERE tenant_id is not null;--> statement-breakpoint
CREATE UNIQUE INDEX "uq_auth_identity_providers_sub" ON "auth_identity_providers" USING btree ("provider_id","provider_sub") WHERE tenant_id is null;--> statement-breakpoint
CREATE UNIQUE INDEX "uq_auth_identity_providers_owned" ON "auth_identity_providers" USING btree ("identity_id","provider_id") WHERE tenant_id is null;--> statement-breakpoint
ALTER TABLE "auth_identity_providers" ADD CONSTRAINT "chk_auth_identity_providers_tenant_not_blank" CHECK (tenant_id IS NULL OR tenant_id <> '');