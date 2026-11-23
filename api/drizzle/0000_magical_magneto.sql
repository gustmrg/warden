CREATE TYPE "public"."collection_mode" AS ENUM('push', 'pull');--> statement-breakpoint
CREATE TYPE "public"."finding_status" AS ENUM('open', 'resolved', 'accepted', 'not_applicable', 'withdrawn');--> statement-breakpoint
CREATE TYPE "public"."severity" AS ENUM('critical', 'high', 'medium', 'low', 'unknown');--> statement-breakpoint
CREATE TABLE "advisory" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"canonical_id" text NOT NULL,
	"aliases" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"title" text DEFAULT '' NOT NULL,
	"summary" text DEFAULT '' NOT NULL,
	"severity" "severity" DEFAULT 'unknown' NOT NULL,
	"cvss_vector" text,
	"cvss_score" real,
	"epss" real,
	"in_kev" boolean DEFAULT false NOT NULL,
	"published_at" timestamp with time zone,
	"modified_at" timestamp with time zone NOT NULL,
	"withdrawn_at" timestamp with time zone,
	"source" text DEFAULT 'osv' NOT NULL,
	"source_url" text,
	"license" text,
	"raw" jsonb
);
--> statement-breakpoint
CREATE TABLE "client_group" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organization_id" uuid NOT NULL,
	"name" text NOT NULL,
	"sla_days_override_json" jsonb,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "finding" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organization_id" uuid NOT NULL,
	"project_id" uuid NOT NULL,
	"package_key" text NOT NULL,
	"package_version_id" uuid NOT NULL,
	"canonical_advisory_id" text NOT NULL,
	"advisory_id" uuid NOT NULL,
	"status" "finding_status" DEFAULT 'open' NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"resolved_at" timestamp with time zone,
	"due_at" timestamp with time zone,
	"accepted_expires_at" timestamp with time zone,
	"decided_by" text,
	"justification" text,
	"external_issue_url" text
);
--> statement-breakpoint
CREATE TABLE "finding_event" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organization_id" uuid NOT NULL,
	"finding_id" uuid NOT NULL,
	"event_type" text NOT NULL,
	"from_status" "finding_status",
	"to_status" "finding_status",
	"note" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "ingest_token" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_id" uuid NOT NULL,
	"name" text DEFAULT 'default' NOT NULL,
	"token_prefix" text NOT NULL,
	"token_hash" text NOT NULL,
	"expires_at" timestamp with time zone,
	"revoked_at" timestamp with time zone,
	"last_used_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "organization" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"default_sla_days_json" jsonb DEFAULT '{"kev":7,"critical":15,"high":30,"medium":90,"low":null}'::jsonb NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "package_advisory" (
	"package_version_id" uuid NOT NULL,
	"advisory_id" uuid NOT NULL,
	"fixed_version" text,
	CONSTRAINT "package_advisory_package_version_id_advisory_id_pk" PRIMARY KEY("package_version_id","advisory_id")
);
--> statement-breakpoint
CREATE TABLE "package_version" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"purl" text NOT NULL,
	"ecosystem" text NOT NULL,
	"name" text NOT NULL,
	"version" text NOT NULL
);
--> statement-breakpoint
CREATE TABLE "project" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organization_id" uuid NOT NULL,
	"group_id" uuid NOT NULL,
	"name" text NOT NULL,
	"collection_mode" "collection_mode" DEFAULT 'push' NOT NULL,
	"scan_interval_hours" integer DEFAULT 12 NOT NULL,
	"stale_after_days" integer DEFAULT 14,
	"private_package_patterns" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"repo_ref" text,
	"last_evaluated_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "snapshot" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organization_id" uuid NOT NULL,
	"project_id" uuid NOT NULL,
	"commit_sha" text NOT NULL,
	"content_hash" text NOT NULL,
	"source" text DEFAULT 'cyclonedx' NOT NULL,
	"received_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "snapshot_component" (
	"snapshot_id" uuid NOT NULL,
	"package_version_id" uuid NOT NULL,
	"is_direct" boolean DEFAULT false NOT NULL,
	"is_dev" boolean DEFAULT false NOT NULL,
	"manifest_path" text DEFAULT '' NOT NULL,
	"introduced_by" text,
	CONSTRAINT "snapshot_component_snapshot_id_package_version_id_manifest_path_pk" PRIMARY KEY("snapshot_id","package_version_id","manifest_path")
);
--> statement-breakpoint
CREATE TABLE "source_sync" (
	"source" text PRIMARY KEY NOT NULL,
	"last_synced_at" timestamp with time zone NOT NULL,
	"cursor" text
);
--> statement-breakpoint
ALTER TABLE "client_group" ADD CONSTRAINT "client_group_organization_id_organization_id_fk" FOREIGN KEY ("organization_id") REFERENCES "public"."organization"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "finding" ADD CONSTRAINT "finding_organization_id_organization_id_fk" FOREIGN KEY ("organization_id") REFERENCES "public"."organization"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "finding" ADD CONSTRAINT "finding_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "finding" ADD CONSTRAINT "finding_package_version_id_package_version_id_fk" FOREIGN KEY ("package_version_id") REFERENCES "public"."package_version"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "finding" ADD CONSTRAINT "finding_advisory_id_advisory_id_fk" FOREIGN KEY ("advisory_id") REFERENCES "public"."advisory"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "finding_event" ADD CONSTRAINT "finding_event_organization_id_organization_id_fk" FOREIGN KEY ("organization_id") REFERENCES "public"."organization"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "finding_event" ADD CONSTRAINT "finding_event_finding_id_finding_id_fk" FOREIGN KEY ("finding_id") REFERENCES "public"."finding"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ingest_token" ADD CONSTRAINT "ingest_token_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "package_advisory" ADD CONSTRAINT "package_advisory_package_version_id_package_version_id_fk" FOREIGN KEY ("package_version_id") REFERENCES "public"."package_version"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "package_advisory" ADD CONSTRAINT "package_advisory_advisory_id_advisory_id_fk" FOREIGN KEY ("advisory_id") REFERENCES "public"."advisory"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "project" ADD CONSTRAINT "project_organization_id_organization_id_fk" FOREIGN KEY ("organization_id") REFERENCES "public"."organization"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "project" ADD CONSTRAINT "project_group_id_client_group_id_fk" FOREIGN KEY ("group_id") REFERENCES "public"."client_group"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "snapshot" ADD CONSTRAINT "snapshot_organization_id_organization_id_fk" FOREIGN KEY ("organization_id") REFERENCES "public"."organization"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "snapshot" ADD CONSTRAINT "snapshot_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "snapshot_component" ADD CONSTRAINT "snapshot_component_snapshot_id_snapshot_id_fk" FOREIGN KEY ("snapshot_id") REFERENCES "public"."snapshot"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "snapshot_component" ADD CONSTRAINT "snapshot_component_package_version_id_package_version_id_fk" FOREIGN KEY ("package_version_id") REFERENCES "public"."package_version"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "advisory_canonical_id_idx" ON "advisory" USING btree ("canonical_id");--> statement-breakpoint
CREATE INDEX "client_group_org_idx" ON "client_group" USING btree ("organization_id");--> statement-breakpoint
CREATE UNIQUE INDEX "finding_unique_idx" ON "finding" USING btree ("project_id","package_key","canonical_advisory_id");--> statement-breakpoint
CREATE INDEX "finding_org_status_idx" ON "finding" USING btree ("organization_id","status");--> statement-breakpoint
CREATE INDEX "finding_project_status_idx" ON "finding" USING btree ("project_id","status");--> statement-breakpoint
CREATE INDEX "finding_event_finding_idx" ON "finding_event" USING btree ("finding_id","created_at");--> statement-breakpoint
CREATE UNIQUE INDEX "ingest_token_hash_idx" ON "ingest_token" USING btree ("token_hash");--> statement-breakpoint
CREATE INDEX "ingest_token_project_idx" ON "ingest_token" USING btree ("project_id");--> statement-breakpoint
CREATE INDEX "package_advisory_adv_idx" ON "package_advisory" USING btree ("advisory_id");--> statement-breakpoint
CREATE UNIQUE INDEX "package_version_purl_idx" ON "package_version" USING btree ("purl");--> statement-breakpoint
CREATE INDEX "package_version_eco_name_idx" ON "package_version" USING btree ("ecosystem","name");--> statement-breakpoint
CREATE INDEX "project_org_idx" ON "project" USING btree ("organization_id");--> statement-breakpoint
CREATE INDEX "project_group_idx" ON "project" USING btree ("group_id");--> statement-breakpoint
CREATE INDEX "snapshot_project_received_idx" ON "snapshot" USING btree ("project_id","received_at");--> statement-breakpoint
CREATE INDEX "snapshot_org_idx" ON "snapshot" USING btree ("organization_id");--> statement-breakpoint
CREATE INDEX "snapshot_component_pkg_idx" ON "snapshot_component" USING btree ("package_version_id");