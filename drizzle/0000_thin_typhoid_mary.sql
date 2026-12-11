CREATE TABLE "findings" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"scan_id" uuid NOT NULL,
	"rule_id" text NOT NULL,
	"category" text NOT NULL,
	"severity" text NOT NULL,
	"title" text NOT NULL,
	"message" text NOT NULL,
	"file_path" text NOT NULL,
	"line" integer NOT NULL,
	"evidence" text NOT NULL,
	"remediation" text NOT NULL,
	"ai_fix_suggestion" text
);
--> statement-breakpoint
CREATE TABLE "scans" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"source" text NOT NULL,
	"repository" text,
	"pr_number" integer,
	"head_sha" text,
	"author" text,
	"title" text,
	"verdict" text NOT NULL,
	"risk_score" integer NOT NULL,
	"files_scanned" integer NOT NULL,
	"findings_count" integer NOT NULL,
	"summary_by_severity" jsonb NOT NULL,
	"gemini_summary" text,
	"n8n_status" text DEFAULT 'skipped' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "webhook_deliveries" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"scan_id" uuid NOT NULL,
	"target" text NOT NULL,
	"status" text NOT NULL,
	"http_status" integer,
	"error_message" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "findings" ADD CONSTRAINT "findings_scan_id_scans_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scans"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "webhook_deliveries" ADD CONSTRAINT "webhook_deliveries_scan_id_scans_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scans"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "findings_scan_id_idx" ON "findings" USING btree ("scan_id");--> statement-breakpoint
CREATE INDEX "scans_created_at_idx" ON "scans" USING btree ("created_at");--> statement-breakpoint
CREATE INDEX "scans_repository_idx" ON "scans" USING btree ("repository");--> statement-breakpoint
CREATE INDEX "scans_verdict_idx" ON "scans" USING btree ("verdict");--> statement-breakpoint
CREATE INDEX "webhook_deliveries_scan_id_idx" ON "webhook_deliveries" USING btree ("scan_id");