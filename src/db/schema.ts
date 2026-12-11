import { index, integer, jsonb, pgTable, text, timestamp, uuid } from 'drizzle-orm/pg-core';
import type { DeliveryStatus, DeliveryTarget, ScanSource, Severity } from '../types/security.js';

export const scans = pgTable(
  'scans',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    source: text('source').$type<ScanSource>().notNull(),
    repository: text('repository'),
    prNumber: integer('pr_number'),
    headSha: text('head_sha'),
    author: text('author'),
    title: text('title'),
    verdict: text('verdict').$type<'pass' | 'fail'>().notNull(),
    riskScore: integer('risk_score').notNull(),
    filesScanned: integer('files_scanned').notNull(),
    findingsCount: integer('findings_count').notNull(),
    summaryBySeverity: jsonb('summary_by_severity').$type<Record<Severity, number>>().notNull(),
    geminiSummary: text('gemini_summary'),
    n8nStatus: text('n8n_status').$type<DeliveryStatus>().notNull().default('skipped'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('scans_created_at_idx').on(table.createdAt),
    index('scans_repository_idx').on(table.repository),
    index('scans_verdict_idx').on(table.verdict),
  ],
);

export const findings = pgTable(
  'findings',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    scanId: uuid('scan_id')
      .notNull()
      .references(() => scans.id, { onDelete: 'cascade' }),
    ruleId: text('rule_id').notNull(),
    category: text('category').notNull(),
    severity: text('severity').$type<Severity>().notNull(),
    title: text('title').notNull(),
    message: text('message').notNull(),
    filePath: text('file_path').notNull(),
    line: integer('line').notNull(),
    evidence: text('evidence').notNull(),
    remediation: text('remediation').notNull(),
    aiFixSuggestion: text('ai_fix_suggestion'),
  },
  (table) => [index('findings_scan_id_idx').on(table.scanId)],
);

export const webhookDeliveries = pgTable(
  'webhook_deliveries',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    scanId: uuid('scan_id')
      .notNull()
      .references(() => scans.id, { onDelete: 'cascade' }),
    target: text('target').$type<DeliveryTarget>().notNull(),
    status: text('status').$type<DeliveryStatus>().notNull(),
    httpStatus: integer('http_status'),
    errorMessage: text('error_message'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('webhook_deliveries_scan_id_idx').on(table.scanId)],
);
