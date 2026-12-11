import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { desc, eq, inArray } from 'drizzle-orm';
import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import { Pool } from 'pg';
import type {
  DeliveryStatus,
  DeliveryTarget,
  Finding,
  FindingCategory,
  RiskReport,
  ScanSource,
  StoredScan,
  WebhookDeliveryRecord,
} from '../types/security.js';
import * as schema from './schema.js';

export interface SaveScanInput {
  source: ScanSource;
  report: RiskReport;
  n8nStatus?: DeliveryStatus;
}

export interface RecordDeliveryInput {
  scanId: string;
  target: DeliveryTarget;
  status: DeliveryStatus;
  httpStatus?: number;
  errorMessage?: string;
}

export interface ScanStore {
  readonly driver: 'postgres' | 'memory';
  saveScan(input: SaveScanInput): Promise<StoredScan>;
  listScans(limit?: number): Promise<StoredScan[]>;
  getScanById(id: string): Promise<StoredScan | undefined>;
  deleteScan(id: string): Promise<boolean>;
  recordDelivery(input: RecordDeliveryInput): Promise<void>;
  close(): Promise<void>;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function mapFindingRows(rows: (typeof schema.findings.$inferSelect)[]): Finding[] {
  return rows.map((row) => ({
    id: row.ruleId,
    category: row.category as FindingCategory,
    severity: row.severity,
    title: row.title,
    message: row.message,
    filePath: row.filePath,
    line: row.line,
    evidence: row.evidence,
    remediation: row.remediation,
    ...(row.aiFixSuggestion ? { aiFixSuggestion: row.aiFixSuggestion } : {}),
  }));
}

function mapDeliveryRows(
  rows: (typeof schema.webhookDeliveries.$inferSelect)[],
): WebhookDeliveryRecord[] {
  return rows.map((row) => ({
    id: row.id,
    target: row.target,
    status: row.status,
    ...(row.httpStatus !== null ? { httpStatus: row.httpStatus } : {}),
    ...(row.errorMessage ? { errorMessage: row.errorMessage } : {}),
    createdAt: row.createdAt.toISOString(),
  }));
}

export class PostgresScanStore implements ScanStore {
  readonly driver = 'postgres' as const;
  private readonly pool: Pool;
  private readonly db: NodePgDatabase<typeof schema>;

  constructor(databaseUrl: string) {
    this.pool = new Pool({ connectionString: databaseUrl, max: 10 });
    this.db = drizzle(this.pool, { schema });
  }

  async verifyConnection(): Promise<void> {
    await this.pool.query('SELECT 1');
  }

  async runMigrations(migrationsFolder = path.resolve(process.cwd(), 'drizzle')): Promise<void> {
    if (!fs.existsSync(migrationsFolder)) {
      return;
    }

    // Avoid failing on initial CREATE TABLE when tables already exist from `drizzle-kit push`
    const { rows } = await this.pool.query<{
      scans_table: string | null;
      mig_table: string | null;
    }>(
      "SELECT to_regclass('public.scans')::text AS scans_table, to_regclass('drizzle.__drizzle_migrations')::text AS mig_table",
    );

    const status = rows[0];
    if (status?.scans_table && !status.mig_table) {
      console.info(
        '[mergewatch] Existing schema detected without Drizzle migration history; skipping initial migration.',
      );
      return;
    }

    await migrate(this.db, { migrationsFolder });
    console.info('[mergewatch] PostgreSQL Drizzle migrations applied.');
  }

  async saveScan(input: SaveScanInput): Promise<StoredScan> {
    const { source, report, n8nStatus = 'skipped' } = input;

    const insertedScan = await this.db.transaction(async (tx) => {
      const [scanRow] = await tx
        .insert(schema.scans)
        .values({
          source,
          repository: report.metadata?.repository ?? null,
          prNumber: report.metadata?.prNumber ?? null,
          headSha: report.metadata?.headSha ?? null,
          author: report.metadata?.author ?? null,
          title: report.metadata?.title ?? null,
          verdict: report.verdict,
          riskScore: report.riskScore,
          filesScanned: report.summary.filesScanned,
          findingsCount: report.summary.total,
          summaryBySeverity: report.summary.bySeverity,
          geminiSummary: report.geminiTriage?.executiveSummary ?? null,
          n8nStatus,
        })
        .returning();

      if (!scanRow) {
        throw new Error('Failed to insert scan row into PostgreSQL');
      }

      if (report.findings.length > 0) {
        await tx.insert(schema.findings).values(
          report.findings.map((finding) => ({
            scanId: scanRow.id,
            ruleId: finding.id,
            category: finding.category,
            severity: finding.severity,
            title: finding.title,
            message: finding.message,
            filePath: finding.filePath,
            line: finding.line,
            evidence: finding.evidence,
            remediation: finding.remediation,
            aiFixSuggestion: finding.aiFixSuggestion ?? null,
          })),
        );
      }

      return scanRow;
    });

    return {
      ...report,
      id: insertedScan.id,
      source,
      n8nStatus: insertedScan.n8nStatus,
      scannedAt: insertedScan.createdAt.toISOString(),
      deliveries: [],
    };
  }

  async listScans(limit = 25): Promise<StoredScan[]> {
    const boundedLimit = Math.min(Math.max(limit, 1), 100);
    const scanRows = await this.db
      .select()
      .from(schema.scans)
      .orderBy(desc(schema.scans.createdAt))
      .limit(boundedLimit);

    if (scanRows.length === 0) return [];

    const scanIds = scanRows.map((s) => s.id);
    const [findingRows, deliveryRows] = await Promise.all([
      this.db.select().from(schema.findings).where(inArray(schema.findings.scanId, scanIds)),
      this.db
        .select()
        .from(schema.webhookDeliveries)
        .where(inArray(schema.webhookDeliveries.scanId, scanIds)),
    ]);

    const findingsByScan = new Map<string, (typeof schema.findings.$inferSelect)[]>();
    for (const row of findingRows) {
      const list = findingsByScan.get(row.scanId) ?? [];
      list.push(row);
      findingsByScan.set(row.scanId, list);
    }

    const deliveriesByScan = new Map<string, (typeof schema.webhookDeliveries.$inferSelect)[]>();
    for (const row of deliveryRows) {
      const list = deliveriesByScan.get(row.scanId) ?? [];
      list.push(row);
      deliveriesByScan.set(row.scanId, list);
    }

    return scanRows.map((row) => this.hydrateScan(row, findingsByScan.get(row.id) ?? [], deliveriesByScan.get(row.id) ?? []));
  }

  async getScanById(id: string): Promise<StoredScan | undefined> {
    if (!UUID_RE.test(id)) return undefined;
    const [scanRow] = await this.db.select().from(schema.scans).where(eq(schema.scans.id, id));
    if (!scanRow) return undefined;

    const [findingRows, deliveryRows] = await Promise.all([
      this.db.select().from(schema.findings).where(eq(schema.findings.scanId, id)),
      this.db.select().from(schema.webhookDeliveries).where(eq(schema.webhookDeliveries.scanId, id)),
    ]);

    return this.hydrateScan(scanRow, findingRows, deliveryRows);
  }

  async deleteScan(id: string): Promise<boolean> {
    if (!UUID_RE.test(id)) return false;
    const deleted = await this.db
      .delete(schema.scans)
      .where(eq(schema.scans.id, id))
      .returning({ id: schema.scans.id });
    return deleted.length > 0;
  }

  async recordDelivery(input: RecordDeliveryInput): Promise<void> {
    await this.db.transaction(async (tx) => {
      await tx.insert(schema.webhookDeliveries).values({
        scanId: input.scanId,
        target: input.target,
        status: input.status,
        httpStatus: input.httpStatus ?? null,
        errorMessage: input.errorMessage ?? null,
      });

      if (input.target === 'n8n') {
        await tx
          .update(schema.scans)
          .set({ n8nStatus: input.status })
          .where(eq(schema.scans.id, input.scanId));
      }
    });
  }

  async close(): Promise<void> {
    await this.pool.end();
  }

  private hydrateScan(
    row: typeof schema.scans.$inferSelect,
    findingRows: (typeof schema.findings.$inferSelect)[],
    deliveryRows: (typeof schema.webhookDeliveries.$inferSelect)[],
  ): StoredScan {
    const metadata = {
      ...(row.repository ? { repository: row.repository } : {}),
      ...(row.prNumber !== null ? { prNumber: row.prNumber } : {}),
      ...(row.headSha ? { headSha: row.headSha } : {}),
      ...(row.author ? { author: row.author } : {}),
      ...(row.title ? { title: row.title } : {}),
    };

    return {
      id: row.id,
      source: row.source,
      verdict: row.verdict,
      riskScore: row.riskScore,
      summary: {
        total: row.findingsCount,
        bySeverity: row.summaryBySeverity,
        filesScanned: row.filesScanned,
      },
      findings: mapFindingRows(findingRows),
      scannedAt: row.createdAt.toISOString(),
      n8nStatus: row.n8nStatus,
      deliveries: mapDeliveryRows(deliveryRows),
      ...(Object.keys(metadata).length > 0 ? { metadata } : {}),
      ...(row.geminiSummary
        ? { geminiTriage: { executiveSummary: row.geminiSummary, findingFixes: [] } }
        : {}),
    };
  }
}

export class InMemoryScanStore implements ScanStore {
  readonly driver = 'memory' as const;
  private readonly scansList: StoredScan[] = [];

  async saveScan(input: SaveScanInput): Promise<StoredScan> {
    const record: StoredScan = {
      ...input.report,
      id: randomUUID(),
      source: input.source,
      n8nStatus: input.n8nStatus ?? 'skipped',
      deliveries: [],
    };
    this.scansList.unshift(record);
    return record;
  }

  async listScans(limit = 25): Promise<StoredScan[]> {
    const bounded = Math.min(Math.max(limit, 1), 100);
    return this.scansList.slice(0, bounded);
  }

  async getScanById(id: string): Promise<StoredScan | undefined> {
    return this.scansList.find((s) => s.id === id);
  }

  async deleteScan(id: string): Promise<boolean> {
    const idx = this.scansList.findIndex((s) => s.id === id);
    if (idx < 0) return false;
    this.scansList.splice(idx, 1);
    return true;
  }

  async recordDelivery(input: RecordDeliveryInput): Promise<void> {
    const targetScan = this.scansList.find((s) => s.id === input.scanId);
    if (!targetScan) return;

    targetScan.deliveries.push({
      id: randomUUID(),
      target: input.target,
      status: input.status,
      ...(input.httpStatus !== undefined ? { httpStatus: input.httpStatus } : {}),
      ...(input.errorMessage ? { errorMessage: input.errorMessage } : {}),
      createdAt: new Date().toISOString(),
    });

    if (input.target === 'n8n') {
      targetScan.n8nStatus = input.status;
    }
  }

  async close(): Promise<void> {
    // No-op for in-memory store
  }
}
