import { z } from 'zod';

export const SeveritySchema = z.enum(['critical', 'high', 'medium', 'low', 'info']);
export type Severity = z.infer<typeof SeveritySchema>;

export const FindingCategorySchema = z.enum([
  'secret',
  'ast-vulnerability',
  'supply-chain',
  'ci-workflow',
  'sensitive-file',
]);
export type FindingCategory = z.infer<typeof FindingCategorySchema>;

export const FindingSchema = z.object({
  id: z.string(),
  category: FindingCategorySchema,
  severity: SeveritySchema,
  title: z.string(),
  message: z.string(),
  filePath: z.string(),
  line: z.number().int().positive(),
  evidence: z.string(),
  remediation: z.string(),
  aiFixSuggestion: z.string().optional(),
});
export type Finding = z.infer<typeof FindingSchema>;

export const ScanFileStatusSchema = z.enum(['added', 'modified', 'removed', 'renamed']);
export type ScanFileStatus = z.infer<typeof ScanFileStatusSchema>;

export const ScanFileInputSchema = z.object({
  filename: z.string().min(1),
  status: ScanFileStatusSchema.default('modified'),
  patch: z.string().optional(),
  fullContent: z.string().optional(),
});
export type ScanFileInput = z.infer<typeof ScanFileInputSchema>;

export const GeminiTriageSchema = z.object({
  executiveSummary: z.string(),
  falsePositiveNotes: z.string().optional(),
  findingFixes: z
    .array(
      z.object({
        ruleId: z.string(),
        filePath: z.string(),
        line: z.number().int().positive(),
        fixSuggestion: z.string(),
      }),
    )
    .default([]),
});
export type GeminiTriage = z.infer<typeof GeminiTriageSchema>;

export interface ChangedLine {
  lineNumber: number;
  content: string;
}

export interface RiskPolicy {
  failOnSeverity: Severity;
  maxRiskScore: number;
}

export interface ScanMetadata {
  repository?: string;
  prNumber?: number;
  headSha?: string;
  author?: string;
  title?: string;
}

export interface RiskReport {
  verdict: 'pass' | 'fail';
  riskScore: number;
  summary: {
    total: number;
    bySeverity: Record<Severity, number>;
    filesScanned: number;
  };
  findings: Finding[];
  scannedAt: string;
  metadata?: ScanMetadata;
  geminiTriage?: GeminiTriage;
}

export type ScanSource = 'github_webhook' | 'manual_api' | 'cli';

export type DeliveryTarget = 'n8n' | 'github_check' | 'github_comment';
export type DeliveryStatus = 'delivered' | 'failed' | 'skipped';

export interface WebhookDeliveryRecord {
  id: string;
  target: DeliveryTarget;
  status: DeliveryStatus;
  httpStatus?: number;
  errorMessage?: string;
  createdAt: string;
}

export interface StoredScan extends RiskReport {
  id: string;
  source: ScanSource;
  n8nStatus: DeliveryStatus;
  deliveries: WebhookDeliveryRecord[];
}

export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 1,
  low: 5,
  medium: 15,
  high: 30,
  critical: 50,
};
