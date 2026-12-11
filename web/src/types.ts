export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingCategory =
  | 'secret'
  | 'ast-vulnerability'
  | 'supply-chain'
  | 'ci-workflow'
  | 'sensitive-file';

export interface Finding {
  id: string;
  category: FindingCategory;
  severity: Severity;
  title: string;
  message: string;
  filePath: string;
  line: number;
  evidence: string;
  remediation: string;
  aiFixSuggestion?: string;
}

export interface WebhookDeliveryRecord {
  id: string;
  target: 'n8n' | 'github_check' | 'github_comment';
  status: 'delivered' | 'failed' | 'skipped';
  httpStatus?: number;
  errorMessage?: string;
  createdAt: string;
}

export interface StoredScan {
  id: string;
  source: 'github_webhook' | 'manual_api' | 'cli';
  verdict: 'pass' | 'fail';
  riskScore: number;
  summary: {
    total: number;
    bySeverity: Record<Severity, number>;
    filesScanned: number;
  };
  findings: Finding[];
  scannedAt: string;
  n8nStatus: 'delivered' | 'failed' | 'skipped';
  deliveries: WebhookDeliveryRecord[];
  metadata?: {
    repository?: string;
    prNumber?: number;
    headSha?: string;
    author?: string;
    title?: string;
  };
  geminiTriage?: {
    executiveSummary: string;
    falsePositiveNotes?: string;
  };
}

export interface HealthResponse {
  status: string;
  storeDriver: 'postgres' | 'memory';
  policy: {
    failOnSeverity: Severity;
    maxRiskScore: number;
  };
  integrations: {
    githubConfigured: boolean;
    githubWebhookSecretConfigured: boolean;
    geminiConfigured: boolean;
    n8nConfigured: boolean;
  };
}

export interface ManualScanPayload {
  files?: Array<{
    filename: string;
    status: 'added' | 'modified' | 'removed' | 'renamed';
    fullContent?: string;
    patch?: string;
  }>;
  unifiedDiff?: string;
  metadata?: {
    repository?: string;
    prNumber?: number;
    author?: string;
    title?: string;
  };
  useGemini: boolean;
  dispatchN8n: boolean;
}
