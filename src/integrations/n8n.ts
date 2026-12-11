import { createHmac } from 'node:crypto';
import type { DeliveryStatus, RiskReport } from '../types/security.js';

export interface N8nDispatchOptions {
  webhookUrl?: string;
  webhookSecret?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export interface N8nDispatchResult {
  status: DeliveryStatus;
  httpStatus?: number;
  errorMessage?: string;
}

export async function dispatchReportToN8n(
  scanId: string,
  report: RiskReport,
  options: N8nDispatchOptions,
): Promise<N8nDispatchResult> {
  if (!options.webhookUrl) {
    return { status: 'skipped' };
  }

  const payload = JSON.stringify({
    event: 'mergewatch.scan.completed',
    scanId,
    verdict: report.verdict,
    riskScore: report.riskScore,
    summary: report.summary,
    metadata: report.metadata ?? {},
    highestSeverity: report.findings[0]?.severity ?? 'info',
    findings: report.findings.slice(0, 20),
    geminiTriage: report.geminiTriage ?? null,
    scannedAt: report.scannedAt,
  });

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-MergeWatch-Event': 'scan.completed',
  };

  if (options.webhookSecret) {
    const signature = createHmac('sha256', options.webhookSecret).update(payload).digest('hex');
    headers['X-MergeWatch-Signature'] = `sha256=${signature}`;
  }

  const fetchFn = options.fetchImpl ?? fetch;
  try {
    const response = await fetchFn(options.webhookUrl, {
      method: 'POST',
      headers,
      body: payload,
      signal: AbortSignal.timeout(options.timeoutMs ?? 5000),
    });

    if (!response.ok) {
      return {
        status: 'failed',
        httpStatus: response.status,
        errorMessage: `n8n webhook responded with HTTP ${response.status}`,
      };
    }

    return { status: 'delivered', httpStatus: response.status };
  } catch (err) {
    return {
      status: 'failed',
      errorMessage: err instanceof Error ? err.message : 'Unknown n8n dispatch error',
    };
  }
}
