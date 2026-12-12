import type { HealthResponse, ManualScanPayload, StoredScan } from './types';

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });

  if (!response.ok) {
    const body = (await response.json().catch(() => ({}))) as { error?: string };
    throw new Error(body.error ?? `Request failed with HTTP ${response.status}`);
  }

  return (await response.json()) as T;
}

export function fetchHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>('/api/health');
}

export async function fetchScans(limit = 30): Promise<StoredScan[]> {
  const data = await requestJson<{ scans: StoredScan[] }>(`/api/scans?limit=${limit}`);
  return data.scans;
}

export async function runManualScan(payload: ManualScanPayload): Promise<StoredScan> {
  const data = await requestJson<{ scan: StoredScan }>('/api/scan', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  return data.scan;
}

export async function runGitHubPrScan(payload: {
  prUrl: string;
  useGemini: boolean;
  dispatchN8n: boolean;
}): Promise<StoredScan> {
  const data = await requestJson<{ scan: StoredScan }>('/api/scan/github-pr', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  return data.scan;
}

export async function deleteScan(id: string): Promise<void> {
  await requestJson<{ deleted: boolean }>(`/api/scans/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}
