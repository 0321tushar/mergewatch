import { CheckCircle2, FileCode2, XCircle } from 'lucide-react';
import type { Severity, StoredScan } from '../types';

const SEVERITY_BADGE: Record<Severity, string> = {
  critical: 'bg-[#ffebe9] text-[#cf222e] border-[#cf222e]/30',
  high: 'bg-[#fff1e5] text-[#bc4c00] border-[#bc4c00]/30',
  medium: 'bg-[#fff8c5] text-[#9a6700] border-[#9a6700]/30',
  low: 'bg-[#ddf4ff] text-[#0969da] border-[#0969da]/30',
  info: 'bg-[#f6f8fa] text-[#656d76] border-[#d0d7de]',
};

interface ScanReportProps {
  scan: StoredScan | null;
  maxRiskScore: number;
  severityFilter: Severity | 'all';
  onChangeFilter: (filter: Severity | 'all') => void;
}

export function ScanReport({
  scan,
  maxRiskScore,
  severityFilter,
  onChangeFilter,
}: ScanReportProps) {
  if (!scan) {
    return (
      <div className="flex min-h-[380px] flex-col items-center justify-center rounded-md border border-dashed border-[#d0d7de] bg-white p-8 text-center">
        <FileCode2 className="h-8 w-8 text-[#656d76]" />
        <h2 className="mt-2.5 text-sm font-semibold text-[#1f2328]">No Scan Selected</h2>
        <p className="mt-1 max-w-sm text-xs text-[#656d76]">
          Run a check from the Playground on the left or pick a past scan from History.
        </p>
      </div>
    );
  }

  const filteredFindings =
    severityFilter === 'all'
      ? scan.findings
      : scan.findings.filter((f) => f.severity === severityFilter);

  return (
    <div className="space-y-4 rounded-md border border-[#d0d7de] bg-white p-5">
      {/* Verdict Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#d0d7de] pb-4">
        <div>
          <div className="flex items-center gap-2">
            {scan.verdict === 'pass' ? (
              <CheckCircle2 className="h-5 w-5 text-[#1a7f37]" />
            ) : (
              <XCircle className="h-5 w-5 text-[#cf222e]" />
            )}
            <h2 className="text-base font-semibold text-[#1f2328]">
              {scan.verdict === 'pass' ? 'Check Passed' : 'Merge Blocked'}
            </h2>
          </div>
          <p className="mt-1 text-xs text-[#656d76]">
            {scan.metadata?.repository ?? 'local-scan'} · {scan.metadata?.title ?? scan.source} ·{' '}
            {new Date(scan.scannedAt).toLocaleString()}
          </p>
        </div>

        <div className="text-right">
          <div className="text-xs text-[#656d76]">Risk Score</div>
          <div
            className={`font-mono text-2xl font-semibold ${
              scan.riskScore > maxRiskScore ? 'text-[#cf222e]' : 'text-[#1a7f37]'
            }`}
          >
            {scan.riskScore}
            <span className="text-sm font-normal text-[#656d76]">/100</span>
          </div>
        </div>
      </div>

      {/* Delivery Status */}
      {scan.deliveries.length > 0 && (
        <div className="flex flex-wrap gap-2 text-xs">
          {scan.deliveries.map((d) => (
            <span
              key={d.id}
              className={`rounded border px-2 py-0.5 font-mono ${
                d.status === 'delivered'
                  ? 'border-[#1a7f37]/30 bg-[#dafbe1] text-[#1a7f37]'
                  : d.status === 'failed'
                    ? 'border-[#cf222e]/30 bg-[#ffebe9] text-[#cf222e]'
                    : 'border-[#d0d7de] bg-[#f6f8fa] text-[#656d76]'
              }`}
            >
              {d.target}:{d.status}
              {d.errorMessage ? ` (${d.errorMessage})` : ''}
            </span>
          ))}
        </div>
      )}

      {/* Gemini Summary */}
      {scan.geminiTriage?.executiveSummary && (
        <div className="rounded-md border border-[#0969da]/30 bg-[#ddf4ff]/50 p-3 text-xs text-[#1f2328]">
          <div className="mb-1 font-semibold text-[#0969da]">Gemini Remediation Summary</div>
          <p className="leading-relaxed">{scan.geminiTriage.executiveSummary}</p>
        </div>
      )}

      {/* Severity Filter Tabs */}
      <div className="flex flex-wrap items-center gap-1.5">
        {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
          <button
            key={sev}
            type="button"
            onClick={() => onChangeFilter(sev)}
            className={`rounded border px-2.5 py-1 text-xs font-medium capitalize ${
              severityFilter === sev
                ? 'border-[#1f2328] bg-[#1f2328] text-white'
                : 'border-[#d0d7de] bg-[#f6f8fa] text-[#1f2328] hover:bg-[#eaeef2]'
            }`}
          >
            {sev}{' '}
            {sev === 'all'
              ? `(${scan.summary.total})`
              : `(${scan.summary.bySeverity[sev]})`}
          </button>
        ))}
      </div>

      {/* Findings List */}
      <div className="space-y-3">
        {filteredFindings.length === 0 ? (
          <div className="rounded-md border border-[#d0d7de] bg-[#f6f8fa] p-5 text-center text-xs text-[#656d76]">
            No findings match this filter.
          </div>
        ) : (
          filteredFindings.map((finding, idx) => (
            <div
              key={`${finding.id}-${finding.filePath}-${finding.line}-${idx}`}
              className="space-y-2 rounded-md border border-[#d0d7de] bg-[#f6f8fa]/50 p-3.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${SEVERITY_BADGE[finding.severity]}`}
                  >
                    {finding.severity}
                  </span>
                  <span className="font-mono text-xs font-medium text-[#1f2328]">{finding.id}</span>
                </div>
                <span className="font-mono text-xs text-[#656d76]">
                  {finding.filePath}:{finding.line}
                </span>
              </div>

              <div>
                <h3 className="text-sm font-semibold text-[#1f2328]">{finding.title}</h3>
                <p className="mt-0.5 text-xs text-[#656d76]">{finding.message}</p>
              </div>

              <pre className="overflow-x-auto rounded border border-[#d0d7de] bg-white px-3 py-2 font-mono text-[11px] text-[#cf222e]">
                {finding.evidence}
              </pre>

              <p className="text-xs text-[#1f2328]">
                <strong className="text-[#1a7f37]">Fix:</strong> {finding.remediation}
              </p>

              {finding.aiFixSuggestion && (
                <p className="rounded border border-[#0969da]/25 bg-[#ddf4ff]/40 px-2.5 py-1.5 text-xs text-[#1f2328]">
                  <strong className="text-[#0969da]">Gemini Fix:</strong> {finding.aiFixSuggestion}
                </p>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
