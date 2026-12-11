import type { RiskReport } from '../types/security.js';

const SEVERITY_BADGE: Record<string, string> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  info: 'INFO',
};

export function formatMarkdownReport(report: RiskReport): string {
  const statusLabel = report.verdict === 'pass' ? 'PASS' : 'FAIL (Merge Blocked)';
  const lines: string[] = [
    `## MergeWatch Security Gatekeeper: ${statusLabel}`,
    '',
    `- **Risk Score:** \`${report.riskScore}/100\``,
    `- **Files Scanned:** \`${report.summary.filesScanned}\``,
    `- **Findings:** \`${report.summary.total}\` (Critical: ${report.summary.bySeverity.critical}, High: ${report.summary.bySeverity.high}, Medium: ${report.summary.bySeverity.medium}, Low: ${report.summary.bySeverity.low})`,
  ];

  if (report.geminiTriage?.executiveSummary) {
    lines.push('', '### Gemini Remediation Summary', '', report.geminiTriage.executiveSummary);
  }

  if (report.findings.length === 0) {
    lines.push('', 'No security, secret, AST, or CI/CD supply-chain issues detected in the changed lines.');
    return lines.join('\n');
  }

  lines.push(
    '',
    '| Severity | Rule | Location | Evidence | Remediation |',
    '| :--- | :--- | :--- | :--- | :--- |',
  );

  for (const finding of report.findings.slice(0, 25)) {
    const sev = SEVERITY_BADGE[finding.severity] ?? finding.severity;
    const escapedEvidence = finding.evidence.replace(/\|/g, '\\|').replace(/`/g, "'");
    const fixText = finding.aiFixSuggestion
      ? `${finding.remediation} _(AI: ${finding.aiFixSuggestion.replace(/\|/g, '\\|')})_`
      : finding.remediation.replace(/\|/g, '\\|');

    lines.push(
      `| **${sev}** | \`${finding.id}\` | \`${finding.filePath}:${finding.line}\` | \`${escapedEvidence}\` | ${fixText} |`,
    );
  }

  if (report.findings.length > 25) {
    lines.push('', `_Showing top 25 of ${report.findings.length} findings._`);
  }

  return lines.join('\n');
}
