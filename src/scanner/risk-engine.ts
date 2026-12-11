import {
  SEVERITY_RANK,
  SEVERITY_WEIGHT,
  type Finding,
  type RiskPolicy,
  type RiskReport,
  type ScanFileInput,
  type ScanMetadata,
  type Severity,
} from '../types/security.js';
import { isAstScannableFile, scanTypeScriptAst } from './ast-scanner.js';
import { scanPackageDependenciesCve, type CveScanOptions } from './cve-scanner.js';
import { parseAddedLinesFromPatch } from './diff-parser.js';
import { scanLinesForSecrets } from './secret-scanner.js';
import {
  scanGitHubWorkflowYaml,
  scanPackageJsonSupplyChain,
  scanSensitiveFilePath,
} from './workflow-scanner.js';

export const DEFAULT_RISK_POLICY: RiskPolicy = {
  failOnSeverity: 'high',
  maxRiskScore: 50,
};

function deduplicateFindings(findings: readonly Finding[]): Finding[] {
  const seen = new Set<string>();
  const unique: Finding[] = [];

  for (const finding of findings) {
    const key = `${finding.id}::${finding.filePath}::${finding.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(finding);
  }

  return unique.sort((a, b) => {
    const severityDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (severityDiff !== 0) return severityDiff;
    const pathDiff = a.filePath.localeCompare(b.filePath);
    return pathDiff !== 0 ? pathDiff : a.line - b.line;
  });
}

function emptySeverityCounts(): Record<Severity, number> {
  return {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
}

export function scanFiles(
  files: readonly ScanFileInput[],
  policy: RiskPolicy = DEFAULT_RISK_POLICY,
  metadata?: ScanMetadata,
): RiskReport {
  const rawFindings: Finding[] = [];

  for (const file of files) {
    if (file.status === 'removed') {
      continue;
    }

    const changedLines = file.patch
      ? parseAddedLinesFromPatch(file.patch)
      : file.fullContent
        ? file.fullContent.split(/\r?\n/).map((content, idx) => ({ lineNumber: idx + 1, content }))
        : [];

    // 1. Sensitive path checks (.env, CODEOWNERS)
    rawFindings.push(...scanSensitiveFilePath(file.filename, file.status, changedLines));

    // 2. Secret & entropy checks on added/provided lines
    if (changedLines.length > 0) {
      rawFindings.push(...scanLinesForSecrets(file.filename, changedLines));
    }

    // 3. TypeScript/JavaScript AST vulnerability scan
    if (isAstScannableFile(file.filename)) {
      if (file.fullContent) {
        const changedSet = file.patch
          ? new Set(changedLines.map((line) => line.lineNumber))
          : undefined;
        rawFindings.push(
          ...scanTypeScriptAst(
            file.filename,
            file.fullContent,
            changedSet ? { changedLineNumbers: changedSet } : {},
          ),
        );
      } else if (changedLines.length > 0) {
        // Fallback when only patch lines are available: scan reconstructed added lines
        const addedSnippet = changedLines.map((l) => l.content).join('\n');
        const snippetFindings = scanTypeScriptAst(file.filename, addedSnippet);
        for (const f of snippetFindings) {
          const mappedLine = changedLines[f.line - 1]?.lineNumber ?? f.line;
          rawFindings.push({ ...f, line: mappedLine });
        }
      }
    }

    // 4. GitHub Actions workflow & package.json supply-chain checks
    const structuredContent = file.fullContent ?? changedLines.map((l) => l.content).join('\n');
    if (structuredContent) {
      rawFindings.push(...scanGitHubWorkflowYaml(file.filename, structuredContent));
      rawFindings.push(...scanPackageJsonSupplyChain(file.filename, structuredContent));
    }
  }

  return buildRiskReport(rawFindings, files, policy, metadata);
}

export async function scanFilesWithCve(
  files: readonly ScanFileInput[],
  policy: RiskPolicy = DEFAULT_RISK_POLICY,
  metadata?: ScanMetadata,
  cveOptions: CveScanOptions = {},
): Promise<RiskReport> {
  const syncReport = scanFiles(files, policy, metadata);
  const cveFindings: Finding[] = [];

  for (const file of files) {
    if (file.status === 'removed' || !file.fullContent) continue;
    const found = await scanPackageDependenciesCve(file.filename, file.fullContent, cveOptions);
    cveFindings.push(...found);
  }

  if (cveFindings.length === 0) {
    return syncReport;
  }

  return buildRiskReport([...syncReport.findings, ...cveFindings], files, policy, metadata);
}

function buildRiskReport(
  rawFindings: readonly Finding[],
  files: readonly ScanFileInput[],
  policy: RiskPolicy,
  metadata?: ScanMetadata,
): RiskReport {
  const findings = deduplicateFindings(rawFindings);
  const bySeverity = emptySeverityCounts();
  let rawScore = 0;

  for (const finding of findings) {
    bySeverity[finding.severity] += 1;
    rawScore += SEVERITY_WEIGHT[finding.severity];
  }

  const riskScore = Math.min(100, rawScore);
  const failThresholdRank = SEVERITY_RANK[policy.failOnSeverity];
  const hasBlockingSeverity = findings.some(
    (finding) => SEVERITY_RANK[finding.severity] >= failThresholdRank,
  );
  const verdict: 'pass' | 'fail' =
    hasBlockingSeverity || riskScore > policy.maxRiskScore ? 'fail' : 'pass';

  return {
    verdict,
    riskScore,
    summary: {
      total: findings.length,
      bySeverity,
      filesScanned: files.filter((f) => f.status !== 'removed').length,
    },
    findings,
    scannedAt: new Date().toISOString(),
    ...(metadata ? { metadata } : {}),
  };
}
