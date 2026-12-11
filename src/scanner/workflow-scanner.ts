import YAML from 'yaml';
import type { ChangedLine, Finding } from '../types/security.js';

const WORKFLOW_FILE_RE = /^\.github\/workflows\/.+\.ya?ml$/i;
const ENV_FILE_RE = /(?:^|\/)\.env(?:\.[^/]+)?$/i;
const CODEOWNERS_RE = /^(?:\.github\/)?CODEOWNERS$/i;
const COMMIT_SHA_RE = /^[a-f0-9]{40}$/i;
const UNTRUSTED_CONTEXT_RE =
  /\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.label|head\.ref)|issue\.(?:title|body)|comment\.body|discussion\.(?:title|body))|github\.head_ref\s*\}\}/i;
const SUSPICIOUS_INSTALL_CMD_RE = /(curl\s+|wget\s+|powershell|bash\s+-c|sh\s+-c|node\s+-e|eval\s+)/i;

function findLineNumber(content: string, needle: string, fallback = 1): number {
  const lines = content.split(/\r?\n/);
  const idx = lines.findIndex((line) => line.includes(needle));
  return idx >= 0 ? idx + 1 : fallback;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

export function scanGitHubWorkflowYaml(filePath: string, content: string): Finding[] {
  if (!WORKFLOW_FILE_RE.test(filePath) || !content.trim()) {
    return [];
  }

  let parsed: unknown;
  try {
    parsed = YAML.parse(content);
  } catch {
    return [];
  }

  const workflow = asRecord(parsed);
  if (!workflow) return [];

  const findings: Finding[] = [];

  // 1. Over-privileged GITHUB_TOKEN at workflow level
  if (workflow.permissions === 'write-all') {
    findings.push({
      id: 'CI-WRITE-ALL-PERMISSIONS',
      category: 'ci-workflow',
      severity: 'high',
      title: 'GitHub Actions workflow requests write-all permissions',
      message: `${filePath} grants "permissions: write-all" to GITHUB_TOKEN, violating least privilege.`,
      filePath,
      line: findLineNumber(content, 'write-all'),
      evidence: 'permissions: write-all',
      remediation: 'Declare minimal scoped permissions (e.g. contents: read) per job.',
    });
  }

  // Note: YAML 1.1 parsers may parse `on:` as boolean `true`, though `yaml` v2 defaults to YAML 1.2 (`"on"`).
  const onConfig = workflow.on ?? (workflow as Record<string, unknown>)['true'];
  const hasPullRequestTarget =
    (typeof onConfig === 'string' && onConfig === 'pull_request_target') ||
    (Array.isArray(onConfig) && onConfig.includes('pull_request_target')) ||
    Boolean(asRecord(onConfig)?.pull_request_target !== undefined);

  const jobs = asRecord(workflow.jobs);
  if (!jobs) return findings;

  for (const [jobName, rawJob] of Object.entries(jobs)) {
    const job = asRecord(rawJob);
    if (!job) continue;

    if (job.permissions === 'write-all') {
      findings.push({
        id: 'CI-JOB-WRITE-ALL',
        category: 'ci-workflow',
        severity: 'high',
        title: `Job "${jobName}" requests write-all permissions`,
        message: `Job "${jobName}" in ${filePath} grants "permissions: write-all".`,
        filePath,
        line: findLineNumber(content, 'write-all'),
        evidence: `${jobName}: permissions: write-all`,
        remediation: 'Restrict job permissions to only the scopes explicitly required.',
      });
    }

    const steps = Array.isArray(job.steps) ? job.steps : [];
    for (const rawStep of steps) {
      const step = asRecord(rawStep);
      if (!step) continue;

      // 2. Unpinned third-party action reference
      if (typeof step.uses === 'string') {
        const uses = step.uses.trim();
        if (!uses.startsWith('./') && !uses.startsWith('docker://')) {
          const atIndex = uses.lastIndexOf('@');
          const ref = atIndex >= 0 ? uses.slice(atIndex + 1) : '';
          if (!COMMIT_SHA_RE.test(ref)) {
            findings.push({
              id: 'CI-UNPINNED-ACTION',
              category: 'ci-workflow',
              severity: 'medium',
              title: 'Third-party GitHub Action not pinned to full commit SHA',
              message: `Action "${uses}" uses mutable ref "${ref || 'none'}" in ${filePath}; tag hijacking could compromise CI.`,
              filePath,
              line: findLineNumber(content, uses),
              evidence: `uses: ${uses}`,
              remediation: 'Pin third-party actions to a full 40-character commit SHA and document the version in a comment.',
            });
          }
        }

        // 3. pull_request_target + checkout of untrusted PR head
        if (hasPullRequestTarget && uses.startsWith('actions/checkout')) {
          const stepWith = asRecord(step.with);
          const checkoutRef = typeof stepWith?.ref === 'string' ? stepWith.ref : '';
          if (checkoutRef.includes('pull_request.head') || checkoutRef.includes('github.head_ref')) {
            findings.push({
              id: 'CI-PR-TARGET-CHECKOUT',
              category: 'ci-workflow',
              severity: 'critical',
              title: 'Unsafe pull_request_target checkout of fork PR head',
              message: `${filePath} runs pull_request_target and checks out untrusted PR head (${checkoutRef}), enabling secret exfiltration.`,
              filePath,
              line: findLineNumber(content, checkoutRef),
              evidence: `ref: ${checkoutRef}`,
              remediation: 'Use pull_request instead of pull_request_target, or never execute untrusted PR code with privileged tokens.',
            });
          }
        }
      }

      // 4. Script injection via ${{ github.event.* }} inside run:
      if (typeof step.run === 'string' && UNTRUSTED_CONTEXT_RE.test(step.run)) {
        const matched = UNTRUSTED_CONTEXT_RE.exec(step.run)?.[0] ?? 'github.event.*';
        findings.push({
          id: 'CI-SCRIPT-INJECTION',
          category: 'ci-workflow',
          severity: 'critical',
          title: 'GitHub Actions expression injection in run script',
          message: `Untrusted PR/issue metadata (${matched}) is interpolated directly inside a shell run block in ${filePath}.`,
          filePath,
          line: findLineNumber(content, matched),
          evidence: matched,
          remediation: 'Pass untrusted context fields via an intermediate env: variable and quote "$ENV_VAR" in shell.',
        });
      }
    }
  }

  return findings;
}

export function scanPackageJsonSupplyChain(filePath: string, content: string): Finding[] {
  if (!/(?:^|\/)package\.json$/i.test(filePath) || !content.trim()) {
    return [];
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }

  const pkg = asRecord(parsed);
  const scripts = asRecord(pkg?.scripts);
  if (!scripts) return [];

  const findings: Finding[] = [];
  const lifecycleKeys = ['preinstall', 'install', 'postinstall', 'prepare'] as const;

  for (const key of lifecycleKeys) {
    const scriptValue = scripts[key];
    if (typeof scriptValue !== 'string') continue;

    const isSuspicious = SUSPICIOUS_INSTALL_CMD_RE.test(scriptValue);
    findings.push({
      id: 'SUP-LIFECYCLE-SCRIPT',
      category: 'supply-chain',
      severity: isSuspicious ? 'critical' : 'medium',
      title: `NPM lifecycle script "${key}" modified/present`,
      message: `${filePath} defines "${key}" script (${scriptValue}), which executes automatically on install.`,
      filePath,
      line: findLineNumber(content, `"${key}"`),
      evidence: `"${key}": "${scriptValue}"`,
      remediation: 'Audit the install lifecycle script carefully and avoid downloading/executing remote payloads at install time.',
    });
  }

  return findings;
}

export function scanSensitiveFilePath(
  filePath: string,
  status: string,
  changedLines: readonly ChangedLine[],
): Finding[] {
  if (status === 'removed') return [];

  const findings: Finding[] = [];
  const firstLine = changedLines[0]?.lineNumber ?? 1;

  if (ENV_FILE_RE.test(filePath) && !filePath.endsWith('.example') && !filePath.endsWith('.template')) {
    findings.push({
      id: 'SENS-ENV-FILE',
      category: 'sensitive-file',
      severity: 'high',
      title: 'Environment file committed to repository',
      message: `${filePath} was ${status}; .env files frequently leak runtime secrets.`,
      filePath,
      line: firstLine,
      evidence: filePath,
      remediation: 'Remove the .env file from Git, add it to .gitignore, and keep only a sanitized .env.example.',
    });
  }

  if (CODEOWNERS_RE.test(filePath)) {
    findings.push({
      id: 'SENS-CODEOWNERS-MODIFIED',
      category: 'sensitive-file',
      severity: 'medium',
      title: 'CODEOWNERS review policy modified',
      message: `${filePath} was modified; changes to code ownership can alter branch protection reviewers.`,
      filePath,
      line: firstLine,
      evidence: filePath,
      remediation: 'Require security/maintainer sign-off before merging CODEOWNERS changes.',
    });
  }

  return findings;
}
