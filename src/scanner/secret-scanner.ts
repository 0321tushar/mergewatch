import type { ChangedLine, Finding, Severity } from '../types/security.js';

interface SecretPatternRule {
  id: string;
  title: string;
  severity: Severity;
  regex: RegExp;
  remediation: string;
}

const SECRET_RULES: readonly SecretPatternRule[] = [
  {
    id: 'SEC-AWS-ACCESS-KEY',
    title: 'AWS Access Key ID detected',
    severity: 'critical',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
    remediation: 'Revoke the AWS key in IAM immediately and load credentials from OIDC or environment secrets.',
  },
  {
    id: 'SEC-GITHUB-TOKEN',
    title: 'GitHub Personal Access or OAuth Token detected',
    severity: 'critical',
    regex: /\b(?:ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|ghu_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/,
    remediation: 'Revoke the exposed GitHub token and use short-lived GitHub Actions or App installation tokens.',
  },
  {
    id: 'SEC-PRIVATE-KEY',
    title: 'Private cryptographic key material detected',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/,
    remediation: 'Remove private keys from source control, rotate the keypair, and store keys in a secret manager.',
  },
  {
    id: 'SEC-SLACK-TOKEN',
    title: 'Slack API token detected',
    severity: 'high',
    regex: /\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}\b/,
    remediation: 'Revoke the Slack token from App Settings and inject it via runtime environment variables.',
  },
  {
    id: 'SEC-STRIPE-LIVE-KEY',
    title: 'Stripe live secret key detected',
    severity: 'critical',
    regex: /\b(?:sk_live|rk_live)_[A-Za-z0-9]{16,}\b/,
    remediation: 'Roll the Stripe key immediately in the Stripe Dashboard and move it to secure runtime configuration.',
  },
  {
    id: 'SEC-GENERIC-API-KEY',
    title: 'Hardcoded secret or API key assignment detected',
    severity: 'high',
    regex: /(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|client[_-]?secret)\s*[:=]\s*['"`]([A-Za-z0-9_\-+/=.]{16,})['"`]/i,
    remediation: 'Move hardcoded credentials into environment variables or a secret vault, and rotate if real.',
  },
];

const PLACEHOLDER_RE = /(example|dummy|sample|placeholder|changeme|your[_-]|test[_-]?key|xxxx|<[^>]+>|\$\{\{)/i;
const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__|fixtures|mocks)\/|\.(?:test|spec)\.[jt]sx?$/i;

/**
 * Computes Shannon entropy (bits per character) for secret likelihood estimation.
 */
export function calculateShannonEntropy(value: string): number {
  if (value.length === 0) return 0;

  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }

  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / value.length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}

/**
 * Redacts sensitive tokens so secrets never appear verbatim in PR comments or logs.
 */
export function redactSecret(secret: string): string {
  if (secret.length <= 8) {
    return '***REDACTED***';
  }
  return `${secret.slice(0, 4)}...${secret.slice(-4)}`;
}

function isLikelyPlaceholder(line: string, capturedValue: string): boolean {
  if (PLACEHOLDER_RE.test(line) || PLACEHOLDER_RE.test(capturedValue)) {
    return true;
  }
  // Ignore URLs or path-like strings accidentally matched by generic rules
  if (/^https?:\/\//i.test(capturedValue) || capturedValue.includes('/node_modules/')) {
    return true;
  }
  return false;
}

export function scanLinesForSecrets(filePath: string, lines: readonly ChangedLine[]): Finding[] {
  const findings: Finding[] = [];
  const isTestFile = TEST_FILE_RE.test(filePath);

  for (const { lineNumber, content } of lines) {
    const trimmed = content.trim();
    if (!trimmed) continue;

    for (const rule of SECRET_RULES) {
      const match = rule.regex.exec(content);
      if (!match) continue;

      const candidate = match[1] ?? match[0];

      // For generic assignment matches, require meaningful Shannon entropy to suppress false positives
      if (rule.id === 'SEC-GENERIC-API-KEY') {
        if (isLikelyPlaceholder(content, candidate)) {
          continue;
        }
        const entropy = calculateShannonEntropy(candidate);
        if (entropy < 3.3) {
          continue;
        }
      }

      const severity: Severity =
        isTestFile && rule.id === 'SEC-GENERIC-API-KEY' ? 'low' : rule.severity;

      findings.push({
        id: rule.id,
        category: 'secret',
        severity,
        title: rule.title,
        message: `Potential secret exposed in ${filePath}:${lineNumber} (${redactSecret(candidate)}).`,
        filePath,
        line: lineNumber,
        evidence: redactSecret(candidate),
        remediation: rule.remediation,
      });
      break;
    }
  }

  return findings;
}
