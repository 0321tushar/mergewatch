import { describe, expect, it } from 'vitest';
import { redactSecret, scanLinesForSecrets } from '../src/scanner/secret-scanner.js';

describe('secret-scanner', () => {
  it('detects and redacts AWS keys and GitHub tokens without leaking raw secrets', () => {
    const fakeAwsKey = ['AKIA', '1234567890ABCDEF'].join('');
    const fakeGhToken = ['ghp_', '9xK2mP7qR4sT8vW1yZ3bN5cM6dL0fJ2hG4kQ'].join('');

    const findings = scanLinesForSecrets('src/config.ts', [
      { lineNumber: 3, content: `const awsKey = "${fakeAwsKey}";` },
      { lineNumber: 4, content: `const ghToken = "${fakeGhToken}";` },
    ]);

    expect(findings).toHaveLength(2);
    expect(findings[0]?.id).toBe('SEC-AWS-ACCESS-KEY');
    expect(findings[0]?.severity).toBe('critical');
    expect(findings[0]?.evidence).toBe(redactSecret(fakeAwsKey));
    expect(findings[0]?.message).not.toContain(fakeAwsKey);

    expect(findings[1]?.id).toBe('SEC-GITHUB-TOKEN');
    expect(findings[1]?.message).not.toContain(fakeGhToken);
  });

  it('ignores placeholder values and low-entropy test strings', () => {
    const findings = scanLinesForSecrets('src/config.ts', [
      { lineNumber: 1, content: 'const api_key = "example_placeholder_key_value";' },
      { lineNumber: 2, content: 'const token = "aaaaaaaaaaaaaaaaaaaaaa";' },
    ]);

    expect(findings).toHaveLength(0);
  });
});
