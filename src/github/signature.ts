import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * Verifies GitHub's `X-Hub-Signature-256` webhook header using constant-time
 * comparison to prevent timing side-channel attacks.
 */
export function verifyGitHubSignature(
  rawBody: string | Buffer,
  signatureHeader: string | undefined,
  secret: string,
): boolean {
  if (!signatureHeader || !secret) {
    return false;
  }

  const expectedPrefix = 'sha256=';
  if (!signatureHeader.startsWith(expectedPrefix)) {
    return false;
  }

  const digest = createHmac('sha256', secret).update(rawBody).digest('hex');
  const expected = Buffer.from(`${expectedPrefix}${digest}`, 'utf8');
  const actual = Buffer.from(signatureHeader.trim(), 'utf8');

  if (expected.length !== actual.length) {
    return false;
  }

  return timingSafeEqual(expected, actual);
}
