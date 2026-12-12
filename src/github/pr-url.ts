export interface ParsedGitHubPrUrl {
  owner: string;
  repo: string;
  prNumber: number;
}

const VALID_SEGMENT_RE = /^[A-Za-z0-9_.-]+$/;

/**
 * Parses and validates a public GitHub Pull Request URL.
 * Rejects non-github.com origins to prevent SSRF.
 */
export function parseGitHubPrUrl(rawUrl: string): ParsedGitHubPrUrl | null {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:' || parsed.hostname.toLowerCase() !== 'github.com') {
    return null;
  }

  const parts = parsed.pathname.split('/').filter(Boolean);
  if (parts.length < 4) {
    return null;
  }

  const [owner, repo, kind, numberStr] = parts;
  if (!owner || !repo || kind !== 'pull' || !numberStr) {
    return null;
  }

  if (!VALID_SEGMENT_RE.test(owner) || !VALID_SEGMENT_RE.test(repo)) {
    return null;
  }

  if (!/^\d+$/.test(numberStr)) {
    return null;
  }

  const prNumber = Number.parseInt(numberStr, 10);
  if (!Number.isSafeInteger(prNumber) || prNumber <= 0) {
    return null;
  }

  return { owner, repo, prNumber };
}
