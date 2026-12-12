import { describe, expect, it } from 'vitest';
import { parseGitHubPrUrl } from '../src/github/pr-url.js';

describe('parseGitHubPrUrl', () => {
  it('parses standard and sub-path GitHub PR URLs', () => {
    expect(parseGitHubPrUrl('https://github.com/0321tushar/mergewatch/pull/1')).toEqual({
      owner: '0321tushar',
      repo: 'mergewatch',
      prNumber: 1,
    });

    expect(
      parseGitHubPrUrl('https://github.com/vercel/next.js/pull/12345/files?w=1#diff'),
    ).toEqual({
      owner: 'vercel',
      repo: 'next.js',
      prNumber: 12345,
    });
  });

  it('rejects non-https, non-github.com, or malformed PR URLs', () => {
    expect(parseGitHubPrUrl('http://github.com/a/b/pull/1')).toBeNull();
    expect(parseGitHubPrUrl('https://gitlab.com/a/b/pull/1')).toBeNull();
    expect(parseGitHubPrUrl('https://169.254.169.254/a/b/pull/1')).toBeNull();
    expect(parseGitHubPrUrl('https://github.com/a/b/issues/1')).toBeNull();
    expect(parseGitHubPrUrl('https://github.com/a/b/pull/abc')).toBeNull();
  });
});
