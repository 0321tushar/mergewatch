import { createHmac } from 'node:crypto';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../src/config.js';
import { InMemoryScanStore } from '../src/db/store.js';
import type { GitHubService } from '../src/github/client.js';
import { verifyGitHubSignature } from '../src/github/signature.js';
import { createApp } from '../src/server/app.js';

function signBody(body: string, secret: string): string {
  return `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;
}

describe('signature & Express API server', () => {
  it('verifies valid GitHub HMAC-SHA256 signatures and rejects tampered payloads', () => {
    const secret = 'test-webhook-secret';
    const body = JSON.stringify({ hello: 'world' });
    const sig = signBody(body, secret);

    expect(verifyGitHubSignature(body, sig, secret)).toBe(true);
    expect(verifyGitHubSignature(`${body} `, sig, secret)).toBe(false);
    expect(verifyGitHubSignature(body, 'sha1=abc', secret)).toBe(false);
    expect(verifyGitHubSignature(body, undefined, secret)).toBe(false);
  });

  it('POST /api/scan runs scanners, enriches via Gemini, dispatches to n8n, and persists scan', async () => {
    const store = new InMemoryScanStore();
    const fetchMock = vi.fn<typeof fetch>(async (url) => {
      const urlStr = String(url);
      if (urlStr.includes('generativelanguage.googleapis.com')) {
        return new Response(
          JSON.stringify({
            candidates: [
              {
                content: {
                  parts: [
                    {
                      text: JSON.stringify({
                        executiveSummary: 'Replace eval() with safe JSON parsing.',
                        findingFixes: [
                          {
                            ruleId: 'AST-DYNAMIC-EVAL',
                            filePath: 'src/calc.ts',
                            line: 1,
                            fixSuggestion: 'Use JSON.parse() instead of eval().',
                          },
                        ],
                      }),
                    },
                  ],
                },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });

    const config = loadConfig({
      NODE_ENV: 'test',
      GEMINI_API_KEY: 'fake-gemini-key',
      N8N_WEBHOOK_URL: 'http://localhost:5678/webhook/mergewatch-alert',
    });

    const app = createApp({ config, store, fetchImpl: fetchMock });

    const healthRes = await request(app).get('/api/health');
    expect(healthRes.status).toBe(200);
    expect(healthRes.body.storeDriver).toBe('memory');

    const scanRes = await request(app)
      .post('/api/scan')
      .send({
        files: [{ filename: 'src/calc.ts', status: 'modified', fullContent: 'eval(userInput);' }],
        metadata: { repository: '0321tushar/mergewatch', title: 'test eval' },
      });

    expect(scanRes.status).toBe(201);
    expect(scanRes.body.scan.verdict).toBe('fail');
    expect(scanRes.body.scan.geminiTriage.executiveSummary).toContain('JSON parsing');
    expect(scanRes.body.scan.findings[0].aiFixSuggestion).toContain('JSON.parse');
    expect(scanRes.body.scan.n8nStatus).toBe('delivered');
    expect(fetchMock).toHaveBeenCalledTimes(2);

    const listRes = await request(app).get('/api/scans');
    expect(listRes.status).toBe(200);
    expect(listRes.body.scans).toHaveLength(1);

    const badIdRes = await request(app).get('/api/scans/not-a-uuid');
    expect(badIdRes.status).toBe(400);

    const scanId = scanRes.body.scan.id as string;
    const delRes = await request(app).delete(`/api/scans/${scanId}`);
    expect(delRes.status).toBe(200);
    expect(delRes.body.deleted).toBe(true);

    const missingRes = await request(app).get(`/api/scans/${scanId}`);
    expect(missingRes.status).toBe(404);
  });

  it('POST /webhooks/github enforces HMAC signature and processes pull_request events', async () => {
    const store = new InMemoryScanStore();
    const mockGitHub: Pick<
      GitHubService,
      'fetchPullRequestFiles' | 'publishCheckRun' | 'postPullRequestComment'
    > = {
      fetchPullRequestFiles: vi.fn(async () => [
        {
          filename: 'src/clean.ts',
          status: 'modified',
          fullContent: 'export const safe = true;',
        },
      ]),
      publishCheckRun: vi.fn(async () => undefined),
      postPullRequestComment: vi.fn(async () => undefined),
    };

    const config = loadConfig({
      NODE_ENV: 'test',
      GITHUB_WEBHOOK_SECRET: 'super-secret',
    });

    const app = createApp({
      config,
      store,
      githubService: mockGitHub as GitHubService,
    });

    const payload = JSON.stringify({
      action: 'opened',
      number: 42,
      repository: {
        name: 'mergewatch',
        full_name: '0321tushar/mergewatch',
        owner: { login: '0321tushar' },
      },
      pull_request: {
        number: 42,
        title: 'Clean PR',
        user: { login: '0321tushar' },
        head: { sha: 'abcdef1234567890' },
      },
    });

    const badRes = await request(app)
      .post('/webhooks/github')
      .set('x-github-event', 'pull_request')
      .set('x-hub-signature-256', 'sha256=invalid')
      .set('Content-Type', 'application/json')
      .send(payload);
    expect(badRes.status).toBe(401);

    const goodRes = await request(app)
      .post('/webhooks/github')
      .set('x-github-event', 'pull_request')
      .set('x-hub-signature-256', signBody(payload, 'super-secret'))
      .set('Content-Type', 'application/json')
      .send(payload);

    expect(goodRes.status).toBe(200);
    expect(goodRes.body.scan.verdict).toBe('pass');
    expect(mockGitHub.publishCheckRun).toHaveBeenCalledTimes(1);
    expect(mockGitHub.postPullRequestComment).toHaveBeenCalledTimes(1);
  });

  it('POST /api/scan/github-pr rejects non-GitHub URLs and scans mocked public PRs', async () => {
    const store = new InMemoryScanStore();
    const mockGitHub: Pick<
      GitHubService,
      'fetchPullRequestDetails' | 'fetchPullRequestFiles'
    > = {
      fetchPullRequestDetails: vi.fn(async (owner, repo, prNumber) => ({
        ref: { owner, repo, prNumber, headSha: 'deadbeef' },
        repository: `${owner}/${repo}`,
        title: 'test: demo PR',
        author: '0321tushar',
      })),
      fetchPullRequestFiles: vi.fn(async () => [
        {
          filename: 'src/bad.ts',
          status: 'added',
          fullContent: 'eval(userInput);',
        },
      ]),
    };

    const config = loadConfig({ NODE_ENV: 'test' });
    const app = createApp({
      config,
      store,
      githubService: mockGitHub as GitHubService,
    });

    const badUrlRes = await request(app)
      .post('/api/scan/github-pr')
      .send({ prUrl: 'https://evil.example.com/a/b/pull/1' });
    expect(badUrlRes.status).toBe(400);

    const okRes = await request(app)
      .post('/api/scan/github-pr')
      .send({ prUrl: 'https://github.com/0321tushar/mergewatch/pull/1' });

    expect(okRes.status).toBe(201);
    expect(okRes.body.scan.verdict).toBe('fail');
    expect(okRes.body.scan.metadata.repository).toBe('0321tushar/mergewatch');
    expect(okRes.body.scan.metadata.prNumber).toBe(1);
  });
});
