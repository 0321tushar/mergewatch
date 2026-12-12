import fs from 'node:fs';
import path from 'node:path';
import express, {
  type Express,
  type NextFunction,
  type Request,
  type RequestHandler,
  type Response,
} from 'express';
import { z } from 'zod';
import type { AppConfig } from '../config.js';
import type { ScanStore } from '../db/store.js';
import { GitHubService, type PullRequestRef } from '../github/client.js';
import { parseGitHubPrUrl } from '../github/pr-url.js';
import { verifyGitHubSignature } from '../github/signature.js';
import { enrichReportWithGemini } from '../integrations/gemini.js';
import { dispatchReportToN8n } from '../integrations/n8n.js';
import { parseMultiFileUnifiedDiff } from '../scanner/diff-parser.js';
import { scanFilesWithCve } from '../scanner/risk-engine.js';
import {
  ScanFileInputSchema,
  type RiskPolicy,
  type RiskReport,
  type ScanFileInput,
  type ScanMetadata,
  type ScanSource,
  type StoredScan,
} from '../types/security.js';

interface RawBodyRequest extends Request {
  rawBody?: Buffer;
}

const UuidParamSchema = z.string().uuid();

const ManualScanRequestSchema = z
  .object({
    files: z.array(ScanFileInputSchema).optional(),
    unifiedDiff: z.string().optional(),
    metadata: z
      .object({
        repository: z.string().optional(),
        prNumber: z.number().int().positive().optional(),
        headSha: z.string().optional(),
        author: z.string().optional(),
        title: z.string().optional(),
      })
      .optional(),
    useGemini: z.boolean().default(true),
    dispatchN8n: z.boolean().default(true),
  })
  .refine((data) => (data.files && data.files.length > 0) || Boolean(data.unifiedDiff?.trim()), {
    message: 'Provide either non-empty "files" array or "unifiedDiff" text',
  });

const GitHubPrUrlScanRequestSchema = z.object({
  prUrl: z.string().trim().min(1),
  useGemini: z.boolean().default(true),
  dispatchN8n: z.boolean().default(true),
});

const GitHubPullRequestWebhookSchema = z.object({
  action: z.string(),
  number: z.number().int().positive(),
  repository: z.object({
    name: z.string(),
    full_name: z.string(),
    owner: z.object({ login: z.string() }),
  }),
  pull_request: z.object({
    number: z.number().int().positive(),
    title: z.string(),
    user: z.object({ login: z.string() }),
    head: z.object({ sha: z.string() }),
  }),
});

export interface AppDependencies {
  config: AppConfig;
  store: ScanStore;
  githubService?: GitHubService;
  fetchImpl?: typeof fetch;
}

const HANDLED_PR_ACTIONS = new Set(['opened', 'synchronize', 'reopened']);

/**
 * Wraps async Express 4 handlers so rejected promises reach Express error middleware.
 */
function asyncHandler(
  fn: (req: Request, res: Response, next: NextFunction) => Promise<void>,
): RequestHandler {
  return (req, res, next) => {
    void fn(req, res, next).catch(next);
  };
}

export function createApp(deps: AppDependencies): Express {
  const app = express();
  const { config, store } = deps;
  const githubService =
    deps.githubService ?? (config.GITHUB_TOKEN ? new GitHubService(config.GITHUB_TOKEN) : undefined);

  const policy: RiskPolicy = {
    failOnSeverity: config.FAIL_ON_SEVERITY,
    maxRiskScore: config.MAX_RISK_SCORE,
  };

  async function executeAndPersistScan(params: {
    files: readonly ScanFileInput[];
    source: ScanSource;
    metadata?: ScanMetadata;
    useGemini: boolean;
    dispatchN8n: boolean;
  }): Promise<{ saved: StoredScan; report: RiskReport }> {
    let report = await scanFilesWithCve(params.files, policy, params.metadata, {
      fetchImpl: deps.fetchImpl,
    });

    if (params.useGemini) {
      report = await enrichReportWithGemini(report, {
        apiKey: config.GEMINI_API_KEY,
        model: config.GEMINI_MODEL,
        fetchImpl: deps.fetchImpl,
      });
    }

    const saved = await store.saveScan({ source: params.source, report });

    if (params.dispatchN8n && config.N8N_WEBHOOK_URL) {
      const n8nResult = await dispatchReportToN8n(saved.id, report, {
        webhookUrl: config.N8N_WEBHOOK_URL,
        webhookSecret: config.N8N_WEBHOOK_SECRET,
        fetchImpl: deps.fetchImpl,
      });
      await store.recordDelivery({
        scanId: saved.id,
        target: 'n8n',
        status: n8nResult.status,
        httpStatus: n8nResult.httpStatus,
        errorMessage: n8nResult.errorMessage,
      });
    }

    return { saved, report };
  }

  app.use(
    express.json({
      limit: '2mb',
      verify: (req, _res, buf) => {
        (req as RawBodyRequest).rawBody = buf;
      },
    }),
  );

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      storeDriver: store.driver,
      policy,
      integrations: {
        githubConfigured: Boolean(githubService),
        githubWebhookSecretConfigured: Boolean(config.GITHUB_WEBHOOK_SECRET),
        geminiConfigured: Boolean(config.GEMINI_API_KEY),
        n8nConfigured: Boolean(config.N8N_WEBHOOK_URL),
      },
    });
  });

  app.get(
    '/api/scans',
    asyncHandler(async (req, res) => {
      const limitParam =
        typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 25;
      const limit = Number.isFinite(limitParam) ? limitParam : 25;
      const scans = await store.listScans(limit);
      res.json({ scans });
    }),
  );

  app.get(
    '/api/scans/:id',
    asyncHandler(async (req, res) => {
      const parsedId = UuidParamSchema.safeParse(req.params.id);
      if (!parsedId.success) {
        res.status(400).json({ error: 'Invalid scan ID format (UUID expected)' });
        return;
      }

      const scan = await store.getScanById(parsedId.data);
      if (!scan) {
        res.status(404).json({ error: 'Scan not found' });
        return;
      }

      res.json({ scan });
    }),
  );

  app.delete(
    '/api/scans/:id',
    asyncHandler(async (req, res) => {
      const parsedId = UuidParamSchema.safeParse(req.params.id);
      if (!parsedId.success) {
        res.status(400).json({ error: 'Invalid scan ID format (UUID expected)' });
        return;
      }

      const deleted = await store.deleteScan(parsedId.data);
      if (!deleted) {
        res.status(404).json({ error: 'Scan not found' });
        return;
      }

      res.json({ deleted: true, id: parsedId.data });
    }),
  );

  app.post(
    '/api/scan',
    asyncHandler(async (req, res) => {
      const parsed = ManualScanRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid scan request', details: parsed.error.flatten() });
        return;
      }

      const inputFiles: ScanFileInput[] = parsed.data.files?.length
        ? parsed.data.files
        : parseMultiFileUnifiedDiff(parsed.data.unifiedDiff ?? '');

      if (inputFiles.length === 0) {
        res.status(400).json({ error: 'No scannable files found in unified diff' });
        return;
      }

      const { saved } = await executeAndPersistScan({
        files: inputFiles,
        source: 'manual_api',
        metadata: parsed.data.metadata,
        useGemini: parsed.data.useGemini,
        dispatchN8n: parsed.data.dispatchN8n,
      });

      const hydrated = (await store.getScanById(saved.id)) ?? saved;
      res.status(201).json({ scan: hydrated });
    }),
  );

  app.post(
    '/api/scan/github-pr',
    asyncHandler(async (req, res) => {
      const parsedBody = GitHubPrUrlScanRequestSchema.safeParse(req.body);
      if (!parsedBody.success) {
        res
          .status(400)
          .json({ error: 'Invalid GitHub PR scan request', details: parsedBody.error.flatten() });
        return;
      }

      const prTarget = parseGitHubPrUrl(parsedBody.data.prUrl);
      if (!prTarget) {
        res.status(400).json({
          error: 'Invalid GitHub PR URL. Expected https://github.com/<owner>/<repo>/pull/<number>',
        });
        return;
      }

      // Allow scanning public GitHub PRs even when GITHUB_TOKEN is unset
      const readerService = githubService ?? new GitHubService();

      let details;
      let files;
      try {
        details = await readerService.fetchPullRequestDetails(
          prTarget.owner,
          prTarget.repo,
          prTarget.prNumber,
        );
        files = await readerService.fetchPullRequestFiles(details.ref);
      } catch (err) {
        const status =
          typeof err === 'object' && err !== null && 'status' in err
            ? Number((err as { status?: unknown }).status)
            : 502;
        if (status === 404) {
          res.status(404).json({
            error: 'GitHub PR not found (or repository is private and GITHUB_TOKEN is unset)',
          });
          return;
        }
        if (status === 403 || status === 429) {
          res.status(429).json({
            error: 'GitHub API rate limit reached; set GITHUB_TOKEN in .env for higher limits',
          });
          return;
        }
        res.status(502).json({
          error: err instanceof Error ? err.message : 'Failed to fetch PR from GitHub API',
        });
        return;
      }

      const { saved } = await executeAndPersistScan({
        files,
        source: 'manual_api',
        metadata: {
          repository: details.repository,
          prNumber: details.ref.prNumber,
          headSha: details.ref.headSha,
          author: details.author,
          title: details.title,
        },
        useGemini: parsedBody.data.useGemini,
        dispatchN8n: parsedBody.data.dispatchN8n,
      });

      const hydrated = (await store.getScanById(saved.id)) ?? saved;
      res.status(201).json({ scan: hydrated });
    }),
  );

  app.post(
    '/webhooks/github',
    asyncHandler(async (req, res) => {
      const rawReq = req as RawBodyRequest;
      const signature = req.header('x-hub-signature-256');
      const eventName = req.header('x-github-event');

      if (config.GITHUB_WEBHOOK_SECRET) {
        const bodyToVerify = rawReq.rawBody ?? JSON.stringify(req.body ?? {});
        if (!verifyGitHubSignature(bodyToVerify, signature, config.GITHUB_WEBHOOK_SECRET)) {
          res.status(401).json({ error: 'Invalid GitHub webhook signature' });
          return;
        }
      }

      if (eventName === 'ping') {
        res.json({ ok: true, message: 'pong' });
        return;
      }

      if (eventName !== 'pull_request') {
        res
          .status(202)
          .json({ ignored: true, reason: `Unsupported event: ${eventName ?? 'unknown'}` });
        return;
      }

      const parsedWebhook = GitHubPullRequestWebhookSchema.safeParse(req.body);
      if (!parsedWebhook.success) {
        res
          .status(400)
          .json({ error: 'Invalid pull_request payload', details: parsedWebhook.error.flatten() });
        return;
      }

      const payload = parsedWebhook.data;
      if (!HANDLED_PR_ACTIONS.has(payload.action)) {
        res
          .status(202)
          .json({ ignored: true, reason: `Action ${payload.action} does not require scan` });
        return;
      }

      if (!githubService) {
        res.status(503).json({ error: 'GITHUB_TOKEN is not configured to fetch PR files' });
        return;
      }

      const prRef: PullRequestRef = {
        owner: payload.repository.owner.login,
        repo: payload.repository.name,
        prNumber: payload.pull_request.number,
        headSha: payload.pull_request.head.sha,
      };

      const files = await githubService.fetchPullRequestFiles(prRef);
      const { saved, report } = await executeAndPersistScan({
        files,
        source: 'github_webhook',
        metadata: {
          repository: payload.repository.full_name,
          prNumber: payload.pull_request.number,
          headSha: payload.pull_request.head.sha,
          author: payload.pull_request.user.login,
          title: payload.pull_request.title,
        },
        useGemini: true,
        dispatchN8n: true,
      });

      try {
        await githubService.publishCheckRun(prRef, report);
        await store.recordDelivery({ scanId: saved.id, target: 'github_check', status: 'delivered' });
      } catch (err) {
        await store.recordDelivery({
          scanId: saved.id,
          target: 'github_check',
          status: 'failed',
          errorMessage: err instanceof Error ? err.message : 'Check run failed',
        });
      }

      try {
        await githubService.postPullRequestComment(prRef, report);
        await store.recordDelivery({
          scanId: saved.id,
          target: 'github_comment',
          status: 'delivered',
        });
      } catch (err) {
        await store.recordDelivery({
          scanId: saved.id,
          target: 'github_comment',
          status: 'failed',
          errorMessage: err instanceof Error ? err.message : 'PR comment failed',
        });
      }

      const hydrated = (await store.getScanById(saved.id)) ?? saved;
      res.status(200).json({ scan: hydrated });
    }),
  );

  // Return structured 404 JSON for unknown API routes
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found' });
  });

  // Serve built React dashboard in production when web/dist exists
  const webDistDir = path.resolve(process.cwd(), 'web', 'dist');
  if (fs.existsSync(webDistDir)) {
    app.use(express.static(webDistDir));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api') || req.path.startsWith('/webhooks')) {
        next();
        return;
      }
      res.sendFile(path.join(webDistDir, 'index.html'));
    });
  }

  // Global Express error handler
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const message =
      config.NODE_ENV === 'production'
        ? 'Internal server error'
        : err instanceof Error
          ? err.message
          : 'Internal server error';
    res.status(500).json({ error: message });
  });

  return app;
}
