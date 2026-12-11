#!/usr/bin/env node
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import { loadConfig } from './config.js';
import { formatMarkdownReport } from './github/formatter.js';
import { enrichReportWithGemini } from './integrations/gemini.js';
import { dispatchReportToN8n } from './integrations/n8n.js';
import { parseMultiFileUnifiedDiff } from './scanner/diff-parser.js';
import { scanFilesWithCve } from './scanner/risk-engine.js';
import type { ScanFileInput } from './types/security.js';

interface CliArgs {
  diffFile?: string;
  gitBase?: string;
  json: boolean;
  n8n: boolean;
  gemini: boolean;
}

function parseArgs(argv: readonly string[]): CliArgs {
  const result: CliArgs = { json: false, n8n: false, gemini: false };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--diff' && argv[i + 1]) {
      result.diffFile = argv[i + 1];
      i += 1;
    } else if (arg === '--git-base' && argv[i + 1]) {
      result.gitBase = argv[i + 1];
      i += 1;
    } else if (arg === '--json') {
      result.json = true;
    } else if (arg === '--n8n') {
      result.n8n = true;
    } else if (arg === '--gemini') {
      result.gemini = true;
    }
  }

  return result;
}

function hydrateFullContents(files: ScanFileInput[]): ScanFileInput[] {
  return files.map((file) => {
    if (file.status === 'removed' || !fs.existsSync(file.filename)) {
      return file;
    }
    try {
      const fullContent = fs.readFileSync(file.filename, 'utf8');
      return { ...file, fullContent };
    } catch {
      return file;
    }
  });
}

async function run(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const config = loadConfig();

  let diffText: string;
  if (args.diffFile) {
    diffText = fs.readFileSync(args.diffFile, 'utf8');
  } else if (args.gitBase) {
    diffText = execSync(`git diff --unified=3 ${args.gitBase}...HEAD`, {
      encoding: 'utf8',
      maxBuffer: 10 * 1024 * 1024,
    });
  } else {
    diffText = execSync('git diff --unified=3 HEAD', {
      encoding: 'utf8',
      maxBuffer: 10 * 1024 * 1024,
    });
  }

  const parsedFiles = hydrateFullContents(parseMultiFileUnifiedDiff(diffText));
  let report = await scanFilesWithCve(parsedFiles, {
    failOnSeverity: config.FAIL_ON_SEVERITY,
    maxRiskScore: config.MAX_RISK_SCORE,
  });

  if (args.gemini && config.GEMINI_API_KEY) {
    report = await enrichReportWithGemini(report, {
      apiKey: config.GEMINI_API_KEY,
      model: config.GEMINI_MODEL,
    });
  }

  if (args.n8n && config.N8N_WEBHOOK_URL) {
    await dispatchReportToN8n(`cli-${Date.now()}`, report, {
      webhookUrl: config.N8N_WEBHOOK_URL,
      webhookSecret: config.N8N_WEBHOOK_SECRET,
    });
  }

  if (args.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatMarkdownReport(report));
  }

  if (report.verdict === 'fail') {
    process.exitCode = 1;
  }
}

run().catch((err) => {
  console.error('[mergewatch cli] Error:', err instanceof Error ? err.message : err);
  process.exit(2);
});
