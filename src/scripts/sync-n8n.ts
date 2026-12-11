import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';

const SyncEnvSchema = z.object({
  N8N_API_URL: z.string().url().default('http://localhost:5678'),
  N8N_API_KEY: z.string().min(1, 'N8N_API_KEY is required in .env'),
  N8N_WORKFLOW_ID: z.string().min(1, 'N8N_WORKFLOW_ID is required in .env'),
});

interface WorkflowJson {
  name: string;
  nodes: unknown[];
  connections: Record<string, unknown>;
  settings?: Record<string, unknown>;
}

async function syncWorkflow(): Promise<void> {
  const env = SyncEnvSchema.parse(process.env);
  const workflowPath = path.resolve(process.cwd(), 'n8n', 'mergewatch-n8n-workflow.json');
  const raw = fs.readFileSync(workflowPath, 'utf8');
  const workflow = JSON.parse(raw) as WorkflowJson;

  const baseUrl = env.N8N_API_URL.replace(/\/+$/, '');
  const workflowUrl = `${baseUrl}/api/v1/workflows/${encodeURIComponent(env.N8N_WORKFLOW_ID)}`;

  const updateRes = await fetch(workflowUrl, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      'X-N8N-API-KEY': env.N8N_API_KEY,
    },
    body: JSON.stringify({
      name: workflow.name,
      nodes: workflow.nodes,
      connections: workflow.connections,
      settings: workflow.settings ?? { executionOrder: 'v1' },
    }),
  });

  if (!updateRes.ok) {
    const errText = await updateRes.text();
    throw new Error(`n8n workflow update failed (HTTP ${updateRes.status}): ${errText}`);
  }

  const activateRes = await fetch(`${workflowUrl}/activate`, {
    method: 'POST',
    headers: {
      'X-N8N-API-KEY': env.N8N_API_KEY,
    },
  });

  if (!activateRes.ok) {
    const errText = await activateRes.text();
    throw new Error(`n8n workflow activate failed (HTTP ${activateRes.status}): ${errText}`);
  }

  console.info(`[mergewatch] Synced & activated n8n workflow ${env.N8N_WORKFLOW_ID} (${workflow.name}).`);
}

syncWorkflow().catch((err) => {
  console.error('[mergewatch] n8n sync error:', err instanceof Error ? err.message : err);
  process.exit(1);
});
