import type { Express } from 'express';
import { loadConfig } from '../config.js';
import { InMemoryScanStore, PostgresScanStore, type ScanStore } from '../db/store.js';
import { createApp } from './app.js';

export async function createStore(databaseUrl?: string): Promise<ScanStore> {
  if (!databaseUrl) {
    console.warn('[mergewatch] DATABASE_URL not set; starting with InMemoryScanStore.');
    return new InMemoryScanStore();
  }

  const pgStore = new PostgresScanStore(databaseUrl);
  await pgStore.verifyConnection();
  await pgStore.runMigrations();
  console.info('[mergewatch] Connected to PostgreSQL via Drizzle ORM.');
  return pgStore;
}

let cachedRuntimePromise: Promise<{ app: Express; store: ScanStore }> | null = null;

/**
 * Lazily initializes and caches the Express app and ScanStore across serverless invocations.
 */
export async function getServerlessApp(): Promise<Express> {
  if (!cachedRuntimePromise) {
    cachedRuntimePromise = (async () => {
      const config = loadConfig();
      const store = await createStore(config.DATABASE_URL);
      const app = createApp({ config, store });
      return { app, store };
    })().catch((err) => {
      cachedRuntimePromise = null;
      throw err;
    });
  }

  const { app } = await cachedRuntimePromise;
  return app;
}
