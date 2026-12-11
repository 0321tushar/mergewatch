import { loadConfig } from '../config.js';
import { InMemoryScanStore, PostgresScanStore, type ScanStore } from '../db/store.js';
import { createApp } from './app.js';

async function createStore(databaseUrl?: string): Promise<ScanStore> {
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

async function main(): Promise<void> {
  const config = loadConfig();
  const store = await createStore(config.DATABASE_URL);
  const app = createApp({ config, store });

  const server = app.listen(config.PORT, config.HOST, () => {
    console.info(`[mergewatch] Server listening on http://${config.HOST}:${config.PORT} (store=${store.driver})`);
  });

  const shutdown = async (): Promise<void> => {
    server.close();
    await store.close();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error('[mergewatch] Fatal startup error:', err);
  process.exit(1);
});
