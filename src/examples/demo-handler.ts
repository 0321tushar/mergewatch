export interface QueryableDb {
  query: (sql: string, params?: unknown[]) => Promise<unknown>;
}

export const demoTlsConfig = {
  minVersion: 'TLSv1.2',
} as const;

export async function lookupUser(db: QueryableDb, userId: string): Promise<unknown> {
  return db.query('SELECT id, email FROM users WHERE id = $1', [userId]);
}
