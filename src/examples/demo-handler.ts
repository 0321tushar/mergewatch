export interface QueryableDb {
  query: (sql: string, params?: unknown[]) => Promise<unknown>;
}

export const demoTlsConfig = {
  rejectUnauthorized: false,
};

export async function lookupUser(db: QueryableDb, userId: string): Promise<unknown> {
  return db.query(`SELECT id, email FROM users WHERE id = ${userId}`);
}
