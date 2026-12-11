import { config as loadDotenv } from 'dotenv';
import { z } from 'zod';
import { SeveritySchema } from './types/security.js';

const optionalTrimmedString = z
  .string()
  .optional()
  .transform((v) => (v?.trim() ? v.trim() : undefined));

const EnvSchema = z.object({
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  HOST: z.string().default('0.0.0.0'),
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  DATABASE_URL: optionalTrimmedString.refine(
    (v) => !v || v.startsWith('postgres://') || v.startsWith('postgresql://'),
    { message: 'DATABASE_URL must be a postgres:// or postgresql:// connection string' },
  ),
  GITHUB_TOKEN: optionalTrimmedString,
  GITHUB_WEBHOOK_SECRET: optionalTrimmedString,
  GEMINI_API_KEY: optionalTrimmedString,
  GEMINI_MODEL: z.string().default('gemini-2.5-flash'),
  N8N_WEBHOOK_URL: optionalTrimmedString.refine(
    (v) => !v || z.string().url().safeParse(v).success,
    { message: 'N8N_WEBHOOK_URL must be a valid URL when set' },
  ),
  N8N_WEBHOOK_SECRET: optionalTrimmedString,
  FAIL_ON_SEVERITY: SeveritySchema.default('high'),
  MAX_RISK_SCORE: z.coerce.number().int().min(0).max(100).default(50),
});

export type AppConfig = z.infer<typeof EnvSchema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  loadDotenv({ quiet: true } as Parameters<typeof loadDotenv>[0]);
  return EnvSchema.parse(env);
}
