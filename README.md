# MergeWatch — PR Security, AST & Supply-Chain Gatekeeper

MergeWatch is a full-stack **TypeScript** Pull Request security gatekeeper built with **Express**, **PostgreSQL + Drizzle ORM**, **React + Vite + Tailwind CSS**, **Google Gemini**, **n8n**, **Docker**, and **GitHub Actions CI/CD**.

## Architecture

```text
GitHub PR / Dashboard Playground
   ├──► GitHub Actions (.github/workflows/mergewatch.yml) ──► CLI exit 1 on fail
   └──► Express API (src/server/app.ts)
          ├── HMAC-SHA256 verification (X-Hub-Signature-256)
          ├── Deterministic Scanners:
          │     • Unified diff parser (added lines only)
          │     • Secret + Shannon-entropy detector (auto-redacted)
          │     • TypeScript Compiler AST analyzer (eval, exec, SQLi, TLS, XSS)
          │     • GitHub Actions YAML & package.json lifecycle + OSV.dev CVE scanner
          ├── Optional Gemini structured JSON remediation (redacted findings only)
          ├── PostgreSQL + Drizzle ORM persistence (scans, findings, deliveries)
          ├── Octokit Check Runs + PR review comments
          └── Signed webhook -> n8n 3-way severity router
```

## Key Features

1. **Deterministic Security Engines**
   - **Secret & Entropy Scanner ([secret-scanner.ts](src/scanner/secret-scanner.ts)):** Flags AWS keys, GitHub PATs, Stripe keys, Slack tokens, private keys, and high-entropy credential assignments; redacts secrets before storage or alerts.
   - **TypeScript AST Scanner ([ast-scanner.ts](src/scanner/ast-scanner.ts)):** Uses `typescript` AST traversal (ignoring comments and non-executable string literals) to catch `eval()`, `new Function()`, dynamic `exec`/`execSync`, interpolated SQL queries, `rejectUnauthorized: false`, and `dangerouslySetInnerHTML`/`innerHTML`.
   - **CI/CD & Supply-Chain Scanner ([workflow-scanner.ts](src/scanner/workflow-scanner.ts), [cve-scanner.ts](src/scanner/cve-scanner.ts)):** Audits `.github/workflows/*.yml` (`write-all`, unpinned actions, `pull_request_target` head checkout, `${{ github.event.* }}` script injection), `package.json` install scripts, `.env`/`CODEOWNERS` edits, and queries the **OSV.dev** batch API for known npm CVEs.
2. **PostgreSQL + Drizzle ORM Persistence ([schema.ts](src/db/schema.ts), [store.ts](src/db/store.ts))**
   - Relational schema (`scans`, `findings`, `webhook_deliveries`) with SQL migrations in `drizzle/`, automatic startup migration for fresh Docker Postgres databases, and `InMemoryScanStore` fallback when `DATABASE_URL` is unset.
3. **n8n 3-Way Alert Router ([mergewatch-n8n-workflow.json](n8n/mergewatch-n8n-workflow.json), [sync-n8n.ts](src/scripts/sync-n8n.ts))**
   - Routes scans into **Blocked PR**, **Non-Blocking Warnings**, or **Clean Pass** branches and responds via `Respond to Webhook`. Includes `npm run n8n:sync` to update and activate the workflow via the n8n REST API.
4. **React + Vite + Tailwind Dashboard (`web/`)**
   - Plain engineering UI with live health indicators, scan history (with delete), severity filtering, and an interactive **Scanner Playground**.

---

## Local Setup

### 1. Install Dependencies
```bash
npm install
npm --prefix web install
```

### 2. Configure Environment
```bash
cp .env.example .env
```
- **PostgreSQL:** Set `DATABASE_URL` (Neon, Supabase, or local Docker Postgres) and push the Drizzle schema:
  ```bash
  npm run db:push
  ```
- **Gemini (optional):** Set `GEMINI_API_KEY` for structured fix suggestions.
- **n8n (optional):** Start `n8n start`, import `n8n/mergewatch-n8n-workflow.json` (or set `N8N_API_KEY` + `N8N_WORKFLOW_ID` and run `npm run n8n:sync`).

### 3. Run Backend & Frontend
```bash
# Terminal 1: Express TypeScript API (http://localhost:3000)
npm run dev

# Terminal 2: React + Vite Dashboard (http://localhost:5173)
npm run dev:web
```

---

## Docker Compose (API + PostgreSQL + n8n)
```bash
docker compose up --build
```
`Dockerfile` bundles `./drizzle` SQL migrations so fresh PostgreSQL containers initialize tables automatically on boot.

## Verification & Quality Checks
```bash
npm run lint
npm run typecheck
npm test
npm run build:all
```
