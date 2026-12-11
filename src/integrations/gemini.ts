import { z } from 'zod';
import { GeminiTriageSchema, type Finding, type GeminiTriage, type RiskReport } from '../types/security.js';

const GeminiApiResponseSchema = z.object({
  candidates: z
    .array(
      z.object({
        content: z.object({
          parts: z.array(z.object({ text: z.string().optional() })).optional(),
        }),
      }),
    )
    .optional(),
});

export interface GeminiTriageOptions {
  apiKey?: string;
  model?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

/**
 * Enriches an already-computed RiskReport with structured Gemini remediation guidance.
 * Security invariants:
 * 1. Never decides pass/fail verdict (deterministic scanners own the gate).
 * 2. Only receives already-redacted finding metadata (no raw secrets or full source files).
 * 3. Fails open (returns original report) if API key is missing or Gemini fails/times out.
 */
export async function enrichReportWithGemini(
  report: RiskReport,
  options: GeminiTriageOptions,
): Promise<RiskReport> {
  if (!options.apiKey || report.findings.length === 0) {
    return report;
  }

  const model = options.model ?? 'gemini-2.5-flash';
  const fetchFn = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 8000;

  // Send only redacted finding summaries — never raw diffs or unredacted credentials
  const redactedFindings = report.findings.slice(0, 12).map((f) => ({
    ruleId: f.id,
    category: f.category,
    severity: f.severity,
    filePath: f.filePath,
    line: f.line,
    title: f.title,
    evidence: f.evidence,
  }));

  const prompt = [
    'You are a senior application security engineer triaging deterministic PR security findings.',
    'Given these redacted findings, return strict JSON matching:',
    '{"executiveSummary": string, "falsePositiveNotes": string, "findingFixes": [{"ruleId": string, "filePath": string, "line": number, "fixSuggestion": string}]}',
    'Keep suggestions concrete, concise, and TypeScript/CI-focused.',
    `PR Verdict: ${report.verdict}, Risk Score: ${report.riskScore}/100`,
    `Findings: ${JSON.stringify(redactedFindings)}`,
  ].join('\n');

  try {
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(options.apiKey)}`;
    const response = await fetchFn(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
      body: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: {
          temperature: 0.2,
          responseMimeType: 'application/json',
        },
      }),
    });

    if (!response.ok) {
      return report;
    }

    const rawJson = await response.json();
    const parsedEnvelope = GeminiApiResponseSchema.safeParse(rawJson);
    const rawText = parsedEnvelope.success
      ? parsedEnvelope.data.candidates?.[0]?.content?.parts?.[0]?.text
      : undefined;

    if (!rawText) {
      return report;
    }

    const parsedTriage = GeminiTriageSchema.safeParse(JSON.parse(rawText));
    if (!parsedTriage.success) {
      return report;
    }

    return applyTriageToReport(report, parsedTriage.data);
  } catch {
    return report;
  }
}

function applyTriageToReport(report: RiskReport, triage: GeminiTriage): RiskReport {
  const fixMap = new Map<string, string>();
  for (const item of triage.findingFixes) {
    fixMap.set(`${item.ruleId}::${item.filePath}::${item.line}`, item.fixSuggestion);
  }

  const enrichedFindings: Finding[] = report.findings.map((finding) => {
    const fix = fixMap.get(`${finding.id}::${finding.filePath}::${finding.line}`);
    return fix ? { ...finding, aiFixSuggestion: fix } : finding;
  });

  return {
    ...report,
    findings: enrichedFindings,
    geminiTriage: triage,
  };
}
