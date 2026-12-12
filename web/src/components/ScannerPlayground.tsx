import { Play } from 'lucide-react';
import { SCAN_PRESETS, type ScanPreset } from '../presets';

export type PlaygroundScanMode = 'file' | 'diff' | 'github_pr';

interface ScannerPlaygroundProps {
  scanMode: PlaygroundScanMode;
  prUrl: string;
  repoName: string;
  prTitle: string;
  filename: string;
  codeInput: string;
  useGemini: boolean;
  dispatchN8n: boolean;
  geminiConfigured: boolean;
  n8nConfigured: boolean;
  isScanning: boolean;
  onChangeMode: (mode: PlaygroundScanMode) => void;
  onChangePrUrl: (val: string) => void;
  onChangeRepo: (val: string) => void;
  onChangeTitle: (val: string) => void;
  onChangeFilename: (val: string) => void;
  onChangeCode: (val: string) => void;
  onToggleGemini: (val: boolean) => void;
  onToggleN8n: (val: boolean) => void;
  onSelectPreset: (preset: ScanPreset) => void;
  onSelectPrSample: () => void;
  onSubmit: (e: React.FormEvent) => void;
}

export function ScannerPlayground({
  scanMode,
  prUrl,
  repoName,
  prTitle,
  filename,
  codeInput,
  useGemini,
  dispatchN8n,
  geminiConfigured,
  n8nConfigured,
  isScanning,
  onChangeMode,
  onChangePrUrl,
  onChangeRepo,
  onChangeTitle,
  onChangeFilename,
  onChangeCode,
  onToggleGemini,
  onToggleN8n,
  onSelectPreset,
  onSelectPrSample,
  onSubmit,
}: ScannerPlaygroundProps) {
  return (
    <form
      onSubmit={onSubmit}
      className="space-y-3.5 rounded-md border border-[#d0d7de] bg-white p-4"
    >
      <div>
        <div className="mb-1.5 text-xs font-medium text-[#656d76]">Sample Inputs</div>
        <div className="flex flex-wrap gap-1.5">
          {SCAN_PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              onClick={() => onSelectPreset(preset)}
              className="rounded border border-[#d0d7de] bg-[#f6f8fa] px-2.5 py-1 text-[11px] font-medium text-[#1f2328] hover:bg-[#eaeef2]"
            >
              {preset.label}
            </button>
          ))}
          <button
            type="button"
            onClick={onSelectPrSample}
            className="rounded border border-[#0969da]/30 bg-[#ddf4ff]/60 px-2.5 py-1 text-[11px] font-medium text-[#0969da] hover:bg-[#ddf4ff]"
          >
            Live GitHub PR #1
          </button>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="mb-1 block text-xs font-medium text-[#656d76]">Input Mode</label>
          <select
            value={scanMode}
            onChange={(e) => onChangeMode(e.target.value as PlaygroundScanMode)}
            className="w-full rounded-md border border-[#d0d7de] bg-white px-2.5 py-1.5 text-xs text-[#1f2328]"
          >
            <option value="file">Single File Content</option>
            <option value="diff">Multi-File git diff</option>
            <option value="github_pr">Public GitHub PR URL</option>
          </select>
        </div>

        {scanMode !== 'github_pr' && (
          <div>
            <label className="mb-1 block text-xs font-medium text-[#656d76]">Repository</label>
            <input
              value={repoName}
              onChange={(e) => onChangeRepo(e.target.value)}
              className="w-full rounded-md border border-[#d0d7de] bg-white px-2.5 py-1.5 font-mono text-xs text-[#1f2328]"
            />
          </div>
        )}
      </div>

      {scanMode === 'github_pr' ? (
        <div className="space-y-1.5">
          <label className="block text-xs font-medium text-[#656d76]">
            GitHub Pull Request URL
          </label>
          <input
            type="url"
            required
            value={prUrl}
            onChange={(e) => onChangePrUrl(e.target.value)}
            placeholder="https://github.com/owner/repo/pull/123"
            className="w-full rounded-md border border-[#d0d7de] bg-white px-2.5 py-2 font-mono text-xs text-[#1f2328] focus:border-[#0969da] focus:outline-none"
          />
          <p className="text-[11px] text-[#656d76]">
            Fetches live PR files and metadata from GitHub REST API and runs AST, secret, CI, and
            OSV.dev CVE checks.
          </p>
        </div>
      ) : (
        <>
          {scanMode === 'file' && (
            <div>
              <label className="mb-1 block text-xs font-medium text-[#656d76]">File Path</label>
              <input
                value={filename}
                onChange={(e) => onChangeFilename(e.target.value)}
                placeholder="src/api/auth.ts or .github/workflows/ci.yml"
                className="w-full rounded-md border border-[#d0d7de] bg-white px-2.5 py-1.5 font-mono text-xs text-[#1f2328]"
              />
            </div>
          )}

          <div>
            <label className="mb-1 block text-xs font-medium text-[#656d76]">PR Title</label>
            <input
              value={prTitle}
              onChange={(e) => onChangeTitle(e.target.value)}
              className="w-full rounded-md border border-[#d0d7de] bg-white px-2.5 py-1.5 text-xs text-[#1f2328]"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-[#656d76]">
              {scanMode === 'diff' ? 'Unified Git Diff' : 'Source / Config Content'}
            </label>
            <textarea
              rows={10}
              value={codeInput}
              onChange={(e) => onChangeCode(e.target.value)}
              className="w-full rounded-md border border-[#d0d7de] bg-[#f6f8fa] p-2.5 font-mono text-xs text-[#1f2328] focus:border-[#0969da] focus:bg-white focus:outline-none"
            />
          </div>
        </>
      )}

      <div className="flex flex-wrap items-center gap-4 text-xs text-[#1f2328]">
        <label className="inline-flex items-center gap-1.5">
          <input
            type="checkbox"
            checked={useGemini}
            onChange={(e) => onToggleGemini(e.target.checked)}
            className="rounded border-[#d0d7de]"
          />
          <span>Gemini Triage</span>
          {!geminiConfigured && <span className="text-[#656d76]">(key unset)</span>}
        </label>
        <label className="inline-flex items-center gap-1.5">
          <input
            type="checkbox"
            checked={dispatchN8n}
            onChange={(e) => onToggleN8n(e.target.checked)}
            className="rounded border-[#d0d7de]"
          />
          <span>Notify n8n</span>
          {!n8nConfigured && <span className="text-[#656d76]">(unset)</span>}
        </label>
      </div>

      <button
        type="submit"
        disabled={isScanning}
        className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-[#1f2328] px-4 py-2 text-xs font-semibold text-white hover:bg-[#32383f] disabled:opacity-60"
      >
        <Play className="h-3.5 w-3.5" />
        {isScanning ? 'Scanning...' : 'Run Security Check'}
      </button>
    </form>
  );
}
