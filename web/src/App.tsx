import { AlertCircle } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { deleteScan, fetchHealth, fetchScans, runGitHubPrScan, runManualScan } from './api';
import { MetricsRow } from './components/MetricsRow';
import { ScanHistory } from './components/ScanHistory';
import { ScannerPlayground, type PlaygroundScanMode } from './components/ScannerPlayground';
import { ScanReport } from './components/ScanReport';
import { TopBar } from './components/TopBar';
import { SCAN_PRESETS, type ScanPreset } from './presets';
import type { HealthResponse, Severity, StoredScan } from './types';

export default function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [scans, setScans] = useState<StoredScan[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [activeTab, setActiveTab] = useState<'playground' | 'history'>('playground');

  const defaultPreset = SCAN_PRESETS[0]!;
  const [scanMode, setScanMode] = useState<PlaygroundScanMode>('file');
  const [prUrl, setPrUrl] = useState('https://github.com/0321tushar/mergewatch/pull/1');
  const [repoName, setRepoName] = useState('0321tushar/mergewatch-demo');
  const [prTitle, setPrTitle] = useState(defaultPreset.title);
  const [filename, setFilename] = useState(defaultPreset.filename);
  const [codeInput, setCodeInput] = useState(defaultPreset.content);
  const [useGemini, setUseGemini] = useState(true);
  const [dispatchN8n, setDispatchN8n] = useState(true);
  const [isScanning, setIsScanning] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [h, s] = await Promise.all([fetchHealth(), fetchScans()]);
      setHealth(h);
      setScans(s);
      setSelectedScanId((prev) => prev ?? s[0]?.id ?? null);
      setErrorMsg(null);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to connect to MergeWatch API');
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const selectedScan = useMemo(
    () => scans.find((s) => s.id === selectedScanId) ?? scans[0] ?? null,
    [scans, selectedScanId],
  );

  const metrics = useMemo(() => {
    return {
      totalScans: scans.length,
      blockedCount: scans.filter((s) => s.verdict === 'fail').length,
      totalFindings: scans.reduce((acc, s) => acc + s.summary.total, 0),
      criticalHigh: scans.reduce(
        (acc, s) => acc + s.summary.bySeverity.critical + s.summary.bySeverity.high,
        0,
      ),
    };
  }, [scans]);

  const handleSelectPreset = (preset: ScanPreset) => {
    setScanMode('file');
    setFilename(preset.filename);
    setPrTitle(preset.title);
    setCodeInput(preset.content);
  };

  const handleSelectPrSample = () => {
    setScanMode('github_pr');
    setPrUrl('https://github.com/0321tushar/mergewatch/pull/1');
  };

  const handleRunScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsScanning(true);
    setErrorMsg(null);
    try {
      let scan: StoredScan;
      if (scanMode === 'github_pr') {
        scan = await runGitHubPrScan({ prUrl, useGemini, dispatchN8n });
      } else {
        const payload =
          scanMode === 'diff'
            ? {
                unifiedDiff: codeInput,
                metadata: { repository: repoName, title: prTitle, author: 'playground-user' },
                useGemini,
                dispatchN8n,
              }
            : {
                files: [{ filename, status: 'modified' as const, fullContent: codeInput }],
                metadata: { repository: repoName, title: prTitle, author: 'playground-user' },
                useGemini,
                dispatchN8n,
              };
        scan = await runManualScan(payload);
      }

      setScans((prev) => [scan, ...prev]);
      setSelectedScanId(scan.id);
      setSeverityFilter('all');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Scan execution failed');
    } finally {
      setIsScanning(false);
    }
  };

  const handleDeleteScan = async (id: string) => {
    try {
      await deleteScan(id);
      setScans((prev) => {
        const remaining = prev.filter((s) => s.id !== id);
        if (selectedScanId === id) {
          setSelectedScanId(remaining[0]?.id ?? null);
        }
        return remaining;
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to delete scan');
    }
  };

  return (
    <div className="min-h-screen bg-[#f6f8fa] text-[#1f2328]">
      <TopBar health={health} onRefresh={() => void loadData()} />

      <main className="mx-auto max-w-7xl space-y-5 px-5 py-5">
        {errorMsg && (
          <div className="flex items-center gap-2 rounded-md border border-[#cf222e]/40 bg-[#ffebe9] px-3.5 py-2.5 text-xs text-[#cf222e]">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}

        <MetricsRow {...metrics} />

        <div className="grid gap-5 lg:grid-cols-12">
          <section className="space-y-3 lg:col-span-5">
            <div className="grid grid-cols-2 rounded-md border border-[#d0d7de] bg-white p-1">
              <button
                type="button"
                onClick={() => setActiveTab('playground')}
                className={`rounded px-3 py-1.5 text-xs font-semibold ${
                  activeTab === 'playground'
                    ? 'bg-[#1f2328] text-white'
                    : 'text-[#656d76] hover:text-[#1f2328]'
                }`}
              >
                Scanner Playground
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('history')}
                className={`rounded px-3 py-1.5 text-xs font-semibold ${
                  activeTab === 'history'
                    ? 'bg-[#1f2328] text-white'
                    : 'text-[#656d76] hover:text-[#1f2328]'
                }`}
              >
                History ({scans.length})
              </button>
            </div>

            {activeTab === 'playground' ? (
              <ScannerPlayground
                scanMode={scanMode}
                prUrl={prUrl}
                repoName={repoName}
                prTitle={prTitle}
                filename={filename}
                codeInput={codeInput}
                useGemini={useGemini}
                dispatchN8n={dispatchN8n}
                geminiConfigured={health?.integrations.geminiConfigured ?? false}
                n8nConfigured={health?.integrations.n8nConfigured ?? false}
                isScanning={isScanning}
                onChangeMode={setScanMode}
                onChangePrUrl={setPrUrl}
                onChangeRepo={setRepoName}
                onChangeTitle={setPrTitle}
                onChangeFilename={setFilename}
                onChangeCode={setCodeInput}
                onToggleGemini={setUseGemini}
                onToggleN8n={setDispatchN8n}
                onSelectPreset={handleSelectPreset}
                onSelectPrSample={handleSelectPrSample}
                onSubmit={handleRunScan}
              />
            ) : (
              <ScanHistory
                scans={scans}
                selectedScanId={selectedScan?.id ?? null}
                onSelect={setSelectedScanId}
                onDelete={(id) => void handleDeleteScan(id)}
              />
            )}
          </section>

          <section className="lg:col-span-7">
            <ScanReport
              scan={selectedScan}
              maxRiskScore={health?.policy.maxRiskScore ?? 50}
              severityFilter={severityFilter}
              onChangeFilter={setSeverityFilter}
            />
          </section>
        </div>
      </main>
    </div>
  );
}
