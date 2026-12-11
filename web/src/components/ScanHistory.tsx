import { Trash2 } from 'lucide-react';
import type { StoredScan } from '../types';

interface ScanHistoryProps {
  scans: StoredScan[];
  selectedScanId: string | null;
  onSelect: (id: string) => void;
  onDelete: (id: string) => void;
}

export function ScanHistory({ scans, selectedScanId, onSelect, onDelete }: ScanHistoryProps) {
  if (scans.length === 0) {
    return (
      <div className="rounded-md border border-[#d0d7de] bg-white p-6 text-center text-xs text-[#656d76]">
        No scans recorded yet. Run one in the Playground or send a GitHub PR webhook.
      </div>
    );
  }

  return (
    <div className="divide-y divide-[#d0d7de] rounded-md border border-[#d0d7de] bg-white">
      {scans.map((scan) => {
        const isSelected = scan.id === selectedScanId;
        return (
          <div
            key={scan.id}
            className={`flex items-start justify-between gap-2 p-3 ${
              isSelected ? 'bg-[#f6f8fa]' : 'bg-white hover:bg-[#f6f8fa]/60'
            }`}
          >
            <button
              type="button"
              onClick={() => onSelect(scan.id)}
              className="min-w-0 flex-1 text-left"
            >
              <div className="flex items-center gap-2">
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                    scan.verdict === 'pass'
                      ? 'bg-[#dafbe1] text-[#1a7f37]'
                      : 'bg-[#ffebe9] text-[#cf222e]'
                  }`}
                >
                  {scan.verdict}
                </span>
                <span className="truncate font-mono text-xs font-medium text-[#1f2328]">
                  {scan.metadata?.repository ?? 'manual-scan'}
                  {scan.metadata?.prNumber ? ` #${scan.metadata.prNumber}` : ''}
                </span>
              </div>
              <div className="mt-1 truncate text-xs text-[#656d76]">
                {scan.metadata?.title ?? scan.source}
              </div>
              <div className="mt-1 font-mono text-[11px] text-[#656d76]">
                score:{scan.riskScore}/100 · findings:{scan.summary.total} · n8n:{scan.n8nStatus}
              </div>
            </button>

            <button
              type="button"
              title="Delete scan"
              onClick={() => onDelete(scan.id)}
              className="rounded p-1 text-[#656d76] hover:bg-[#ffebe9] hover:text-[#cf222e]"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
