interface MetricsRowProps {
  totalScans: number;
  blockedCount: number;
  totalFindings: number;
  criticalHigh: number;
}

export function MetricsRow({
  totalScans,
  blockedCount,
  totalFindings,
  criticalHigh,
}: MetricsRowProps) {
  return (
    <section className="grid grid-cols-2 gap-3 md:grid-cols-4">
      <div className="rounded-md border border-[#d0d7de] bg-white px-4 py-3">
        <div className="text-xs text-[#656d76]">Total Scans</div>
        <div className="mt-0.5 font-mono text-xl font-semibold text-[#1f2328]">{totalScans}</div>
      </div>
      <div className="rounded-md border border-[#d0d7de] bg-white px-4 py-3">
        <div className="text-xs text-[#656d76]">Blocked Merges</div>
        <div className="mt-0.5 font-mono text-xl font-semibold text-[#cf222e]">{blockedCount}</div>
      </div>
      <div className="rounded-md border border-[#d0d7de] bg-white px-4 py-3">
        <div className="text-xs text-[#656d76]">Total Findings</div>
        <div className="mt-0.5 font-mono text-xl font-semibold text-[#9a6700]">
          {totalFindings}
        </div>
      </div>
      <div className="rounded-md border border-[#d0d7de] bg-white px-4 py-3">
        <div className="text-xs text-[#656d76]">Critical / High</div>
        <div className="mt-0.5 font-mono text-xl font-semibold text-[#cf222e]">{criticalHigh}</div>
      </div>
    </section>
  );
}
