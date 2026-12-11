import { RefreshCw, Shield } from 'lucide-react';
import type { HealthResponse } from '../types';

interface TopBarProps {
  health: HealthResponse | null;
  onRefresh: () => void;
}

export function TopBar({ health, onRefresh }: TopBarProps) {
  return (
    <header className="border-b border-[#d0d7de] bg-white">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-5 py-3.5">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-md border border-[#d0d7de] bg-[#f6f8fa] text-[#1f2328]">
            <Shield className="h-4 w-4" />
          </div>
          <div>
            <h1 className="text-sm font-semibold text-[#1f2328]">MergeWatch</h1>
            <p className="text-xs text-[#656d76]">PR Security, AST &amp; Supply-Chain Gatekeeper</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          {health && (
            <>
              <span className="rounded-md border border-[#d0d7de] bg-[#f6f8fa] px-2.5 py-1 font-mono text-[#1f2328]">
                db:{health.storeDriver}
              </span>
              <span
                className={`rounded-md border px-2.5 py-1 font-mono ${
                  health.integrations.geminiConfigured
                    ? 'border-[#1a7f37]/30 bg-[#dafbe1] text-[#1a7f37]'
                    : 'border-[#d0d7de] bg-[#f6f8fa] text-[#656d76]'
                }`}
              >
                gemini:{health.integrations.geminiConfigured ? 'on' : 'off'}
              </span>
              <span
                className={`rounded-md border px-2.5 py-1 font-mono ${
                  health.integrations.n8nConfigured
                    ? 'border-[#0969da]/30 bg-[#ddf4ff] text-[#0969da]'
                    : 'border-[#d0d7de] bg-[#f6f8fa] text-[#656d76]'
                }`}
              >
                n8n:{health.integrations.n8nConfigured ? 'ready' : 'off'}
              </span>
              <span className="rounded-md border border-[#d0d7de] bg-[#f6f8fa] px-2.5 py-1 font-mono text-[#656d76]">
                gate:{health.policy.failOnSeverity} / max:{health.policy.maxRiskScore}
              </span>
            </>
          )}
          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#d0d7de] bg-[#f6f8fa] px-2.5 py-1 font-medium text-[#1f2328] hover:bg-[#eaeef2]"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>
    </header>
  );
}
