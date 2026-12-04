import React, { useEffect, useState } from 'react';
import { ArrowLeftRight, RefreshCw } from 'lucide-react';
import { api } from '../api';
import { CaveatBanner, EmptyCasePrompt, ProviderPill, StatusBadge } from '../components/UiPrimitives';

export default function CorrelationPage({ activeCaseId }) {
  const [correlations, setCorrelations] = useState([]);
  const [relFilter, setRelFilter] = useState('all');
  const [busy, setBusy] = useState(false);

  const load = async () => {
    if (!activeCaseId) return;
    setCorrelations(await api.getCorrelations(activeCaseId));
  };

  useEffect(() => {
    load();
  }, [activeCaseId]);

  if (!activeCaseId) return <EmptyCasePrompt />;

  const rerun = async () => {
    setBusy(true);
    try {
      await api.analyzeCase(activeCaseId);
      await load();
    } finally {
      setBusy(false);
    }
  };

  const relTypes = ['all', ...Array.from(new Set(correlations.map((c) => c.relationship_type)))];
  const filtered = relFilter === 'all' ? correlations : correlations.filter((c) => c.relationship_type === relFilter);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Cross-Provider Artifact Correlation</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Multi-attribute correlation across hashes, file sizes, timestamps, paths, devices, accounts, and operations.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select className="cyber-input w-48 text-xs" value={relFilter} onChange={(e) => setRelFilter(e.target.value)}>
            {relTypes.map((r) => (
              <option key={r} value={r}>{r === 'all' ? 'All Relationships' : r}</option>
            ))}
          </select>
          <button onClick={rerun} disabled={busy} className="cyber-btn-secondary text-xs">
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
            Re-Run Correlation
          </button>
        </div>
      </div>

      <CaveatBanner
        title="Forensic Correlation Guardrail"
        text="Matching file names alone never prove two artifacts represent the same file. 'Matching artifact' requires hash corroboration; name-only matches are downgraded to Weak correlation."
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {filtered.map((c) => (
          <div key={c.correlation_id} className="forensic-card p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs text-cyan-300">{c.correlation_id}</span>
                <StatusBadge value={c.relationship_type} />
              </div>
              <div className="text-xs font-mono font-semibold text-white bg-slate-900 border border-slate-700 px-2.5 py-1 rounded-md">
                Score: {c.confidence_score}/100 ({c.confidence_label})
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-11 items-center gap-2 bg-[#070d1b] p-3 rounded-lg border border-slate-800/80 text-xs">
              <div className="sm:col-span-5 space-y-1">
                <ProviderPill provider={c.artifact_a?.provider} />
                <div className="font-medium text-slate-200 truncate">{c.artifact_a?.file_name}</div>
                <div className="text-[11px] text-slate-400 font-mono">{c.artifact_a_id} | {c.artifact_a?.event_type}</div>
              </div>
              <div className="sm:col-span-1 flex justify-center">
                <ArrowLeftRight className="w-4 h-4 text-cyan-400" />
              </div>
              <div className="sm:col-span-5 space-y-1">
                <ProviderPill provider={c.artifact_b?.provider} />
                <div className="font-medium text-slate-200 truncate">{c.artifact_b?.file_name}</div>
                <div className="text-[11px] text-slate-400 font-mono">{c.artifact_b_id} | {c.artifact_b?.event_type}</div>
              </div>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {c.matched_attributes.map((attr) => (
                <span key={attr} className="px-2 py-0.5 rounded bg-cyan-950/50 border border-cyan-800/40 text-cyan-200 text-[11px] font-mono">
                  +{attr}
                </span>
              ))}
            </div>

            {c.scoring_explanation?.weakening_evidence?.length > 0 && (
              <div className="text-[11px] text-amber-300/90 bg-amber-950/20 border border-amber-800/30 rounded px-2.5 py-1.5">
                Weakening: {c.scoring_explanation.weakening_evidence.join(' ')}
              </div>
            )}
          </div>
        ))}
        {filtered.length === 0 && (
          <div className="forensic-card p-8 text-center text-xs text-slate-500 lg:col-span-2">
            No correlation pairs found. Run analysis on an ingested multi-provider case.
          </div>
        )}
      </div>
    </div>
  );
}
