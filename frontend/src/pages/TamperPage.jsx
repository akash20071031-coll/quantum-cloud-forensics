import React, { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api } from '../api';
import { CaveatBanner, EmptyCasePrompt, StatusBadge } from '../components/UiPrimitives';

export default function TamperPage({ activeCaseId }) {
  const [data, setData] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    if (!activeCaseId) return;
    setData(await api.getFindings(activeCaseId));
  };

  useEffect(() => {
    load();
  }, [activeCaseId]);

  if (!activeCaseId) return <EmptyCasePrompt />;

  const reAnalyze = async () => {
    setBusy(true);
    try {
      await api.analyzeCase(activeCaseId);
      await load();
    } finally {
      setBusy(false);
    }
  };

  const findings = data?.findings || [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Tamper &amp; Inconsistency Detection</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Rule-based anomaly detection across hashes, timestamps, sync states, deletions, metadata, and manifests.
          </p>
        </div>
        <button onClick={reAnalyze} disabled={busy} className="cyber-btn-secondary text-xs">
          <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
          Re-Run Detection Rules
        </button>
      </div>

      {data?.caveat && <CaveatBanner variant="warn" title="Investigative Indicator Notice" text={data.caveat} />}

      <div className="space-y-4">
        {findings.map((f) => (
          <div key={f.finding_id} className="forensic-card p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs text-cyan-300">{f.finding_id}</span>
                <StatusBadge value={f.severity} />
                <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono text-[11px] text-slate-300">
                  {f.detection_rule}
                </span>
                <span className="text-xs font-medium text-white">{f.affected_artifact}</span>
              </div>
              <span className="text-xs font-mono text-cyan-200 bg-cyan-950/40 border border-cyan-800/40 px-2.5 py-1 rounded">
                Confidence: {f.confidence_score}/100 ({f.confidence_explanation?.confidence_label})
              </span>
            </div>

            <p className="text-sm text-slate-200">{f.reason}</p>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div className="bg-[#080f1e] border border-slate-800 rounded-lg p-3">
                <div className="text-emerald-300 font-semibold mb-1">Supporting Evidence</div>
                <ul className="list-disc pl-4 space-y-0.5 text-slate-300">
                  {f.supporting_evidence.map((s, i) => <li key={i}>{s}</li>)}
                </ul>
              </div>
              <div className="bg-[#080f1e] border border-slate-800 rounded-lg p-3">
                <div className="text-amber-300 font-semibold mb-1">Conflicting / Alternative Context</div>
                {f.conflicting_evidence.length ? (
                  <ul className="list-disc pl-4 space-y-0.5 text-slate-300">
                    {f.conflicting_evidence.map((c, i) => <li key={i}>{c}</li>)}
                  </ul>
                ) : (
                  <p className="text-slate-500">No conflicting records logged.</p>
                )}
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs pt-1">
              <div className="text-amber-200/80"><strong className="text-amber-300">Uncertainty:</strong> {f.uncertainty_note}</div>
              <div className="text-cyan-200/90"><strong className="text-cyan-300">Recommended Action:</strong> {f.recommended_action}</div>
            </div>
          </div>
        ))}
        {findings.length === 0 && (
          <div className="forensic-card p-10 text-center text-xs text-slate-500">
            No tamper or inconsistency indicators detected in this case.
          </div>
        )}
      </div>
    </div>
  );
}
