import React, { useEffect, useState } from 'react';
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../api';
import { CaveatBanner, EmptyCasePrompt, StatusBadge } from '../components/UiPrimitives';

export default function ConfidencePage({ activeCaseId }) {
  const [items, setItems] = useState([]);
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [limitation, setLimitation] = useState('');

  useEffect(() => {
    if (!activeCaseId) return;
    Promise.all([api.getFindings(activeCaseId), api.getCorrelations(activeCaseId)]).then(([fRes, cRes]) => {
      setLimitation(fRes.scoring_limitation || '');
      const combined = [
        ...(fRes.findings || []).map((f) => ({
          id: f.finding_id,
          kind: 'Tamper Finding',
          label: `${f.finding_id} — ${f.detection_rule} (${f.affected_artifact})`,
          explanation: f.confidence_explanation,
        })),
        ...(cRes || []).map((c) => ({
          id: c.correlation_id,
          kind: 'Correlation',
          label: `${c.correlation_id} — ${c.relationship_type} (${c.artifact_a?.file_name})`,
          explanation: c.scoring_explanation,
        })),
      ];
      setItems(combined);
      setSelectedIdx(0);
    });
  }, [activeCaseId]);

  if (!activeCaseId) return <EmptyCasePrompt />;

  const current = items[selectedIdx];
  const exp = current?.explanation;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-white">Explainable Confidence Score Decomposition</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Transparent rule-level contributions showing supporting evidence, weakening factors, and missing information.
        </p>
      </div>

      {limitation && <CaveatBanner title="Calibration Limitation" text={limitation} />}

      {items.length > 0 ? (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          <div className="forensic-card p-3 space-y-1.5 max-h-[560px] overflow-y-auto">
            {items.map((item, idx) => (
              <button
                key={item.id}
                onClick={() => setSelectedIdx(idx)}
                className={`w-full text-left p-3 rounded-lg border text-xs transition ${
                  idx === selectedIdx
                    ? 'bg-cyan-950/35 border-cyan-500/50 text-white'
                    : 'bg-slate-900/40 border-slate-800/70 text-slate-300 hover:bg-slate-800/50'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-cyan-300">{item.kind}</span>
                  <span className="font-mono font-bold">{item.explanation?.overall_score}/100</span>
                </div>
                <div className="mt-1 truncate">{item.label}</div>
              </button>
            ))}
          </div>

          {exp && (
            <div className="forensic-card p-5 xl:col-span-2 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <div>
                  <div className="text-xs text-slate-400">{current.kind}</div>
                  <div className="text-base font-semibold text-white">{current.label}</div>
                </div>
                <div className="flex items-center gap-2">
                  <StatusBadge value={exp.confidence_label} />
                  <span className="text-xl font-bold font-mono text-cyan-300">{exp.overall_score}/100</span>
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">Rule Weight Contributions</h3>
                <div className="h-52">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={exp.rule_contributions} layout="vertical" margin={{ left: 30, right: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis type="number" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                      <YAxis type="category" dataKey="rule" width={170} tick={{ fill: '#cbd5e1', fontSize: 10 }} />
                      <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#e2e8f0' }} />
                      <Bar dataKey="delta" radius={[0, 4, 4, 0]}>
                        {exp.rule_contributions.map((rc, i) => (
                          <Cell key={i} fill={rc.delta >= 0 ? '#06b6d4' : '#f43f5e'} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                <div className="bg-[#080f1e] border border-slate-800 rounded-lg p-3">
                  <div className="font-semibold text-emerald-300 mb-1.5">Supporting Evidence</div>
                  <ul className="list-disc pl-4 space-y-1 text-slate-300">
                    {(exp.supporting_evidence || []).map((s, i) => <li key={i}>{s}</li>)}
                  </ul>
                </div>
                <div className="bg-[#080f1e] border border-slate-800 rounded-lg p-3">
                  <div className="font-semibold text-amber-300 mb-1.5">Weakening Factors</div>
                  {exp.weakening_evidence?.length ? (
                    <ul className="list-disc pl-4 space-y-1 text-slate-300">
                      {exp.weakening_evidence.map((w, i) => <li key={i}>{w}</li>)}
                    </ul>
                  ) : (
                    <p className="text-slate-500">None identified.</p>
                  )}
                </div>
                <div className="bg-[#080f1e] border border-slate-800 rounded-lg p-3">
                  <div className="font-semibold text-sky-300 mb-1.5">Missing Information</div>
                  {exp.missing_information?.length ? (
                    <ul className="list-disc pl-4 space-y-1 text-slate-300">
                      {exp.missing_information.map((m, i) => <li key={i}>{m}</li>)}
                    </ul>
                  ) : (
                    <p className="text-slate-500">None.</p>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="forensic-card p-10 text-center text-xs text-slate-500">
          No correlations or findings scored yet. Run analysis on the active case.
        </div>
      )}
    </div>
  );
}
