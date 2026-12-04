import React, { useEffect, useState } from 'react';
import { FlaskConical, Play, RotateCcw } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../api';
import { CaveatBanner, StatusBadge } from '../components/UiPrimitives';

export default function EvaluationPage() {
  const [latest, setLatest] = useState(null);
  const [history, setHistory] = useState([]);
  const [datasetInfo, setDatasetInfo] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');
  const [error, setError] = useState('');

  const loadHistory = async () => {
    try {
      const [hist, dInfo] = await Promise.all([api.getEvaluationHistory(), api.getDatasetInfo()]);
      setHistory(hist);
      setDatasetInfo(dInfo);
      if (hist.length > 0 && !latest) setLatest(hist[0]);
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const handleRun = async () => {
    setBusy(true);
    setError('');
    setMsg('');
    try {
      const res = await api.runEvaluation();
      setLatest(res);
      setMsg(`Completed evaluation run ${res.run_id} across 9 ground-truth scenarios and 3 ML-DSA parameter sets.`);
      await loadHistory();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleResetDataset = async () => {
    setBusy(true);
    setError('');
    try {
      const res = await api.resetDataset();
      setMsg(`Synthetic dataset reset (${res.status}) at ${res.sample_dir}`);
      await loadHistory();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const s = latest?.summary;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Research Evaluation &amp; Benchmarking</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Live reproducible evaluation comparing ground truth vs system-detected findings and measuring ML-DSA overhead.
          </p>
        </div>
        <div className="flex gap-2">
          <button onClick={handleResetDataset} disabled={busy} className="cyber-btn-secondary">
            <RotateCcw className="w-4 h-4" />
            Reset Synthetic Dataset
          </button>
          <button onClick={handleRun} disabled={busy} className="cyber-btn-primary">
            <Play className="w-4 h-4" />
            {busy ? 'Running Benchmark...' : 'Run Experimental Evaluation'}
          </button>
        </div>
      </div>

      <CaveatBanner
        title="Experimental Integrity"
        text="All precision, recall, F1, false positive rate, memory, and ML-DSA timings shown here are measured during actual live execution on synthetic ground-truth scenarios—no fabricated numbers."
      />

      {msg && <div className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-700/60 text-emerald-200 text-xs">{msg}</div>}
      {error && <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-700/60 text-rose-200 text-xs">{error}</div>}

      {s ? (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-3">
            {[
              ['Precision', `${(s.precision * 100).toFixed(1)}%`],
              ['Recall / Det. Rate', `${(s.recall * 100).toFixed(1)}%`],
              ['F1-Score', `${(s.f1_score * 100).toFixed(1)}%`],
              ['False Pos. Rate', `${(s.false_positive_rate * 100).toFixed(1)}%`],
              ['Artifacts Analyzed', s.artifacts_analyzed],
              ['Total Runtime', `${s.total_eval_ms} ms`],
              ['Peak Memory', `${s.peak_memory_kb} KB`],
              ['TP / FP / FN / TN', `${s.tp}/${s.fp}/${s.fn}/${s.tn}`],
            ].map(([label, val]) => (
              <div key={label} className="forensic-card p-3.5">
                <div className="text-[11px] text-slate-400">{label}</div>
                <div className="text-lg font-bold font-mono text-cyan-300 mt-1">{val}</div>
              </div>
            ))}
          </div>

          <div className="forensic-card overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold text-white">
              Ground Truth vs System-Detected Scenario Matrix ({latest.run_id})
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-900/70 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2.5 px-3">Scenario</th>
                    <th className="py-2.5 px-3">Ground Truth</th>
                    <th className="py-2.5 px-3">Expected Rules</th>
                    <th className="py-2.5 px-3">System Detected</th>
                    <th className="py-2.5 px-3">Observed Rules</th>
                    <th className="py-2.5 px-3">Outcome</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {latest.scenarios.map((sc) => (
                    <tr key={sc.scenario_id} className="hover:bg-slate-800/25">
                      <td className="py-2.5 px-3">
                        <div className="font-medium text-slate-200">{sc.scenario_id}: {sc.name}</div>
                        <div className="text-[11px] text-slate-500">{sc.description}</div>
                      </td>
                      <td className="py-2.5 px-3 font-mono">{sc.ground_truth_positive ? 'Positive (Anomaly)' : 'Negative (Clean)'}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300">{sc.ground_truth_rules.join(', ') || 'None'}</td>
                      <td className="py-2.5 px-3 font-mono">{sc.system_detected_positive ? 'Positive' : 'Negative'}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-cyan-300">{sc.system_detected_rules.join(', ') || 'None'}</td>
                      <td className="py-2.5 px-3"><StatusBadge value={sc.classification} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="forensic-card p-5">
              <h2 className="text-sm font-semibold text-white mb-3">ML-DSA Cryptographic Overhead (Measured ms)</h2>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={latest.pqc_benchmarks}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="algorithm" tick={{ fill: '#cbd5e1', fontSize: 11 }} />
                    <YAxis tick={{ fill: '#94a3b8', fontSize: 11 }} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#e2e8f0' }} />
                    <Legend />
                    <Bar dataKey="keygen_ms" name="KeyGen (ms)" fill="#06b6d4" />
                    <Bar dataKey="sign_ms" name="Sign (ms)" fill="#3b82f6" />
                    <Bar dataKey="verify_ms" name="Verify (ms)" fill="#10b981" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="forensic-card p-5 overflow-x-auto">
              <h2 className="text-sm font-semibold text-white mb-3">FIPS 204 ML-DSA Sizes &amp; Latencies</h2>
              <table className="w-full text-xs text-left">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 pr-3">Parameter Set</th>
                    <th className="py-2 pr-3">NIST Level</th>
                    <th className="py-2 pr-3">PK / SK / Sig (Bytes)</th>
                    <th className="py-2 pr-3">KeyGen / Sign / Verify</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {latest.pqc_benchmarks.map((b) => (
                    <tr key={b.algorithm}>
                      <td className="py-2.5 pr-3 font-mono text-cyan-300">{b.algorithm}</td>
                      <td className="py-2.5 pr-3">{b.nist_level}</td>
                      <td className="py-2.5 pr-3 font-mono">{b.public_key_bytes} / {b.secret_key_bytes} / {b.signature_bytes}</td>
                      <td className="py-2.5 pr-3 font-mono">{b.keygen_ms}ms / {b.sign_ms}ms / {b.verify_ms}ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {datasetInfo && (
                <div className="mt-4 text-[11px] text-slate-400">
                  Synthetic dataset path: <code className="text-cyan-300">{datasetInfo.sample_dir}</code> ({history.length} saved run(s))
                </div>
              )}
            </div>
          </div>
        </>
      ) : (
        <div className="forensic-card p-12 text-center space-y-3">
          <FlaskConical className="w-10 h-10 text-cyan-400 mx-auto" />
          <p className="text-sm text-slate-300">No evaluation runs recorded yet. Click <strong>Run Experimental Evaluation</strong> to measure real metrics.</p>
        </div>
      )}
    </div>
  );
}
