import React, { useEffect, useState } from 'react';
import { FileCheck2, FileWarning, RefreshCw, ShieldCheck, Wrench } from 'lucide-react';
import { api } from '../api';
import { CaveatBanner, EmptyCasePrompt, ProviderPill, StatusBadge } from '../components/UiPrimitives';

export default function IntegrityPage({ activeCaseId }) {
  const [data, setData] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    if (!activeCaseId) return;
    try {
      setData(await api.getIntegrity(activeCaseId));
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    load();
  }, [activeCaseId]);

  if (!activeCaseId) return <EmptyCasePrompt />;

  const handleVerify = async () => {
    setBusy(true);
    setError('');
    try {
      const res = await api.verifyIntegrity(activeCaseId);
      setMsg(`Integrity check complete: Verified=${res.summary.Verified}, Modified=${res.summary.Modified}, Missing=${res.summary.Missing}, Unverified=${res.summary.Unverified}`);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleManifest = async () => {
    setBusy(true);
    setError('');
    try {
      const res = await api.createManifest(activeCaseId);
      setMsg(`Generated canonical manifest ${res.manifest_id} (SHA-256: ${res.manifest_sha256.slice(0, 20)}...).`);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleSimulate = async (evidenceId, mode) => {
    setBusy(true);
    setError('');
    try {
      const res = await api.simulateIntegrityTamper(activeCaseId, evidenceId, mode);
      setMsg(`Lab simulation '${mode}' applied & re-verified: Modified=${res.summary.Modified}, Missing=${res.summary.Missing}.`);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const sum = data?.summary || { Verified: 0, Modified: 0, Missing: 0, Unverified: 0 };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Evidence Integrity Verification (SHA-256)</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Verify vaulted evidence files against ingestion baselines and manifest snapshots.
          </p>
        </div>
        <div className="flex gap-2">
          <button onClick={handleManifest} disabled={busy} className="cyber-btn-secondary">
            <FileCheck2 className="w-4 h-4 text-cyan-400" />
            Snapshot Manifest
          </button>
          <button onClick={handleVerify} disabled={busy} className="cyber-btn-primary">
            <ShieldCheck className="w-4 h-4" />
            Re-Verify Hashes Now
          </button>
        </div>
      </div>

      {data?.caveat && <CaveatBanner title="Forensic Integrity Caveat" text={data.caveat} />}
      {msg && <div className="p-3 rounded-lg bg-cyan-950/40 border border-cyan-700/50 text-cyan-100 text-xs">{msg}</div>}
      {error && <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-700/60 text-rose-200 text-xs">{error}</div>}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {['Verified', 'Modified', 'Missing', 'Unverified'].map((st) => (
          <div key={st} className="forensic-card p-4 flex items-center justify-between">
            <div>
              <div className="text-xs text-slate-400">{st}</div>
              <div className="text-2xl font-bold font-mono text-white mt-1">{sum[st] ?? 0}</div>
            </div>
            <StatusBadge value={st} />
          </div>
        ))}
      </div>

      <div className="forensic-card overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold text-slate-200">Vaulted Evidence Manifest Status</div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-900/70 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-3">Evidence ID</th>
                <th className="py-2.5 px-3">Filename</th>
                <th className="py-2.5 px-3">Provider</th>
                <th className="py-2.5 px-3">Initial SHA-256</th>
                <th className="py-2.5 px-3">Latest SHA-256</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3 text-right">Lab Tamper Test</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {(data?.evidence_files || []).map((ev) => (
                <tr key={ev.evidence_id} className="hover:bg-slate-800/25">
                  <td className="py-2.5 px-3 font-mono text-cyan-300">{ev.evidence_id}</td>
                  <td className="py-2.5 px-3 text-slate-200">{ev.original_filename}</td>
                  <td className="py-2.5 px-3"><ProviderPill provider={ev.provider} /></td>
                  <td className="py-2.5 px-3 font-mono text-slate-400">{ev.sha256_initial.slice(0, 18)}...</td>
                  <td className="py-2.5 px-3 font-mono text-slate-400">{ev.sha256_latest ? `${ev.sha256_latest.slice(0, 18)}...` : '—'}</td>
                  <td className="py-2.5 px-3"><StatusBadge value={ev.integrity_status} /></td>
                  <td className="py-2.5 px-3 text-right space-x-2 whitespace-nowrap">
                    <button
                      onClick={() => handleSimulate(ev.evidence_id, 'append_byte')}
                      disabled={busy}
                      className="px-2 py-1 rounded bg-amber-950/40 hover:bg-amber-900/50 border border-amber-700/40 text-amber-300 text-[11px]"
                      title="Simulate post-ingestion file modification"
                    >
                      <Wrench className="w-3 h-3 inline mr-1" />Modify Vault Copy
                    </button>
                    <button
                      onClick={() => handleSimulate(ev.evidence_id, 'delete_vault_copy')}
                      disabled={busy}
                      className="px-2 py-1 rounded bg-rose-950/40 hover:bg-rose-900/50 border border-rose-700/40 text-rose-300 text-[11px]"
                      title="Simulate missing vaulted evidence file"
                    >
                      <FileWarning className="w-3 h-3 inline mr-1" />Remove Vault Copy
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {data?.manifests?.length > 0 && (
        <div className="forensic-card p-4">
          <h3 className="text-sm font-semibold text-slate-200 mb-2">Manifest History ({data.manifests.length})</h3>
          <div className="space-y-2 text-xs">
            {data.manifests.map((m) => (
              <div key={m.manifest_id} className="flex flex-wrap items-center justify-between bg-slate-900/60 border border-slate-800 rounded-lg px-3 py-2">
                <span className="font-mono text-cyan-300">{m.manifest_id} (v{m.version})</span>
                <span className="font-mono text-slate-400">SHA-256: {m.manifest_sha256.slice(0, 28)}...</span>
                <span className="text-slate-500">{m.created_at.slice(0, 19).replace('T', ' ')} UTC</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
