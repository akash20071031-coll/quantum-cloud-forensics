import React, { useState } from 'react';
import { Beaker, Check, FolderPlus, Play, Trash2 } from 'lucide-react';
import { api } from '../api';
import { StatusBadge } from '../components/UiPrimitives';

export default function CasesPage({ cases, activeCaseId, onSelectCase, onRefreshCases, onNavigate }) {
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [investigator, setInvestigator] = useState('Lead Forensic Examiner');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');
  const [error, setError] = useState('');

  const handleCreate = async (e) => {
    e.preventDefault();
    if (!title.trim()) return;
    setBusy(true);
    setError('');
    setMsg('');
    try {
      const created = await api.createCase({ title: title.trim(), description: description.trim(), investigator });
      setTitle('');
      setDescription('');
      onSelectCase(created.case_id);
      await onRefreshCases();
      setMsg(`Created case ${created.case_id}.`);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleQuickDemo = async (variant) => {
    setBusy(true);
    setError('');
    setMsg('');
    try {
      const label = variant === 'tampered_scenario' ? 'Cross-Provider Tampered Investigation [SYNTHETIC]' : 'Clean Multi-Provider Baseline [SYNTHETIC]';
      const created = await api.createCase({
        title: label,
        description: `Automated synthetic demonstration (${variant}) across Google Drive, Dropbox, OneDrive, and iCloud.`,
        investigator,
      });
      const res = await api.ingestSample(created.case_id, variant);
      onSelectCase(created.case_id);
      await onRefreshCases();
      setMsg(
        `Loaded ${variant} into ${created.case_id}: ${res.ingestion.ingested_count} files, ` +
          `${res.ingestion.artifacts_extracted} artifacts, ${res.correlation_count} correlations, ${res.finding_count} findings.`
      );
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (cid) => {
    setBusy(true);
    setError('');
    try {
      await api.deleteCase(cid);
      if (activeCaseId === cid) onSelectCase('');
      await onRefreshCases();
      setMsg(`Deleted case ${cid}.`);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Investigation Cases</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Create isolated forensic cases, manage case lifecycle, or spin up reproducible synthetic investigations.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button onClick={() => handleQuickDemo('clean_baseline')} disabled={busy} className="cyber-btn-secondary">
            <Beaker className="w-4 h-4 text-emerald-400" />
            New Clean Baseline Demo
          </button>
          <button onClick={() => handleQuickDemo('tampered_scenario')} disabled={busy} className="cyber-btn-primary">
            <Play className="w-4 h-4" />
            New Tampered Investigation Demo
          </button>
        </div>
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-700/60 text-emerald-200 text-xs">{msg}</div>}
      {error && <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-700/60 text-rose-200 text-xs">{error}</div>}

      <form onSubmit={handleCreate} className="forensic-card p-5 grid grid-cols-1 md:grid-cols-4 gap-4 items-end">
        <div className="md:col-span-1">
          <label className="block text-xs text-slate-400 mb-1">Case Title *</label>
          <input
            className="cyber-input"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="e.g. Insider Exfiltration Case 04"
            required
          />
        </div>
        <div className="md:col-span-1">
          <label className="block text-xs text-slate-400 mb-1">Lead Investigator</label>
          <input className="cyber-input" value={investigator} onChange={(e) => setInvestigator(e.target.value)} />
        </div>
        <div className="md:col-span-1">
          <label className="block text-xs text-slate-400 mb-1">Description</label>
          <input
            className="cyber-input"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Scope & acquired devices"
          />
        </div>
        <div>
          <button type="submit" disabled={busy || !title.trim()} className="cyber-btn-primary w-full justify-center">
            <FolderPlus className="w-4 h-4" />
            Create Case
          </button>
        </div>
      </form>

      <div className="forensic-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-900/70 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-3 px-4">Case ID</th>
                <th className="py-3 px-4">Title</th>
                <th className="py-3 px-4">Investigator</th>
                <th className="py-3 px-4">Evidence</th>
                <th className="py-3 px-4">Artifacts</th>
                <th className="py-3 px-4">Findings</th>
                <th className="py-3 px-4">PQC Status</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {cases.map((c) => {
                const isSelected = c.case_id === activeCaseId;
                return (
                  <tr key={c.case_id} className={isSelected ? 'bg-cyan-950/20' : 'hover:bg-slate-800/25'}>
                    <td className="py-3 px-4 font-mono text-cyan-300 font-medium">{c.case_id}</td>
                    <td className="py-3 px-4">
                      <div className="text-slate-100 font-medium">{c.title}</div>
                      {c.description && <div className="text-slate-500 text-[11px] truncate max-w-xs">{c.description}</div>}
                    </td>
                    <td className="py-3 px-4 text-slate-300">{c.investigator}</td>
                    <td className="py-3 px-4 font-mono">{c.evidence_count}</td>
                    <td className="py-3 px-4 font-mono">{c.artifact_count}</td>
                    <td className="py-3 px-4 font-mono text-amber-300">{c.finding_count}</td>
                    <td className="py-3 px-4"><StatusBadge value={c.pqc_status} /></td>
                    <td className="py-3 px-4 text-right space-x-2 whitespace-nowrap">
                      <button
                        onClick={() => {
                          onSelectCase(c.case_id);
                          onNavigate('ingestion');
                        }}
                        className={`px-2.5 py-1 rounded text-xs font-medium border transition ${
                          isSelected
                            ? 'bg-cyan-600/20 border-cyan-500/50 text-cyan-200'
                            : 'bg-slate-800 border-slate-700 text-slate-300 hover:text-white'
                        }`}
                      >
                        <Check className="w-3 h-3 inline mr-1" />
                        {isSelected ? 'Active' : 'Select'}
                      </button>
                      <button
                        onClick={() => handleDelete(c.case_id)}
                        disabled={busy}
                        className="p-1.5 rounded bg-rose-950/40 hover:bg-rose-900/60 border border-rose-800/50 text-rose-300"
                        title="Delete Case"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                );
              })}
              {cases.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500">
                    No investigation cases created yet. Create one above or launch a synthetic demo.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
