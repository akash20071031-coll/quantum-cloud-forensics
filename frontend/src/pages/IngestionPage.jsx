import React, { useEffect, useState } from 'react';
import { Archive, Cpu, Eye, FileUp, FolderInput, RefreshCw } from 'lucide-react';
import { api } from '../api';
import { EmptyCasePrompt, ProviderPill, StatusBadge } from '../components/UiPrimitives';

export default function IngestionPage({ activeCaseId, onRefreshCases, onNavigate }) {
  const [provider, setProvider] = useState('auto');
  const [folderPath, setFolderPath] = useState('');
  const [evidence, setEvidence] = useState([]);
  const [previewItem, setPreviewItem] = useState(null);
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');
  const [error, setError] = useState('');

  const loadEvidence = async () => {
    if (!activeCaseId) return;
    try {
      const list = await api.listEvidence(activeCaseId);
      setEvidence(list);
      if (list.length > 0 && !previewItem) setPreviewItem(list[0]);
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    setPreviewItem(null);
    loadEvidence();
  }, [activeCaseId]);

  if (!activeCaseId) return <EmptyCasePrompt />;

  const handleFiles = async (e) => {
    const files = Array.from(e.target.files || []);
    if (!files.length) return;
    setBusy(true);
    setError('');
    try {
      const res = await api.ingestFiles(activeCaseId, files, provider);
      setStatusMsg(`Ingested ${res.ingested_count} file(s), extracted ${res.artifacts_extracted} artifact(s). Manifest ${res.manifest_id} updated.`);
      await loadEvidence();
      await onRefreshCases();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
      e.target.value = '';
    }
  };

  const handleZip = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    setError('');
    try {
      const res = await api.ingestZip(activeCaseId, file, provider);
      setStatusMsg(`Extracted & ingested ${res.ingested_count} file(s) from ZIP (${res.artifacts_extracted} artifacts).`);
      await loadEvidence();
      await onRefreshCases();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
      e.target.value = '';
    }
  };

  const handleFolder = async (e) => {
    e.preventDefault();
    if (!folderPath.trim()) return;
    setBusy(true);
    setError('');
    try {
      const res = await api.ingestFolder(activeCaseId, folderPath.trim(), provider);
      setStatusMsg(`Imported ${res.ingested_count} file(s) from local folder (${res.artifacts_extracted} artifacts).`);
      await loadEvidence();
      await onRefreshCases();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRunAnalysis = async () => {
    setBusy(true);
    setError('');
    try {
      const res = await api.analyzeCase(activeCaseId);
      setStatusMsg(
        `Analysis complete: ${res.artifacts_evaluated} artifacts -> ${res.correlations_created} correlations, ` +
          `${res.timeline_events} timeline events, ${res.tamper_findings} tamper indicators.`
      );
      await onRefreshCases();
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
          <h1 className="text-xl font-semibold text-white">Evidence Ingestion &amp; Vaulting</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Import Google Drive, Dropbox, OneDrive, iCloud, or generic forensic evidence. Originals are SHA-256 hashed and preserved read-only.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={handleRunAnalysis} disabled={busy || evidence.length === 0} className="cyber-btn-primary">
            <Cpu className="w-4 h-4" />
            Run Full Forensic Analysis
          </button>
          <button onClick={loadEvidence} className="cyber-btn-secondary">
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {statusMsg && <div className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-700/60 text-emerald-200 text-xs">{statusMsg}</div>}
      {error && <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-700/60 text-rose-200 text-xs">{error}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="forensic-card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-cyan-300 flex items-center gap-2">
              <FileUp className="w-4 h-4" /> Upload Evidence Files
            </h2>
            <select className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs" value={provider} onChange={(e) => setProvider(e.target.value)}>
              <option value="auto">Auto-detect provider</option>
              <option value="google_drive">Google Drive</option>
              <option value="dropbox">Dropbox</option>
              <option value="onedrive">OneDrive</option>
              <option value="icloud">iCloud Drive</option>
              <option value="generic">Generic</option>
            </select>
          </div>
          <p className="text-xs text-slate-400">JSON, CSV, TXT, LOG, SQLite (.db/.sqlite/.dbx), or arbitrary binary files (preserved via metadata fallback).</p>
          <label className="cyber-btn-secondary w-full justify-center cursor-pointer">
            <span>Select Files...</span>
            <input type="file" multiple className="hidden" onChange={handleFiles} disabled={busy} />
          </label>
        </div>

        <div className="forensic-card p-5 space-y-3">
          <h2 className="text-sm font-semibold text-cyan-300 flex items-center gap-2">
            <Archive className="w-4 h-4" /> Upload Evidence ZIP Archive
          </h2>
          <p className="text-xs text-slate-400">Safely extracts nested provider folders with zip-slip traversal protection and computes individual SHA-256 hashes.</p>
          <label className="cyber-btn-secondary w-full justify-center cursor-pointer">
            <span>Select .ZIP Archive...</span>
            <input type="file" accept=".zip" className="hidden" onChange={handleZip} disabled={busy} />
          </label>
        </div>

        <form onSubmit={handleFolder} className="forensic-card p-5 space-y-3">
          <h2 className="text-sm font-semibold text-cyan-300 flex items-center gap-2">
            <FolderInput className="w-4 h-4" /> Import Local Evidence Folder
          </h2>
          <input
            className="cyber-input text-xs font-mono"
            placeholder="C:\Evidence\Case_01"
            value={folderPath}
            onChange={(e) => setFolderPath(e.target.value)}
          />
          <button type="submit" disabled={busy || !folderPath.trim()} className="cyber-btn-secondary w-full justify-center">
            Import Folder Path
          </button>
        </form>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-5 gap-5">
        <div className="forensic-card xl:col-span-3 overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-200">Ingested Evidence Files ({evidence.length})</span>
            <button onClick={() => onNavigate('artifacts')} className="text-xs text-cyan-400 hover:underline">
              Open Artifact Explorer &rarr;
            </button>
          </div>
          <div className="overflow-x-auto max-h-[420px]">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-900/70 text-slate-400 border-b border-slate-800 sticky top-0">
                <tr>
                  <th className="py-2.5 px-3">File</th>
                  <th className="py-2.5 px-3">Provider</th>
                  <th className="py-2.5 px-3">Type</th>
                  <th className="py-2.5 px-3">Size</th>
                  <th className="py-2.5 px-3">Extraction</th>
                  <th className="py-2.5 px-3">Preview</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {evidence.map((ev) => (
                  <tr key={ev.evidence_id} className={previewItem?.evidence_id === ev.evidence_id ? 'bg-cyan-950/25' : 'hover:bg-slate-800/30'}>
                    <td className="py-2.5 px-3">
                      <div className="font-medium text-slate-200">{ev.original_filename}</div>
                      <div className="text-[11px] font-mono text-slate-500">{ev.sha256_initial.slice(0, 18)}...</div>
                    </td>
                    <td className="py-2.5 px-3"><ProviderPill provider={ev.provider} /></td>
                    <td className="py-2.5 px-3 font-mono text-slate-400">{ev.source_type}</td>
                    <td className="py-2.5 px-3 font-mono">{ev.file_size} B</td>
                    <td className="py-2.5 px-3"><StatusBadge value={ev.extraction_status} /></td>
                    <td className="py-2.5 px-3">
                      <button onClick={() => setPreviewItem(ev)} className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1">
                        <Eye className="w-3.5 h-3.5" /> Inspect
                      </button>
                    </td>
                  </tr>
                ))}
                {evidence.length === 0 && (
                  <tr><td colSpan={6} className="py-8 text-center text-slate-500">No evidence ingested for this case yet.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="forensic-card xl:col-span-2 p-4 space-y-3">
          <h3 className="text-sm font-semibold text-slate-200">Evidence Preview &amp; Parser Notes</h3>
          {previewItem ? (
            <>
              <div className="text-xs space-y-1 text-slate-300">
                <div><span className="text-slate-500">ID:</span> <span className="font-mono text-cyan-300">{previewItem.evidence_id}</span></div>
                <div><span className="text-slate-500">SHA-256:</span> <span className="font-mono break-all text-[11px]">{previewItem.sha256_initial}</span></div>
                <div><span className="text-slate-500">Extraction Notes:</span> {previewItem.extraction_notes}</div>
                {previewItem.metadata?.provider_limitation && (
                  <div className="p-2 rounded bg-slate-900 border border-slate-800 text-[11px] text-slate-400 mt-2">
                    <strong className="text-slate-300">Format Limitation:</strong> {previewItem.metadata.provider_limitation}
                  </div>
                )}
              </div>
              <pre className="bg-[#060b16] border border-slate-800 rounded-lg p-3 text-[11px] font-mono text-cyan-100/90 overflow-auto max-h-64 whitespace-pre-wrap">
                {previewItem.preview_text || '[No preview text]'}
              </pre>
            </>
          ) : (
            <p className="text-xs text-slate-500">Select an ingested file to inspect its preview and format caveats.</p>
          )}
        </div>
      </div>
    </div>
  );
}
