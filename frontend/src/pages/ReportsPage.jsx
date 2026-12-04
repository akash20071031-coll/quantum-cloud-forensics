import React, { useEffect, useState } from 'react';
import { Download, FileText } from 'lucide-react';
import { api } from '../api';
import { EmptyCasePrompt } from '../components/UiPrimitives';

export default function ReportsPage({ activeCaseId }) {
  const [investigatorName, setInvestigatorName] = useState('Lead Forensic Examiner');
  const [organization, setOrganization] = useState('Digital Forensics Research Lab');
  const [notes, setNotes] = useState('');
  const [reports, setReports] = useState([]);
  const [previewHtml, setPreviewHtml] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const load = async () => {
    if (!activeCaseId) return;
    setReports(await api.listReports(activeCaseId));
  };

  useEffect(() => {
    setPreviewHtml('');
    load();
  }, [activeCaseId]);

  if (!activeCaseId) return <EmptyCasePrompt />;

  const handleGenerate = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const res = await api.generateReport(activeCaseId, {
        investigator_name: investigatorName,
        organization,
        notes,
      });
      setPreviewHtml(res.html_preview || '');
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-white">Forensic Report Generator (HTML &amp; PDF)</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Compile live case evidence, integrity manifests, correlations, timeline, tamper indicators, ML-DSA status, and caveats into downloadable dossiers.
        </p>
      </div>

      {error && <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-700/60 text-rose-200 text-xs">{error}</div>}

      <form onSubmit={handleGenerate} className="forensic-card p-5 grid grid-cols-1 md:grid-cols-4 gap-4 items-end">
        <div>
          <label className="block text-xs text-slate-400 mb-1">Investigator Name</label>
          <input className="cyber-input" value={investigatorName} onChange={(e) => setInvestigatorName(e.target.value)} required />
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">Organization / Lab</label>
          <input className="cyber-input" value={organization} onChange={(e) => setOrganization(e.target.value)} required />
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">Investigator Notes</label>
          <input className="cyber-input" value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Acquisition context & caveats" />
        </div>
        <div>
          <button type="submit" disabled={busy} className="cyber-btn-primary w-full justify-center">
            <FileText className="w-4 h-4" />
            {busy ? 'Generating...' : 'Generate HTML & PDF Report'}
          </button>
        </div>
      </form>

      <div className="forensic-card overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold text-white">Generated Case Reports ({reports.length})</div>
        <div className="divide-y divide-slate-800/60">
          {reports.map((r) => (
            <div key={r.report_id} className="px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div>
                <span className="font-mono text-cyan-300 font-semibold">{r.report_id}</span>
                <span className="text-slate-400 ml-3">{r.investigator_name} — {r.organization}</span>
                <span className="text-slate-500 ml-3">{r.created_at.slice(0, 19).replace('T', ' ')} UTC</span>
              </div>
              <div className="flex gap-2">
                <a href={`/api/reports/${r.report_id}/download/html`} className="cyber-btn-secondary text-xs">
                  <Download className="w-3.5 h-3.5 text-cyan-400" /> Download HTML
                </a>
                <a href={`/api/reports/${r.report_id}/download/pdf`} className="cyber-btn-secondary text-xs">
                  <Download className="w-3.5 h-3.5 text-rose-400" /> Download PDF
                </a>
              </div>
            </div>
          ))}
          {reports.length === 0 && <div className="p-6 text-center text-xs text-slate-500">No reports generated for this case yet.</div>}
        </div>
      </div>

      {previewHtml && (
        <div className="forensic-card p-4 space-y-2">
          <div className="text-xs font-semibold text-cyan-300">Live HTML Report Preview</div>
          <iframe
            title="Forensic Report Preview"
            srcDoc={previewHtml}
            className="w-full h-[520px] rounded-lg border border-slate-800 bg-[#0b1220]"
          />
        </div>
      )}
    </div>
  );
}
