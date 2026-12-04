import React, { useEffect, useState } from 'react';
import { Search } from 'lucide-react';
import { api } from '../api';
import { EmptyCasePrompt, ProviderPill, StatusBadge } from '../components/UiPrimitives';

export default function ArtifactsPage({ activeCaseId }) {
  const [artifacts, setArtifacts] = useState([]);
  const [selected, setSelected] = useState(null);
  const [provider, setProvider] = useState('all');
  const [eventType, setEventType] = useState('all');
  const [search, setSearch] = useState('');

  const load = async () => {
    if (!activeCaseId) return;
    const rows = await api.getArtifacts(activeCaseId, { provider, event_type: eventType, search });
    setArtifacts(rows);
    if (rows.length > 0 && !selected) setSelected(rows[0]);
  };

  useEffect(() => {
    setSelected(null);
    load();
  }, [activeCaseId, provider, eventType]);

  if (!activeCaseId) return <EmptyCasePrompt />;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Normalized Artifact Explorer</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Common forensic schema preserving original provider metadata and every normalization transformation.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
            <input
              className="cyber-input pl-8 w-56 text-xs"
              placeholder="Search filename, path, hash..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && load()}
            />
          </div>
          <select className="cyber-input w-36 text-xs" value={provider} onChange={(e) => setProvider(e.target.value)}>
            <option value="all">All Providers</option>
            <option value="google_drive">Google Drive</option>
            <option value="dropbox">Dropbox</option>
            <option value="onedrive">OneDrive</option>
            <option value="icloud">iCloud Drive</option>
            <option value="generic">Generic</option>
          </select>
          <select className="cyber-input w-40 text-xs" value={eventType} onChange={(e) => setEventType(e.target.value)}>
            <option value="all">All Event Types</option>
            <option value="upload">upload</option>
            <option value="download">download</option>
            <option value="modification">modification</option>
            <option value="synchronization">synchronization</option>
            <option value="deletion_indicator">deletion_indicator</option>
            <option value="metadata_change">metadata_change</option>
            <option value="file_movement">file_movement</option>
            <option value="unknown_event">unknown_event</option>
          </select>
          <button onClick={load} className="cyber-btn-secondary text-xs">Apply</button>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="forensic-card xl:col-span-2 overflow-hidden">
          <div className="overflow-x-auto max-h-[540px]">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-900/80 text-slate-400 border-b border-slate-800 sticky top-0">
                <tr>
                  <th className="py-2.5 px-3">Artifact</th>
                  <th className="py-2.5 px-3">Provider</th>
                  <th className="py-2.5 px-3">Event Type</th>
                  <th className="py-2.5 px-3">File Name</th>
                  <th className="py-2.5 px-3">Timestamp (UTC)</th>
                  <th className="py-2.5 px-3">Size</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {artifacts.map((a) => (
                  <tr
                    key={a.artifact_id}
                    onClick={() => setSelected(a)}
                    className={`cursor-pointer ${selected?.artifact_id === a.artifact_id ? 'bg-cyan-950/30' : 'hover:bg-slate-800/30'}`}
                  >
                    <td className="py-2.5 px-3 font-mono text-cyan-300">{a.artifact_id}</td>
                    <td className="py-2.5 px-3"><ProviderPill provider={a.provider} /></td>
                    <td className="py-2.5 px-3"><StatusBadge value={a.event_type} /></td>
                    <td className="py-2.5 px-3 text-slate-200 font-medium">{a.file_name}</td>
                    <td className="py-2.5 px-3 font-mono text-slate-400">{a.event_timestamp ? a.event_timestamp.slice(0, 19).replace('T', ' ') : 'Missing'}</td>
                    <td className="py-2.5 px-3 font-mono text-slate-300">{a.file_size ?? '—'}</td>
                  </tr>
                ))}
                {artifacts.length === 0 && (
                  <tr><td colSpan={6} className="py-8 text-center text-slate-500">No normalized artifacts match the current filter.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="forensic-card p-4 space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Artifact Provenance &amp; Transformations</h2>
          {selected ? (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2 bg-slate-900/60 p-3 rounded-lg border border-slate-800">
                <div><span className="text-slate-500">Path:</span> <span className="text-slate-200 break-all">{selected.file_path}</span></div>
                <div><span className="text-slate-500">Device:</span> <span className="font-mono text-slate-200">{selected.device_id || 'N/A'}</span></div>
                <div><span className="text-slate-500">Account:</span> <span className="text-slate-200 break-all">{selected.account_id || 'N/A'}</span></div>
                <div><span className="text-slate-500">TS Source:</span> <span className="text-cyan-300">{selected.timestamp_source}</span></div>
                <div className="col-span-2"><span className="text-slate-500">Uncertainty:</span> <span className="text-amber-300">{selected.timestamp_uncertainty}</span></div>
                <div className="col-span-2"><span className="text-slate-500">File Hash:</span> <span className="font-mono break-all text-slate-300">{selected.file_hash || 'Not recorded'}</span></div>
              </div>
              <div>
                <div className="font-semibold text-slate-300 mb-1">Normalization Transformations</div>
                {selected.transformations?.length ? (
                  <ul className="list-disc pl-4 space-y-1 text-slate-400">
                    {selected.transformations.map((t, i) => <li key={i}>{t}</li>)}
                  </ul>
                ) : (
                  <p className="text-slate-500">Direct field mapping without structural transformation.</p>
                )}
              </div>
              <div>
                <div className="font-semibold text-slate-300 mb-1">Preserved Original Metadata</div>
                <pre className="bg-[#060b16] border border-slate-800 rounded-lg p-2.5 text-[11px] font-mono text-cyan-100/80 overflow-auto max-h-52">
                  {JSON.stringify(selected.original_metadata, null, 2)}
                </pre>
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Click any artifact row to inspect raw metadata and transformations.</p>
          )}
        </div>
      </div>
    </div>
  );
}
