import React, { useEffect, useState } from 'react';
import { Clock } from 'lucide-react';
import { api } from '../api';
import { EmptyCasePrompt, ProviderPill, StatusBadge } from '../components/UiPrimitives';

export default function TimelinePage({ activeCaseId }) {
  const [events, setEvents] = useState([]);
  const [provider, setProvider] = useState('all');
  const [eventType, setEventType] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [startTime, setStartTime] = useState('');
  const [endTime, setEndTime] = useState('');

  const load = async () => {
    if (!activeCaseId) return;
    setEvents(
      await api.getTimeline(activeCaseId, {
        provider,
        event_type: eventType,
        severity,
        start_time: startTime || undefined,
        end_time: endTime || undefined,
      })
    );
  };

  useEffect(() => {
    load();
  }, [activeCaseId, provider, eventType, severity]);

  if (!activeCaseId) return <EmptyCasePrompt />;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Chronological Forensic Timeline</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Unified multi-provider event sequence displaying timestamp provenance and uncertainty levels.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select className="cyber-input w-36 text-xs" value={provider} onChange={(e) => setProvider(e.target.value)}>
            <option value="all">All Providers</option>
            <option value="google_drive">Google Drive</option>
            <option value="dropbox">Dropbox</option>
            <option value="onedrive">OneDrive</option>
            <option value="icloud">iCloud Drive</option>
          </select>
          <select className="cyber-input w-40 text-xs" value={eventType} onChange={(e) => setEventType(e.target.value)}>
            <option value="all">All Events</option>
            <option value="upload">upload</option>
            <option value="download">download</option>
            <option value="modification">modification</option>
            <option value="synchronization">synchronization</option>
            <option value="deletion_indicator">deletion_indicator</option>
            <option value="file_movement">file_movement</option>
            <option value="metadata_change">metadata_change</option>
            <option value="timestamp_conflict">timestamp_conflict</option>
            <option value="unknown_event">unknown_event</option>
          </select>
          <select className="cyber-input w-32 text-xs" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="all">All Severities</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Info">Info</option>
          </select>
          <input
            className="cyber-input w-40 text-xs font-mono"
            placeholder="Start ISO (optional)"
            value={startTime}
            onChange={(e) => setStartTime(e.target.value)}
          />
          <input
            className="cyber-input w-40 text-xs font-mono"
            placeholder="End ISO (optional)"
            value={endTime}
            onChange={(e) => setEndTime(e.target.value)}
          />
          <button onClick={load} className="cyber-btn-secondary text-xs">Filter</button>
        </div>
      </div>

      <div className="forensic-card p-5">
        {events.length > 0 ? (
          <div className="relative pl-6 border-l border-slate-700 space-y-4 max-h-[580px] overflow-y-auto pr-2">
            {events.map((ev) => (
              <div key={ev.event_id} className="relative bg-[#080f1e] border border-slate-800/80 rounded-xl p-3.5">
                <span
                  className={`absolute -left-[31px] top-4 w-3 h-3 rounded-full border-2 border-[#060b16] ${
                    ev.severity === 'High' ? 'bg-rose-500' : ev.severity === 'Medium' ? 'bg-amber-400' : 'bg-cyan-400'
                  }`}
                />
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1 font-mono text-xs text-cyan-300">
                      <Clock className="w-3.5 h-3.5" />
                      {ev.event_timestamp || 'MISSING TIMESTAMP'}
                    </span>
                    <ProviderPill provider={ev.provider} />
                    <StatusBadge value={ev.event_type} />
                    <StatusBadge value={ev.severity} />
                  </div>
                  <span className="text-[11px] font-mono text-slate-400">
                    Source: {ev.timestamp_source} | Uncertainty: <span className="text-amber-300">{ev.timestamp_uncertainty}</span>
                  </span>
                </div>
                <div className="text-sm text-slate-200 font-medium mt-2">{ev.description}</div>
                <div className="text-[11px] text-slate-500 font-mono mt-1">
                  Path: {ev.file_path} {ev.metadata?.file_hash ? `| Hash: ${ev.metadata.file_hash.slice(0, 20)}...` : ''}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-xs text-slate-500 text-center py-8">No timeline events match the selected filters.</p>
        )}
      </div>
    </div>
  );
}
