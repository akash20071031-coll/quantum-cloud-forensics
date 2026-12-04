import React, { useEffect, useState } from 'react';
import { Save, Server } from 'lucide-react';
import { api } from '../api';

export default function SettingsPage() {
  const [settings, setSettings] = useState(null);
  const [sysInfo, setSysInfo] = useState(null);
  const [msg, setMsg] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    Promise.all([api.getSettings(), api.getSystemInfo()]).then(([s, info]) => {
      setSettings(s);
      setSysInfo(info);
    });
  }, []);

  const handleSave = async (e) => {
    e.preventDefault();
    setMsg('');
    setError('');
    try {
      const updated = await api.updateSettings({
        timestamp_proximity_seconds: Number(settings.timestamp_proximity_seconds),
        near_timestamp_seconds: Number(settings.near_timestamp_seconds),
        size_tolerance_bytes: Number(settings.size_tolerance_bytes),
        min_correlation_score: Number(settings.min_correlation_score),
        tamper_timestamp_conflict_seconds: Number(settings.tamper_timestamp_conflict_seconds),
        default_pqc_algorithm: settings.default_pqc_algorithm,
      });
      setSettings(updated);
      setMsg('Forensic correlation and detection thresholds updated in SQLite.');
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-white">Settings &amp; System Architecture</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Configure correlation/tamper thresholds and inspect offline runtime, cryptographic backends, and provider parser limitations.
        </p>
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-700/60 text-emerald-200 text-xs">{msg}</div>}
      {error && <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-700/60 text-rose-200 text-xs">{error}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {settings && (
          <form onSubmit={handleSave} className="forensic-card p-5 space-y-4">
            <h2 className="text-sm font-semibold text-cyan-300">Correlation &amp; Tamper Thresholds</h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Timestamp Proximity Window (sec)</label>
                <input
                  type="number"
                  className="cyber-input"
                  value={settings.timestamp_proximity_seconds}
                  onChange={(e) => setSettings({ ...settings, timestamp_proximity_seconds: e.target.value })}
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Secondary Proximity Window (sec)</label>
                <input
                  type="number"
                  className="cyber-input"
                  value={settings.near_timestamp_seconds}
                  onChange={(e) => setSettings({ ...settings, near_timestamp_seconds: e.target.value })}
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">File Size Tolerance (bytes)</label>
                <input
                  type="number"
                  className="cyber-input"
                  value={settings.size_tolerance_bytes}
                  onChange={(e) => setSettings({ ...settings, size_tolerance_bytes: e.target.value })}
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Min Correlation Score (0–100)</label>
                <input
                  type="number"
                  step="0.5"
                  className="cyber-input"
                  value={settings.min_correlation_score}
                  onChange={(e) => setSettings({ ...settings, min_correlation_score: e.target.value })}
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Timestamp Conflict Threshold (sec)</label>
                <input
                  type="number"
                  className="cyber-input"
                  value={settings.tamper_timestamp_conflict_seconds}
                  onChange={(e) => setSettings({ ...settings, tamper_timestamp_conflict_seconds: e.target.value })}
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Default PQC Algorithm</label>
                <select
                  className="cyber-input"
                  value={settings.default_pqc_algorithm}
                  onChange={(e) => setSettings({ ...settings, default_pqc_algorithm: e.target.value })}
                >
                  <option value="ML-DSA-44">ML-DSA-44</option>
                  <option value="ML-DSA-65">ML-DSA-65</option>
                  <option value="ML-DSA-87">ML-DSA-87</option>
                </select>
              </div>
            </div>
            <button type="submit" className="cyber-btn-primary">
              <Save className="w-4 h-4" /> Save Thresholds
            </button>
          </form>
        )}

        {sysInfo && (
          <div className="forensic-card p-5 space-y-3 text-xs">
            <h2 className="text-sm font-semibold text-cyan-300 flex items-center gap-2">
              <Server className="w-4 h-4" /> Offline Runtime &amp; Cryptographic Stack
            </h2>
            <div className="grid grid-cols-2 gap-2 bg-[#080f1e] p-3 rounded-lg border border-slate-800">
              <div><span className="text-slate-500">Python:</span> <span className="font-mono text-white">{sysInfo.python_version}</span></div>
              <div><span className="text-slate-500">FastAPI:</span> <span className="font-mono text-white">{sysInfo.fastapi_version}</span></div>
              <div><span className="text-slate-500">Pandas:</span> <span className="font-mono text-white">{sysInfo.pandas_version}</span></div>
              <div><span className="text-slate-500">ReportLab:</span> <span className="font-mono text-white">{sysInfo.reportlab_version}</span></div>
              <div className="col-span-2"><span className="text-slate-500">PQC Engine:</span> <span className="font-mono text-cyan-300">{sysInfo.pqc_backend}</span></div>
              <div className="col-span-2"><span className="text-slate-500">Platform:</span> <span className="font-mono text-slate-300">{sysInfo.platform}</span></div>
            </div>

            <h3 className="font-semibold text-slate-200 pt-1">Documented Cloud Client Format Limitations</h3>
            <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
              {Object.entries(sysInfo.provider_limitations || {}).map(([prov, lim]) => (
                <div key={prov} className="bg-slate-900/60 border border-slate-800 rounded p-2.5">
                  <div className="font-mono text-cyan-300 text-[11px] uppercase">{prov}</div>
                  <div className="text-slate-400 text-[11px] mt-0.5">{lim}</div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
