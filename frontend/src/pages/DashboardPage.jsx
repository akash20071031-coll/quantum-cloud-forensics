import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  FileSearch,
  FolderKanban,
  GitCompareArrows,
  RefreshCw,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../api';
import { StatusBadge } from '../components/UiPrimitives';

const PROV_COLORS = ['#06b6d4', '#3b82f6', '#8b5cf6', '#10b981', '#64748b'];
const SEV_COLORS = { Critical: '#ef4444', High: '#f97316', Medium: '#f59e0b', Low: '#38bdf8' };

export default function DashboardPage({ activeCaseId, onNavigate }) {
  const [data, setData] = useState(null);
  const [scope, setScope] = useState('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.dashboard(scope === 'case' && activeCaseId ? activeCaseId : null);
      setData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [scope, activeCaseId]);

  const m = data?.metrics || {};
  const cards = [
    { label: 'Total Cases', value: m.total_cases ?? 0, icon: FolderKanban, accent: 'text-cyan-400' },
    { label: 'Evidence Files', value: m.total_evidence_files ?? 0, icon: Database, accent: 'text-blue-400' },
    { label: 'Verified Evidence', value: m.verified_evidence ?? 0, icon: CheckCircle2, accent: 'text-emerald-400' },
    { label: 'Integrity Failures', value: m.integrity_failures ?? 0, icon: AlertTriangle, accent: 'text-rose-400' },
    { label: 'Correlated Links', value: m.correlated_artifacts ?? 0, icon: GitCompareArrows, accent: 'text-indigo-400' },
    { label: 'Tamper Indicators', value: m.investigation_findings ?? 0, icon: FileSearch, accent: 'text-amber-400' },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Forensic Operations Dashboard</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Live SQLite metrics across ingested cloud client artifacts, integrity checks, and tamper rules.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-lg bg-slate-900 border border-slate-800 p-0.5 text-xs">
            <button
              onClick={() => setScope('all')}
              className={`px-3 py-1.5 rounded-md transition ${scope === 'all' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'}`}
            >
              All Cases
            </button>
            <button
              onClick={() => setScope('case')}
              disabled={!activeCaseId}
              className={`px-3 py-1.5 rounded-md transition disabled:opacity-40 ${scope === 'case' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'}`}
            >
              Active Case {activeCaseId ? `(${activeCaseId})` : ''}
            </button>
          </div>
          <button onClick={load} className="cyber-btn-secondary">
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && <div className="p-3 rounded-lg bg-rose-950/50 border border-rose-700 text-rose-200 text-sm">{error}</div>}

      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div key={c.label} className="forensic-card p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-400 font-medium">{c.label}</span>
                <Icon className={`w-4 h-4 ${c.accent}`} />
              </div>
              <div className="text-2xl font-bold text-white mt-2 font-mono">{c.value}</div>
            </div>
          );
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="forensic-card p-5">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Provider Artifact Distribution</h2>
          {data?.provider_distribution?.length ? (
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.provider_distribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="provider" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                  <YAxis tick={{ fill: '#94a3b8', fontSize: 11 }} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#e2e8f0' }} />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                    {data.provider_distribution.map((_, idx) => (
                      <Cell key={idx} fill={PROV_COLORS[idx % PROV_COLORS.length]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-60 flex flex-col items-center justify-center text-xs text-slate-500 gap-2">
              <p>No normalized artifacts yet.</p>
              <button onClick={() => onNavigate('cases')} className="cyber-btn-secondary text-xs">
                Create Case &amp; Load Sample Evidence
              </button>
            </div>
          )}
        </div>

        <div className="forensic-card p-5">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Timeline Event Density</h2>
          {data?.timeline_series?.length ? (
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.timeline_series}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="bucket" tick={{ fill: '#94a3b8', fontSize: 10 }} />
                  <YAxis tick={{ fill: '#94a3b8', fontSize: 11 }} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#e2e8f0' }} />
                  <Bar dataKey="events" name="All Events" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="high_severity" name="High/Critical" fill="#f97316" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-60 flex items-center justify-center text-xs text-slate-500">
              Run case analysis to populate timeline telemetry.
            </div>
          )}
        </div>

        <div className="forensic-card p-5">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Finding Severity Distribution</h2>
          {data?.severity_distribution?.some((s) => s.count > 0) ? (
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={data.severity_distribution.filter((s) => s.count > 0)}
                    dataKey="count"
                    nameKey="severity"
                    cx="50%"
                    cy="50%"
                    innerRadius={45}
                    outerRadius={78}
                    paddingAngle={4}
                    label={({ severity, count }) => `${severity}: ${count}`}
                  >
                    {data.severity_distribution
                      .filter((s) => s.count > 0)
                      .map((entry) => (
                        <Cell key={entry.severity} fill={SEV_COLORS[entry.severity] || '#64748b'} />
                      ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#e2e8f0' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-60 flex items-center justify-center text-xs text-slate-500">
              No tamper/inconsistency indicators recorded yet.
            </div>
          )}
        </div>
      </div>

      <div className="forensic-card p-5">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            Recent Forensic Audit Activity
          </h2>
          <span className="text-xs text-slate-500">Offline SQLite Audit Log</span>
        </div>
        {data?.recent_activity?.length ? (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">Timestamp</th>
                  <th className="py-2 pr-4">Case</th>
                  <th className="py-2 pr-4">Action</th>
                  <th className="py-2">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {data.recent_activity.map((act) => (
                  <tr key={act.log_id} className="hover:bg-slate-800/30">
                    <td className="py-2 pr-4 font-mono text-slate-400 whitespace-nowrap">{act.created_at.slice(0, 19).replace('T', ' ')}</td>
                    <td className="py-2 pr-4 font-mono text-cyan-300">{act.case_id || 'GLOBAL'}</td>
                    <td className="py-2 pr-4"><StatusBadge value={act.action} /></td>
                    <td className="py-2 text-slate-300">{act.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-slate-500">No investigation activity logged yet.</p>
        )}
      </div>
    </div>
  );
}
