import React, { useEffect, useState } from 'react';
import {
  AlertOctagon,
  Clock,
  Cpu,
  FileSearch,
  FileSpreadsheet,
  FlaskConical,
  FolderKanban,
  Gauge,
  GitCompareArrows,
  LayoutDashboard,
  Lock,
  Settings,
  ShieldCheck,
  UploadCloud,
} from 'lucide-react';
import { api } from './api';
import ArtifactsPage from './pages/ArtifactsPage';
import CasesPage from './pages/CasesPage';
import ConfidencePage from './pages/ConfidencePage';
import CorrelationPage from './pages/CorrelationPage';
import DashboardPage from './pages/DashboardPage';
import EvaluationPage from './pages/EvaluationPage';
import IngestionPage from './pages/IngestionPage';
import IntegrityPage from './pages/IntegrityPage';
import PqcPage from './pages/PqcPage';
import ReportsPage from './pages/ReportsPage';
import SettingsPage from './pages/SettingsPage';
import TamperPage from './pages/TamperPage';
import TimelinePage from './pages/TimelinePage';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'cases', label: 'Investigation Cases', icon: FolderKanban },
  { id: 'ingestion', label: 'Evidence Ingestion', icon: UploadCloud },
  { id: 'integrity', label: 'Evidence Integrity', icon: ShieldCheck },
  { id: 'artifacts', label: 'Artifact Explorer', icon: FileSearch },
  { id: 'correlation', label: 'Cross-Provider Correlation', icon: GitCompareArrows },
  { id: 'timeline', label: 'Forensic Timeline', icon: Clock },
  { id: 'tamper', label: 'Tamper Detection', icon: AlertOctagon },
  { id: 'confidence', label: 'Confidence Analysis', icon: Gauge },
  { id: 'pqc', label: 'Post-Quantum Verification', icon: Lock },
  { id: 'evaluation', label: 'Research Evaluation', icon: FlaskConical },
  { id: 'reports', label: 'Report Generator', icon: FileSpreadsheet },
  { id: 'settings', label: 'Settings & System Info', icon: Settings },
];

export default function App() {
  const [page, setPage] = useState('dashboard');
  const [cases, setCases] = useState([]);
  const [activeCaseId, setActiveCaseId] = useState('');
  const [backendOnline, setBackendOnline] = useState(true);

  const refreshCases = async () => {
    try {
      const list = await api.listCases();
      setCases(list);
      setBackendOnline(true);
      if (list.length > 0 && !list.some((c) => c.case_id === activeCaseId)) {
        setActiveCaseId(list[0].case_id);
      }
    } catch {
      setBackendOnline(false);
    }
  };

  useEffect(() => {
    refreshCases();
  }, []);

  const renderPage = () => {
    switch (page) {
      case 'dashboard':
        return <DashboardPage activeCaseId={activeCaseId} onNavigate={setPage} />;
      case 'cases':
        return (
          <CasesPage
            cases={cases}
            activeCaseId={activeCaseId}
            onSelectCase={setActiveCaseId}
            onRefreshCases={refreshCases}
            onNavigate={setPage}
          />
        );
      case 'ingestion':
        return <IngestionPage activeCaseId={activeCaseId} onRefreshCases={refreshCases} onNavigate={setPage} />;
      case 'integrity':
        return <IntegrityPage activeCaseId={activeCaseId} />;
      case 'artifacts':
        return <ArtifactsPage activeCaseId={activeCaseId} />;
      case 'correlation':
        return <CorrelationPage activeCaseId={activeCaseId} />;
      case 'timeline':
        return <TimelinePage activeCaseId={activeCaseId} />;
      case 'tamper':
        return <TamperPage activeCaseId={activeCaseId} />;
      case 'confidence':
        return <ConfidencePage activeCaseId={activeCaseId} />;
      case 'pqc':
        return <PqcPage activeCaseId={activeCaseId} onRefreshCases={refreshCases} />;
      case 'evaluation':
        return <EvaluationPage />;
      case 'reports':
        return <ReportsPage activeCaseId={activeCaseId} />;
      case 'settings':
        return <SettingsPage />;
      default:
        return <DashboardPage activeCaseId={activeCaseId} onNavigate={setPage} />;
    }
  };

  return (
    <div className="min-h-screen flex bg-[#060b16] text-slate-100">
      {/* Left Forensic Navigation Sidebar */}
      <aside className="w-64 shrink-0 bg-[#091020] border-r border-slate-800/80 flex flex-col">
        <div className="px-4 py-4 border-b border-slate-800/80">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-950/60">
              <Cpu className="w-4 h-4 text-white" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-tight text-white">QCCF Platform</div>
              <div className="text-[10px] text-cyan-400 font-mono">FIPS 204 ML-DSA READY</div>
            </div>
          </div>
        </div>

        <nav className="flex-1 px-2.5 py-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = page === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setPage(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium transition-all ${
                  active
                    ? 'bg-gradient-to-r from-cyan-600/25 to-blue-600/15 text-cyan-200 border border-cyan-500/30 shadow-sm'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-slate-800/80 text-[11px] text-slate-400">
          <div className="flex items-center gap-2">
            <span className={`w-2 h-2 rounded-full ${backendOnline ? 'bg-emerald-400' : 'bg-rose-500'}`} />
            <span>{backendOnline ? 'Offline Forensic API Online' : 'Backend Disconnected'}</span>
          </div>
          <div className="text-[10px] text-slate-500 mt-1">Zero cloud credentials required</div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 px-6 border-b border-slate-800/80 bg-[#080f1d]/90 backdrop-blur flex items-center justify-between gap-4">
          <div className="text-xs text-slate-400 truncate">
            Quantum-Secure Cross-Provider Cloud Forensics &middot; Explainable Correlation &amp; Tamper Detection
          </div>
          <div className="flex items-center gap-2.5 shrink-0">
            <span className="text-xs text-slate-400">Active Case:</span>
            <select
              className="bg-[#0e1729] border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-cyan-200 font-mono focus:outline-none focus:border-cyan-500"
              value={activeCaseId}
              onChange={(e) => setActiveCaseId(e.target.value)}
            >
              <option value="">-- Select Case --</option>
              {cases.map((c) => (
                <option key={c.case_id} value={c.case_id}>
                  {c.case_id} | {c.title.slice(0, 32)}
                </option>
              ))}
            </select>
          </div>
        </header>

        <main className="flex-1 p-6 overflow-y-auto">{renderPage()}</main>
      </div>
    </div>
  );
}
