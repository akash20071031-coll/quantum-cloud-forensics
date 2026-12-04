import React from 'react';
import { Info, ShieldAlert } from 'lucide-react';

const STATUS_MAP = {
  Verified: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  VALID: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  parsed: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  High: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  Critical: 'bg-red-600/20 text-red-300 border-red-500/50',
  Modified: 'bg-red-600/20 text-red-300 border-red-500/50',
  Missing: 'bg-red-600/20 text-red-300 border-red-500/50',
  INVALID_SIGNATURE: 'bg-red-600/20 text-red-300 border-red-500/50',
  MANIFEST_MODIFIED: 'bg-red-600/20 text-red-300 border-red-500/50',
  Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  EVIDENCE_DRIFT: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  metadata_fallback: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  unsupported_preserved: 'bg-slate-600/25 text-slate-300 border-slate-500/40',
  Low: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  Info: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  Unverified: 'bg-slate-600/25 text-slate-300 border-slate-500/40',
  TP: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  TN: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  FP: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  FN: 'bg-red-600/20 text-red-300 border-red-500/50',
};

export function StatusBadge({ value }) {
  const cls = STATUS_MAP[value] || 'bg-slate-700/40 text-slate-300 border-slate-600/40';
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${cls}`}>
      {value}
    </span>
  );
}

export function CaveatBanner({ title, text, variant = 'info' }) {
  const isWarn = variant === 'warn';
  return (
    <div
      className={`flex items-start gap-3 rounded-xl px-4 py-3 border text-xs leading-relaxed ${
        isWarn
          ? 'bg-amber-950/25 border-amber-700/40 text-amber-200/90'
          : 'bg-cyan-950/25 border-cyan-700/40 text-cyan-100/90'
      }`}
    >
      {isWarn ? <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" /> : <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />}
      <div>
        {title && <span className="font-semibold text-white mr-1.5">{title}:</span>}
        <span>{text}</span>
      </div>
    </div>
  );
}

export function ProviderPill({ provider }) {
  const colors = {
    google_drive: 'bg-blue-500/15 text-blue-300 border-blue-500/30',
    dropbox: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
    onedrive: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    icloud: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
    generic: 'bg-slate-600/25 text-slate-300 border-slate-500/30',
  };
  const label = {
    google_drive: 'Google Drive',
    dropbox: 'Dropbox',
    onedrive: 'OneDrive',
    icloud: 'iCloud Drive',
    generic: 'Generic',
  }[provider] || provider;

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${colors[provider] || colors.generic}`}>
      {label}
    </span>
  );
}

export function EmptyCasePrompt({ message = 'Create or select an investigation case from the top bar or Investigation Cases page to inspect forensic data.' }) {
  return (
    <div className="forensic-card p-10 text-center text-slate-400">
      <p className="text-sm">{message}</p>
    </div>
  );
}
