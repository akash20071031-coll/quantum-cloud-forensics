import React, { useEffect, useState } from 'react';
import { Download, KeyRound, ShieldAlert, ShieldCheck, Signature } from 'lucide-react';
import { api } from '../api';
import { CaveatBanner, EmptyCasePrompt, StatusBadge } from '../components/UiPrimitives';

export default function PqcPage({ activeCaseId, onRefreshCases }) {
  const [data, setData] = useState(null);
  const [algorithm, setAlgorithm] = useState('ML-DSA-65');
  const [busy, setBusy] = useState(false);
  const [resultMsg, setResultMsg] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    if (!activeCaseId) return;
    try {
      setData(await api.getPqcStatus(activeCaseId));
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    load();
  }, [activeCaseId]);

  if (!activeCaseId) return <EmptyCasePrompt />;

  const handleSign = async () => {
    setBusy(true);
    setError('');
    try {
      const res = await api.signManifest(activeCaseId, algorithm);
      setResultMsg(
        `Signed ${res.manifest_id} with ${res.algorithm} (PK=${res.public_key_bytes}B, Sig=${res.signature_bytes}B, sign=${res.sign_ms}ms, verify=${res.verify_ms}ms).`
      );
      await load();
      await onRefreshCases();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async () => {
    setBusy(true);
    setError('');
    try {
      const res = await api.verifyPqcSignature(activeCaseId);
      setResultMsg(`Verification status: ${res.verification_status} — ${res.verification_detail}`);
      await load();
      await onRefreshCases();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleSimulateTamper = async () => {
    setBusy(true);
    setError('');
    try {
      const res = await api.simulateManifestTamper(activeCaseId);
      setResultMsg(`Simulated manifest disk edit -> Status: ${res.verification_status} (${res.verification_detail})`);
      await load();
      await onRefreshCases();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const latestSig = data?.signatures?.[0];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Post-Quantum Manifest Protection (FIPS 204 ML-DSA)</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Canonically serialize the SHA-256 evidence manifest, sign with ML-DSA, store keys/signatures separately, and detect tampering.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select className="cyber-input w-36 text-xs" value={algorithm} onChange={(e) => setAlgorithm(e.target.value)}>
            <option value="ML-DSA-44">ML-DSA-44</option>
            <option value="ML-DSA-65">ML-DSA-65</option>
            <option value="ML-DSA-87">ML-DSA-87</option>
          </select>
          <button onClick={handleSign} disabled={busy} className="cyber-btn-primary">
            <Signature className="w-4 h-4" />
            Sign Canonical Manifest
          </button>
          <button onClick={handleVerify} disabled={busy || !latestSig} className="cyber-btn-secondary">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            Verify Signature
          </button>
          <button onClick={handleSimulateTamper} disabled={busy || !latestSig} className="cyber-btn-secondary border-rose-800/50 text-rose-200">
            <ShieldAlert className="w-4 h-4 text-rose-400" />
            Test Tamper Detection
          </button>
        </div>
      </div>

      {data?.caveat && <CaveatBanner title="Cryptographic Scope Notice" text={`${data.caveat} ${data.implementation_note || ''}`} />}
      {resultMsg && <div className="p-3 rounded-lg bg-cyan-950/40 border border-cyan-700/60 text-cyan-100 text-xs">{resultMsg}</div>}
      {error && <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-700/60 text-rose-200 text-xs">{error}</div>}

      {latestSig ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="forensic-card p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-cyan-400" />
                Active ML-DSA Signature Record
              </h2>
              <StatusBadge value={latestSig.verification_status} />
            </div>
            <div className="grid grid-cols-2 gap-2 bg-[#080f1e] p-3 rounded-lg border border-slate-800">
              <div><span className="text-slate-500">Signature ID:</span> <span className="font-mono text-cyan-300">{latestSig.signature_id}</span></div>
              <div><span className="text-slate-500">Algorithm:</span> <span className="font-mono text-white">{latestSig.algorithm}</span></div>
              <div><span className="text-slate-500">Manifest ID:</span> <span className="font-mono text-slate-200">{latestSig.manifest_id}</span></div>
              <div><span className="text-slate-500">Key ID:</span> <span className="font-mono text-slate-200">{latestSig.key_id}</span></div>
              <div className="col-span-2"><span className="text-slate-500">Signed At:</span> <span className="text-slate-300">{latestSig.signed_at}</span></div>
              <div className="col-span-2"><span className="text-slate-500">Detail:</span> <span className="text-slate-200">{latestSig.verification_detail}</span></div>
            </div>
            <div className="flex flex-wrap gap-2 pt-1">
              <a href={`/api/cases/${activeCaseId}/pqc/download/manifest`} className="cyber-btn-secondary text-xs">
                <Download className="w-3.5 h-3.5" /> Manifest JSON
              </a>
              <a href={`/api/cases/${activeCaseId}/pqc/download/signature`} className="cyber-btn-secondary text-xs">
                <Download className="w-3.5 h-3.5" /> Signature (.sig.json)
              </a>
              <a href={`/api/cases/${activeCaseId}/pqc/download/public_key`} className="cyber-btn-secondary text-xs">
                <Download className="w-3.5 h-3.5" /> Public Key (.pub.json)
              </a>
            </div>
          </div>

          <div className="forensic-card p-5 space-y-3 text-xs">
            <h2 className="text-sm font-semibold text-white">Separated Public Key &amp; Signature (Base64 Preview)</h2>
            <div>
              <div className="text-slate-400 mb-1">Public Key ({latestSig.public_key_path})</div>
              <pre className="bg-[#060b16] border border-slate-800 rounded p-2.5 font-mono text-[11px] text-cyan-200/80 overflow-x-auto max-h-24">
                {latestSig.public_key_b64.slice(0, 320)}...
              </pre>
            </div>
            <div>
              <div className="text-slate-400 mb-1">ML-DSA Signature ({latestSig.signature_path})</div>
              <pre className="bg-[#060b16] border border-slate-800 rounded p-2.5 font-mono text-[11px] text-emerald-200/80 overflow-x-auto max-h-24">
                {latestSig.signature_b64.slice(0, 320)}...
              </pre>
            </div>
          </div>
        </div>
      ) : (
        <div className="forensic-card p-8 text-center text-xs text-slate-400">
          No ML-DSA signature created for this case yet. Click <strong>Sign Canonical Manifest</strong> to generate a FIPS 204 signature.
        </div>
      )}

      {data?.latest_manifest && (
        <div className="forensic-card p-5 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-200">Canonical Manifest Payload ({data.latest_manifest.manifest_id})</span>
            <span className="font-mono text-cyan-300">SHA-256: {data.latest_manifest.manifest_sha256}</span>
          </div>
          <pre className="bg-[#060b16] border border-slate-800 rounded-lg p-3 font-mono text-[11px] text-slate-300 overflow-auto max-h-56">
            {JSON.stringify(JSON.parse(data.latest_manifest.canonical_json), null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}
