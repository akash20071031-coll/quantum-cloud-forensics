const API_BASE = '/api';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, options);
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      msg = data.detail || JSON.stringify(data);
    } catch {
      msg = await res.text();
    }
    throw new Error(msg);
  }
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) {
    return res.json();
  }
  return res.text();
}

export const api = {
  health: () => request('/health'),
  dashboard: (caseId) => request(caseId ? `/dashboard?case_id=${encodeURIComponent(caseId)}` : '/dashboard'),
  listCases: () => request('/cases'),
  createCase: (payload) =>
    request('/cases', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  updateCase: (caseId, payload) =>
    request(`/cases/${caseId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  deleteCase: (caseId) => request(`/cases/${caseId}`, { method: 'DELETE' }),

  ingestFiles: (caseId, files, provider = 'auto') => {
    const fd = new FormData();
    fd.append('provider', provider);
    for (const f of files) {
      fd.append('files', f);
    }
    return request(`/cases/${caseId}/ingest/files`, { method: 'POST', body: fd });
  },
  ingestZip: (caseId, zipFile, provider = 'auto') => {
    const fd = new FormData();
    fd.append('provider', provider);
    fd.append('archive', zipFile);
    return request(`/cases/${caseId}/ingest/zip`, { method: 'POST', body: fd });
  },
  ingestFolder: (caseId, folder_path, provider = 'auto') =>
    request(`/cases/${caseId}/ingest/folder`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ folder_path, provider }),
    }),
  ingestSample: (caseId, dataset_variant) =>
    request(`/cases/${caseId}/ingest/sample`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ dataset_variant }),
    }),

  listEvidence: (caseId) => request(`/cases/${caseId}/evidence`),
  analyzeCase: (caseId) => request(`/cases/${caseId}/analyze`, { method: 'POST' }),

  getIntegrity: (caseId) => request(`/cases/${caseId}/integrity`),
  verifyIntegrity: (caseId) => request(`/cases/${caseId}/integrity/verify`, { method: 'POST' }),
  createManifest: (caseId) => request(`/cases/${caseId}/integrity/manifest`, { method: 'POST' }),
  simulateIntegrityTamper: (caseId, evidence_id, mode = 'append_byte') =>
    request(`/cases/${caseId}/integrity/simulate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ evidence_id, mode }),
    }),

  getArtifacts: (caseId, params = {}) => {
    const qs = new URLSearchParams();
    if (params.provider && params.provider !== 'all') qs.set('provider', params.provider);
    if (params.event_type && params.event_type !== 'all') qs.set('event_type', params.event_type);
    if (params.search) qs.set('search', params.search);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/cases/${caseId}/artifacts${suffix}`);
  },
  getCorrelations: (caseId) => request(`/cases/${caseId}/correlations`),
  getTimeline: (caseId, params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v && v !== 'all') qs.set(k, v);
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/cases/${caseId}/timeline${suffix}`);
  },
  getFindings: (caseId) => request(`/cases/${caseId}/findings`),

  getPqcStatus: (caseId) => request(`/cases/${caseId}/pqc`),
  signManifest: (caseId, algorithm = 'ML-DSA-65') =>
    request(`/cases/${caseId}/pqc/sign`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ algorithm }),
    }),
  verifyPqcSignature: (caseId) => request(`/cases/${caseId}/pqc/verify`, { method: 'POST' }),
  simulateManifestTamper: (caseId) => request(`/cases/${caseId}/pqc/simulate-tamper`, { method: 'POST' }),

  generateReport: (caseId, payload) =>
    request(`/cases/${caseId}/reports`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  listReports: (caseId) => request(`/cases/${caseId}/reports`),

  runEvaluation: () => request('/evaluation/run', { method: 'POST' }),
  getEvaluationHistory: () => request('/evaluation/history'),
  getDatasetInfo: () => request('/evaluation/dataset-info'),
  resetDataset: () => request('/evaluation/reset-dataset', { method: 'POST' }),

  getSettings: () => request('/settings'),
  updateSettings: (payload) =>
    request('/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  getSystemInfo: () => request('/system-info'),
};
