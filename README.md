# Quantum-Secure Cross-Provider Cloud Forensics (QCCF)

**Project Title:** Quantum-Secure Cross-Provider Cloud Forensics with Explainable Artifact Correlation and Tamper Detection

An offline, research-oriented digital forensic investigation workstation that analyzes authorized local cloud-client evidence from **Google Drive**, **Dropbox**, **Microsoft OneDrive**, **iCloud Drive**, and generic forensic folders without requiring cloud credentials or internet connectivity during analysis.

## Key Features
- **Offline Evidence Ingestion & Vaulting:** Upload ZIP archives (with zip-slip protection), upload individual files (`JSON`, `CSV`, `TXT`, `LOG`, `SQLite`), or import local Windows folders. Original evidence files are copied read-only into an immutable case vault and SHA-256 hashed. Unsupported formats are preserved intact via honest metadata fallback without fabricating cloud events.
- **Evidence Integrity Verification:** On-demand SHA-256 re-verification (`Verified`, `Modified`, `Missing`, `Unverified`), canonical manifest generation, and manifest-to-manifest comparison.
- **Artifact Normalization:** Maps heterogeneous provider logs/SQLite tables into a common forensic schema while preserving original metadata and logging every transformation.
- **Explainable Cross-Provider Correlation:** Correlates artifacts across file name, content hash, file size, timestamp proximity, path, operation type, device ID, and account ID. Enforces the forensic guardrail that matching file names alone cannot prove same-file identity.
- **Forensic Timeline Reconstruction:** Chronological multi-provider timeline showing event types, timestamp sources, and uncertainty notes.
- **Rule-Based Tamper & Inconsistency Detection:** Detects hash mismatches, missing artifacts, timestamp conflicts, contradictory/duplicate events, metadata anomalies, sync inconsistencies, deletion traces, cross-provider evidence gaps, and manifest integrity failures—explicitly framing all detections as investigative indicators rather than proof of malicious intent.
- **Explainable Confidence Scoring:** Decomposes every score into transparent rule weights, supporting evidence, weakening factors, missing information, and heuristic calibration caveats.
- **Post-Quantum Evidence Manifest Protection (NIST FIPS 204 ML-DSA):** Canonically serializes manifests and signs them using real FIPS 204 `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` via `dilithium-py`, storing public keys and signatures separately and verifying against disk tampering or evidence drift.
- **HTML & PDF Forensic Reports:** Generates downloadable multi-section reports directly from live SQLite case records.
- **Research Evaluation Module:** Executes live reproducible benchmarks against clean and tampered synthetic ground-truth scenarios, measuring Precision, Recall, F1-score, False Positive Rate, runtime, peak memory, and ML-DSA overhead.

## Architecture
```
quantum-cloud-forensics/
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI REST API
│   │   ├── config.py            # Paths & default thresholds
│   │   ├── database.py          # SQLite schema & persistence
│   │   ├── models.py            # Pydantic schemas
│   │   └── services/
│   │       ├── ingestion.py     # ZIP/folder/file ingestion
│   │       ├── parsers.py       # Provider parsers & metadata fallback
│   │       ├── normalizer.py    # Common schema normalization (Pandas)
│   │       ├── integrity.py     # SHA-256 vault & manifests
│   │       ├── correlator.py    # Explainable cross-provider correlation
│   │       ├── timeline.py      # Chronological timeline builder
│   │       ├── tamper_detector.py # 9-rule inconsistency engine
│   │       ├── scoring.py       # Explainable score decomposition
│   │       ├── pqc_crypto.py    # FIPS 204 ML-DSA signing & verification
│   │       ├── reporting.py     # HTML (Jinja2) & PDF (ReportLab)
│   │       ├── sample_data.py   # Synthetic dataset generator/reset
│   │       └── evaluation.py    # Live ground-truth evaluation
│   ├── tests/
│   │   └── test_forensics.py    # Pytest suite
│   └── requirements.txt
├── frontend/                    # React + Vite + Tailwind CSS + Recharts
├── sample_dataset/              # [SYNTHETIC] baseline, tampered, ground_truth.json
├── start_backend.bat
├── start_frontend.bat
├── start_all.bat
└── start_all.ps1
```

## Installation & Startup (Windows)

### 1. Backend Setup
```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r backend\requirements.txt
```

### 2. Frontend Setup
```powershell
cd frontend
npm install
npm run build
```

### 3. Run Both Servers
Double-click `start_all.bat` or run:
```powershell
.\start_all.ps1
```
- **Frontend URL:** http://127.0.0.1:5173
- **Backend API Docs:** http://127.0.0.1:8000/docs

### 4. Run Automated Tests
```powershell
$env:PYTHONPATH="backend"
.\.venv\Scripts\python.exe -m pytest backend\tests\test_forensics.py -v
```

## Forensic & Cryptographic Caveats
1. **SHA-256 Integrity:** Proves bit-level integrity *after* collection/ingestion into the vault, not pre-collection authenticity.
2. **Tamper Indicators:** Missing artifacts, sync gaps, or timestamp skews are investigative indicators requiring corroboration, not conclusive proof of malicious tampering.
3. **Confidence Scores:** Transparent rule-based heuristics rather than statistically calibrated probabilities.
4. **Post-Quantum Signatures:** ML-DSA protects the signed evidence manifest against unauthorized post-signing modification; it does not make external cloud providers quantum-secure. Pure-Python `dilithium-py` is used for research prototyping and zero-compiler portability; hardened production deployments should swap in a constant-time native module (`liboqs`/`pqcrypto`).
