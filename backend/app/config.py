"""Application configuration, paths, and tunable forensic engine settings."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Dict, Any

# Root directories
BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
DATA_DIR = PROJECT_ROOT / "data"
VAULT_DIR = DATA_DIR / "evidence_vault"
PQC_KEYS_DIR = DATA_DIR / "pqc_keys"
MANIFESTS_DIR = DATA_DIR / "manifests"
REPORTS_DIR = DATA_DIR / "reports"
SAMPLE_DATASET_DIR = PROJECT_ROOT / "sample_dataset"
DB_PATH = DATA_DIR / "forensics.db"

for _d in (DATA_DIR, VAULT_DIR, PQC_KEYS_DIR, MANIFESTS_DIR, REPORTS_DIR, SAMPLE_DATASET_DIR):
    _d.mkdir(parents=True, exist_ok=True)

DEFAULT_SETTINGS: Dict[str, Any] = {
    "timestamp_proximity_seconds": 300,      # 5-minute cross-provider correlation window
    "near_timestamp_seconds": 3600,          # 1-hour secondary proximity window
    "size_tolerance_bytes": 128,             # small metadata/header variance allowance
    "min_correlation_score": 35.0,           # threshold to report correlation link
    "tamper_timestamp_conflict_seconds": 120,
    "default_pqc_algorithm": "ML-DSA-65",
    "hash_algorithm": "SHA-256",
}


def setup_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure structured logging for the forensic engine."""
    logging.basicConfig(
        level=level,
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    )
    return logging.getLogger("qcc_forensics")


logger = setup_logging()
