"""Synthetic multi-provider forensic dataset generator and reset utility."""
from __future__ import annotations

import csv
import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any, Dict

from ..config import SAMPLE_DATASET_DIR

DATASET_DOCS = """# Synthetic Cross-Provider Cloud Forensic Dataset [SYNTHETIC]

**Notice:** Every file, hash, account identifier, device ID, SQLite table, and log entry in this directory is **SYNTHETIC** and generated solely for offline forensic research, pipeline validation, and academic demonstration.

## Directory Structure
- `clean_baseline/`: Coherent multi-provider sync sequence across Google Drive, Dropbox, OneDrive, and iCloud Drive with matching SHA-256 content hashes and aligned timestamps.
- `tampered_scenario/`: Investigation dataset containing realistic forensic anomalies across all four providers plus an unsupported binary cache file:
  1. **Cross-provider hash mismatch**: `Q4_Financial_Audit.xlsx` has conflicting SHA-256 hashes between Google Drive and Dropbox.
  2. **Timestamp conflict**: `Merger_Memo.docx` shares an identical SHA-256 hash across OneDrive and iCloud Drive, but timestamps diverge by 480 seconds (>120s threshold).
  3. **Possible deletion trace + contradictory sync**: `Secret_Project_Keys.txt` shows an upload on Google Drive and a deletion trace (`trashed`) in Dropbox within 60 seconds.
  4. **Duplicate contradictory records**: `Board_Minutes_2026.pdf` has duplicate timestamped entries in Dropbox CSV with conflicting file sizes.
  5. **Unexpected metadata change**: `Payroll_Summary.csv` shows a `metadata_change` / size shift without a modification record in OneDrive logs.
  6. **Sync inconsistency**: `R_and_D_Budget.xlsx` reports a `sync_conflict` state in OneDrive ODL-style logs.
  7. **Cross-provider evidence gap**: `Acquisition_Draft.docx` is modified on Google Drive with no counterpart in other active providers for the same account.
  8. **Unsupported binary fallback**: `cloud_blob_cache.bin` (binary payload) is preserved intact without fabricating events.
- `ground_truth.json`: Machine-readable ground truth labels for the Research Evaluation Module.
"""


def _write_sqlite(db_file: Path, table_name: str, rows: list[dict[str, Any]]) -> None:
    if db_file.exists():
        db_file.unlink()
    conn = sqlite3.connect(str(db_file))
    try:
        cols = list(rows[0].keys())
        col_defs = ", ".join(f'"{c}" TEXT' if c != "file_size" else f'"{c}" INTEGER' for c in cols)
        conn.execute(f'CREATE TABLE "{table_name}" ({col_defs})')
        placeholders = ", ".join("?" for _ in cols)
        for r in rows:
            conn.execute(
                f'INSERT INTO "{table_name}" ({", ".join(cols)}) VALUES ({placeholders})',
                [r[c] for c in cols],
            )
        conn.commit()
    finally:
        conn.close()


def _write_csv(csv_file: Path, rows: list[dict[str, Any]]) -> None:
    with csv_file.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def ensure_sample_datasets(force_reset: bool = False) -> Dict[str, Any]:
    """Generate (or reset) clean_baseline, tampered_scenario, adversarial_suite, and ground truth files."""
    clean_dir = SAMPLE_DATASET_DIR / "clean_baseline"
    tampered_dir = SAMPLE_DATASET_DIR / "tampered_scenario"
    adv_dir = SAMPLE_DATASET_DIR / "adversarial_suite"
    gt_path = SAMPLE_DATASET_DIR / "ground_truth.json"
    adv_gt_path = SAMPLE_DATASET_DIR / "adversarial_ground_truth.json"
    docs_path = SAMPLE_DATASET_DIR / "DATASET_DOCS.md"

    if force_reset:
        for d in (clean_dir, tampered_dir, adv_dir):
            if d.exists():
                shutil.rmtree(d)

    if not force_reset and clean_dir.exists() and tampered_dir.exists() and adv_dir.exists() and gt_path.exists() and adv_gt_path.exists():
        return {"status": "exists", "sample_dir": str(SAMPLE_DATASET_DIR)}

    clean_dir.mkdir(parents=True, exist_ok=True)
    tampered_dir.mkdir(parents=True, exist_ok=True)
    adv_dir.mkdir(parents=True, exist_ok=True)

    # ---------------- CLEAN BASELINE ----------------
    h_audit = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"
    h_memo = "b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef11"
    h_spec = "c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef22"

    # Google Drive SQLite
    _write_sqlite(
        clean_dir / "google_drive_mirror.db",
        "drive_cloud_graph",
        [
            {
                "file_name": "Q4_Financial_Audit.xlsx",
                "file_path": "/Corporate/Finance/Q4_Financial_Audit.xlsx",
                "event_type": "upload",
                "timestamp": "2026-11-15T09:00:00Z",
                "file_size": 245760,
                "sha256": h_audit,
                "account_id": "analyst.synthetic@example.org",
                "device_id": "WIN-LAPTOP-01",
                "synthetic_label": "[SYNTHETIC]",
            },
            {
                "file_name": "Architecture_Spec.pdf",
                "file_path": "/Engineering/Architecture_Spec.pdf",
                "event_type": "synchronization",
                "timestamp": "2026-11-15T09:15:00Z",
                "file_size": 512000,
                "sha256": h_spec,
                "account_id": "analyst.synthetic@example.org",
                "device_id": "WIN-LAPTOP-01",
                "synthetic_label": "[SYNTHETIC]",
            },
        ],
    )

    # Dropbox JSON
    (clean_dir / "dropbox_sync_events.json").write_text(
        json.dumps(
            {
                "provider": "dropbox",
                "synthetic_notice": "[SYNTHETIC] Research baseline dataset",
                "events": [
                    {
                        "file_name": "Q4_Financial_Audit.xlsx",
                        "file_path": "/Backup/Finance/Q4_Financial_Audit.xlsx",
                        "operation": "synced",
                        "timestamp": "2026-11-15T09:00:45Z",
                        "file_size": 245760,
                        "content_hash": h_audit,
                        "user_email": "analyst.synthetic@example.org",
                        "device_id": "WIN-LAPTOP-01",
                    },
                    {
                        "file_name": "Merger_Memo.docx",
                        "file_path": "/Legal/Merger_Memo.docx",
                        "operation": "upload",
                        "timestamp": "2026-11-15T10:00:00Z",
                        "file_size": 98304,
                        "content_hash": h_memo,
                        "user_email": "analyst.synthetic@example.org",
                        "device_id": "WIN-LAPTOP-01",
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # OneDrive CSV
    _write_csv(
        clean_dir / "onedrive_sync_export.csv",
        [
            {
                "file_name": "Merger_Memo.docx",
                "file_path": "/OneDrive/Legal/Merger_Memo.docx",
                "event_type": "synced",
                "timestamp": "2026-11-15T10:00:35Z",
                "file_size": 98304,
                "sha256": h_memo,
                "account_id": "analyst.synthetic@example.org",
                "device_id": "WIN-LAPTOP-01",
            },
            {
                "file_name": "Architecture_Spec.pdf",
                "file_path": "/OneDrive/Engineering/Architecture_Spec.pdf",
                "event_type": "download",
                "timestamp": "2026-11-15T09:16:10Z",
                "file_size": 512000,
                "sha256": h_spec,
                "account_id": "analyst.synthetic@example.org",
                "device_id": "MACBOOK-PRO-02",
            },
        ],
    )

    # iCloud SQLite
    _write_sqlite(
        clean_dir / "icloud_clouddocs_client.db",
        "icloud_client_items",
        [
            {
                "file_name": "Merger_Memo.docx",
                "file_path": "/iCloud Drive/Legal/Merger_Memo.docx",
                "event_type": "synced",
                "timestamp": "2026-11-15T10:01:05Z",
                "file_size": 98304,
                "sha256": h_memo,
                "account_id": "analyst.synthetic@example.org",
                "device_id": "MACBOOK-PRO-02",
            }
        ],
    )

    # ---------------- TAMPERED SCENARIO ----------------
    h_audit_tampered = "ffffffffffffffffffffffffffffffff00000000000000001111111111111111"
    h_keys = "d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef3333333"
    h_board = "e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef444444444"
    h_payroll = "f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef55555555555"
    h_draft = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"

    _write_sqlite(
        tampered_dir / "google_drive_metadata.db",
        "drive_cloud_graph",
        [
            {
                "file_name": "Q4_Financial_Audit.xlsx",
                "file_path": "/Corporate/Finance/Q4_Financial_Audit.xlsx",
                "event_type": "upload",
                "timestamp": "2026-11-20T08:00:00Z",
                "file_size": 245760,
                "sha256": h_audit,
                "account_id": "suspect.synthetic@example.org",
                "device_id": "WIN-LAPTOP-09",
            },
            {
                "file_name": "Secret_Project_Keys.txt",
                "file_path": "/Vault/Secret_Project_Keys.txt",
                "event_type": "upload",
                "timestamp": "2026-11-20T08:30:00Z",
                "file_size": 4096,
                "sha256": h_keys,
                "account_id": "suspect.synthetic@example.org",
                "device_id": "WIN-LAPTOP-09",
            },
            {
                "file_name": "Acquisition_Draft.docx",
                "file_path": "/Executive/Acquisition_Draft.docx",
                "event_type": "modification",
                "timestamp": "2026-11-20T11:00:00Z",
                "file_size": 131072,
                "sha256": h_draft,
                "account_id": "suspect.synthetic@example.org",
                "device_id": "WIN-LAPTOP-09",
            },
        ],
    )

    (tampered_dir / "dropbox_filecache_export.json").write_text(
        json.dumps(
            {
                "provider": "dropbox",
                "synthetic_notice": "[SYNTHETIC] Tampered scenario dataset",
                "events": [
                    {
                        "file_name": "Q4_Financial_Audit.xlsx",
                        "file_path": "/Backup/Finance/Q4_Financial_Audit.xlsx",
                        "operation": "synced",
                        "timestamp": "2026-11-20T08:01:20Z",
                        "file_size": 246100,
                        "content_hash": h_audit_tampered,
                        "user_email": "suspect.synthetic@example.org",
                        "device_id": "WIN-LAPTOP-09",
                    },
                    {
                        "file_name": "Secret_Project_Keys.txt",
                        "file_path": "/Vault/Secret_Project_Keys.txt",
                        "operation": "trashed",
                        "timestamp": "2026-11-20T08:30:45Z",
                        "file_size": 4096,
                        "content_hash": h_keys,
                        "user_email": "suspect.synthetic@example.org",
                        "device_id": "UNKNOWN-VM-77",
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    _write_csv(
        tampered_dir / "dropbox_duplicate_log.csv",
        [
            {
                "file_name": "Board_Minutes_2026.pdf",
                "file_path": "/Governance/Board_Minutes_2026.pdf",
                "event_type": "upload",
                "timestamp": "2026-11-20T09:10:00Z",
                "file_size": 88200,
                "sha256": h_board,
                "account_id": "suspect.synthetic@example.org",
                "device_id": "WIN-LAPTOP-09",
            },
            {
                "file_name": "Board_Minutes_2026.pdf",
                "file_path": "/Governance/Board_Minutes_2026.pdf",
                "event_type": "upload",
                "timestamp": "2026-11-20T09:10:00Z",
                "file_size": 91450,
                "sha256": h_board,
                "account_id": "suspect.synthetic@example.org",
                "device_id": "WIN-LAPTOP-09",
            },
        ],
    )

    (tampered_dir / "onedrive_odl_parsed.log").write_text(
        "\n".join(
            [
                "# [SYNTHETIC] Microsoft OneDrive Local Sync Client Log Export",
                '2026-11-20T10:00:00Z [INFO] file_name="Merger_Memo.docx" file_path="/OneDrive/Legal/Merger_Memo.docx" operation=synced file_size=98304 sha256=' + h_memo + ' account_id=suspect.synthetic@example.org device_id=WIN-LAPTOP-09',
                '2026-11-20T10:15:00Z [WARN] file_name="Payroll_Summary.csv" file_path="/OneDrive/HR/Payroll_Summary.csv" operation=metadata_change file_size=42100 sha256=' + h_payroll + ' account_id=suspect.synthetic@example.org device_id=WIN-LAPTOP-09',
                '2026-11-20T10:25:00Z [ERROR] file_name="R_and_D_Budget.xlsx" file_path="/OneDrive/Finance/R_and_D_Budget.xlsx" operation=sync_conflict file_size=185000 account_id=suspect.synthetic@example.org device_id=WIN-LAPTOP-09',
            ]
        ),
        encoding="utf-8",
    )

    _write_sqlite(
        tampered_dir / "icloud_bird_server.db",
        "icloud_clouddocs_events",
        [
            {
                "file_name": "Merger_Memo.docx",
                "file_path": "/iCloud Drive/Legal/Merger_Memo.docx",
                "event_type": "synced",
                "timestamp": "2026-11-20T10:08:00Z",
                "file_size": 98304,
                "sha256": h_memo,
                "account_id": "suspect.synthetic@example.org",
                "device_id": "MACBOOK-PRO-02",
            },
            {
                "file_name": "Payroll_Summary.csv",
                "file_path": "/iCloud Drive/HR/Payroll_Summary.csv",
                "event_type": "synced",
                "timestamp": "2026-11-20T10:14:30Z",
                "file_size": 41200,
                "sha256": h_payroll,
                "account_id": "suspect.synthetic@example.org",
                "device_id": "MACBOOK-PRO-02",
            },
        ],
    )

    # Unsupported binary blob to prove honest metadata preservation fallback
    (tampered_dir / "cloud_blob_cache.bin").write_bytes(b"\x89QCCF\x00\x01\x02SYNTHETIC_UNSUPPORTED_BLOB_DATA\xff\xfe")

    ground_truth = {
        "synthetic_notice": "[SYNTHETIC] Ground truth annotations for experimental evaluation",
        "scenarios": [
            {
                "scenario_id": "SCN-01",
                "name": "Normal synchronization",
                "dataset": "clean_baseline",
                "expected_positive": False,
                "expected_rules": [],
                "description": "Coherent multi-provider sync across Google Drive, Dropbox, OneDrive, and iCloud with matching hashes and aligned timestamps.",
            },
            {
                "scenario_id": "SCN-02",
                "name": "File modification & Hash mismatch",
                "file_name": "Q4_Financial_Audit.xlsx",
                "expected_positive": True,
                "expected_rules": ["RULE_HASH_MISMATCH"],
                "description": "Google Drive and Dropbox report different SHA-256 hashes and file sizes for Q4_Financial_Audit.xlsx.",
            },
            {
                "scenario_id": "SCN-03",
                "name": "Timestamp shift",
                "file_name": "Merger_Memo.docx",
                "expected_positive": True,
                "expected_rules": ["RULE_TIMESTAMP_CONFLICT"],
                "description": "Identical SHA-256 hash shows a 480-second shift between OneDrive and iCloud.",
            },
            {
                "scenario_id": "SCN-04",
                "name": "Artifact deletion",
                "file_name": "Secret_Project_Keys.txt",
                "expected_positive": True,
                "expected_rules": ["RULE_DELETION_INDICATOR", "RULE_CONTRADICTORY_EVENTS"],
                "description": "Uploaded on Google Drive and trashed on Dropbox 45 seconds later.",
            },
            {
                "scenario_id": "SCN-05",
                "name": "Duplicate records",
                "file_name": "Board_Minutes_2026.pdf",
                "expected_positive": True,
                "expected_rules": ["RULE_CONTRADICTORY_EVENTS"],
                "description": "Duplicate timestamped records with conflicting file sizes in Dropbox CSV.",
            },
            {
                "scenario_id": "SCN-06",
                "name": "Conflicting metadata",
                "file_name": "Payroll_Summary.csv",
                "expected_positive": True,
                "expected_rules": ["RULE_METADATA_ANOMALY"],
                "description": "Metadata change event and diverging size without modification event.",
            },
            {
                "scenario_id": "SCN-07",
                "name": "Inconsistent sync records & Missing evidence",
                "file_name": "R_and_D_Budget.xlsx",
                "expected_positive": True,
                "expected_rules": ["RULE_SYNC_INCONSISTENCY"],
                "description": "OneDrive reports sync_conflict with missing hash metadata.",
            },
            {
                "scenario_id": "SCN-08",
                "name": "Mixed-provider event correlation & gap",
                "file_name": "Acquisition_Draft.docx",
                "expected_positive": True,
                "expected_rules": ["RULE_CROSS_PROVIDER_GAP"],
                "description": "Modified in Google Drive without corresponding records across active providers for same account.",
            },
            {
                "scenario_id": "SCN-09",
                "name": "Post-ingestion vault hash mismatch & manifest integrity",
                "file_name": "vault_integrity_test",
                "expected_positive": True,
                "expected_rules": ["RULE_HASH_MISMATCH", "RULE_MANIFEST_FAILURE"],
                "description": "Controlled post-ingestion file & manifest modification test verified via SHA-256 and ML-DSA.",
            },
        ],
    }
    gt_path.write_text(json.dumps(ground_truth, indent=2), encoding="utf-8")

    # ---------------- ADVERSARIAL SUITE (6 categories + correlation traps) ----------------
    h_nda = "2233445566778899aabbccddeeff00112233445566778899aabbccddeeff0011"
    h_inv = "33445566778899aabbccddeeff00112233445566778899aabbccddeeff001122"
    h_notes = "445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233"
    h_ledger = "5566778899aabbccddeeff00112233445566778899aabbccddeeff0011223344"
    h_plan = "66778899aabbccddeeff00112233445566778899aabbccddeeff001122334455"
    h_status_a = "778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566"
    h_status_b = "8899aabbccddeeff00112233445566778899aabbccddeeff0011223344556677"

    _write_sqlite(
        adv_dir / "google_drive_adversarial.db",
        "drive_cloud_graph",
        [
            {
                "file_name": "Contract_NDA.pdf",
                "file_path": "/Legal/Contract_NDA.pdf",
                "event_type": "upload",
                "timestamp": "2026-11-25T14:00:00Z",
                "file_size": 120400,
                "sha256": h_nda,
                "account_id": "exec.synthetic@example.org",
                "device_id": "WIN-EXEC-01",
            },
            {
                "file_name": "Audit_Working_Notes.txt",
                "file_path": "/Audit/Audit_Working_Notes.txt",
                "event_type": "upload",
                "timestamp": "2026-11-25T15:00:00Z",
                "file_size": 8192,
                "sha256": h_notes,
                "account_id": "exec.synthetic@example.org",
                "device_id": "WIN-EXEC-01",
            },
            {
                "file_name": "Quarterly_Plan.pptx",
                "file_path": "/Strategy/Quarterly_Plan.pptx",
                "event_type": "upload",
                "timestamp": "2026-11-25T16:00:00Z",
                "file_size": 180000,
                "sha256": h_plan,
                "account_id": "exec.synthetic@example.org",
                "device_id": "WIN-EXEC-01",
            },
            {
                "file_name": "Status_Report.pdf",
                "file_path": "/DeptA/Status_Report.pdf",
                "event_type": "upload",
                "timestamp": "2026-11-25T17:00:00Z",
                "file_size": 102400,
                "sha256": h_status_a,
                "account_id": "alice.synthetic@example.org",
                "device_id": "WIN-EXEC-01",
            },
        ],
    )

    (adv_dir / "dropbox_adversarial.json").write_text(
        json.dumps(
            {
                "provider": "dropbox",
                "synthetic_notice": "[SYNTHETIC] Adversarial test dataset",
                "events": [
                    {
                        "file_name": "Contract_NDA.pdf",
                        "file_path": "/Legal/Contract_NDA.pdf",
                        "operation": "modified",
                        "timestamp": "2026-11-25T13:45:00Z",  # -900s causal inversion (timestomping indicator)
                        "file_size": 120400,
                        "content_hash": h_nda,
                        "user_email": "exec.synthetic@example.org",
                        "device_id": "WIN-EXEC-01",
                    },
                    {
                        "file_name": "Audit_Working_Notes.txt",
                        "file_path": "/Audit/Audit_Working_Notes.txt",
                        "operation": "trashed",
                        "timestamp": "2026-11-25T15:00:40Z",
                        "file_size": 8192,
                        "content_hash": h_notes,
                        "user_email": "exec.synthetic@example.org",
                        "device_id": "UNKNOWN-VM-99",
                    },
                    {
                        "file_name": "Status_Report.pdf",
                        "file_path": "/DeptB/Status_Report.pdf",
                        "operation": "upload",
                        "timestamp": "2026-11-25T17:01:10Z",  # 70s apart, same name, DIFFERENT file/hash/size/user
                        "file_size": 28400,
                        "content_hash": h_status_b,
                        "user_email": "bob.synthetic@example.org",
                        "device_id": "MAC-DEV-08",
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    _write_csv(
        adv_dir / "dropbox_duplicate_injection.csv",
        [
            {
                "file_name": "Treasury_Ledger.csv",
                "file_path": "/Finance/Treasury_Ledger.csv",
                "event_type": "upload",
                "timestamp": "2026-11-25T15:30:00Z",
                "file_size": 51200,
                "sha256": h_ledger,
                "account_id": "exec.synthetic@example.org",
                "device_id": "WIN-EXEC-01",
            },
            {
                "file_name": "Treasury_Ledger.csv",
                "file_path": "/Finance/Treasury_Ledger.csv",
                "event_type": "upload",
                "timestamp": "2026-11-25T15:30:00Z",
                "file_size": 54900,
                "sha256": h_ledger,
                "account_id": "exec.synthetic@example.org",
                "device_id": "WIN-EXEC-01",
            },
        ],
    )

    (adv_dir / "onedrive_adversarial.log").write_text(
        "\n".join(
            [
                "# [SYNTHETIC] Adversarial OneDrive ODL Log",
                f'2026-11-25T16:01:35Z [INFO] file_name="Quarterly_Plan.pptx" file_path="/OneDrive/Strategy/Quarterly_Plan.pptx" operation=synced file_size=180000 sha256={h_plan} account_id=exec.synthetic@example.org device_id=WIN-EXEC-01',
                f'2026-11-25T16:20:00Z [WARN] file_name="Vendor_Invoice.pdf" file_path="/OneDrive/AP/Vendor_Invoice.pdf" operation=metadata_change file_size=64000 sha256={h_inv} account_id=exec.synthetic@example.org device_id=WIN-EXEC-01',
            ]
        ),
        encoding="utf-8",
    )

    _write_sqlite(
        adv_dir / "icloud_adversarial.db",
        "icloud_client_items",
        [
            {
                "file_name": "Vendor_Invoice.pdf",
                "file_path": "/iCloud Drive/AP/Vendor_Invoice.pdf",
                "event_type": "synced",
                "timestamp": "2026-11-25T16:20:45Z",
                "file_size": 72150,  # Divergent spoofed size with identical hash
                "sha256": h_inv,
                "account_id": "exec.synthetic@example.org",
                "device_id": "MAC-EXEC-02",
            },
            {
                "file_name": "Client_Intake_Partial.docx",
                "file_path": "/iCloud Drive/Intake/Client_Intake_Partial.docx",
                "event_type": "synced",
                "timestamp": "2026-11-25T18:00:00Z",
                "file_size": 31200,
                "sha256": None,  # Incomplete collection: missing content hash
                "account_id": "exec.synthetic@example.org",
                "device_id": "MAC-EXEC-02",
            },
        ],
    )

    adversarial_gt = {
        "synthetic_notice": "[SYNTHETIC] Adversarial ground truth covering 6 attack/benign/collection categories and correlation baseline traps",
        "tamper_scenarios": [
            {
                "scenario_id": "ADV-01",
                "category": "timestamp_modification",
                "file_name": "Contract_NDA.pdf",
                "expected_positive": True,
                "expected_classification": "possible_anti_forensic_manipulation",
                "expected_rules": ["RULE_TIMESTOMPING_INDICATOR"],
                "description": "Dropbox modification timestamp backdated 900s prior to Google Drive upload for identical SHA-256.",
            },
            {
                "scenario_id": "ADV-02",
                "category": "metadata_spoofing",
                "file_name": "Vendor_Invoice.pdf",
                "expected_positive": True,
                "expected_classification": "possible_anti_forensic_manipulation",
                "expected_rules": ["RULE_METADATA_ANOMALY"],
                "description": "Metadata_change event and diverging reported sizes (64000 vs 72150) while claiming identical SHA-256.",
            },
            {
                "scenario_id": "ADV-03",
                "category": "deletion",
                "file_name": "Audit_Working_Notes.txt",
                "expected_positive": True,
                "expected_classification": "possible_anti_forensic_manipulation",
                "expected_rules": ["RULE_DELETION_INDICATOR", "RULE_CONTRADICTORY_EVENTS"],
                "description": "Uploaded on Google Drive and trashed 40s later from UNKNOWN-VM-99 on Dropbox.",
            },
            {
                "scenario_id": "ADV-04",
                "category": "duplicate_injection",
                "file_name": "Treasury_Ledger.csv",
                "expected_positive": True,
                "expected_classification": "conflicting_evidence",
                "expected_rules": ["RULE_CONTRADICTORY_EVENTS"],
                "description": "Injected duplicate records at identical timestamp with conflicting file sizes.",
            },
            {
                "scenario_id": "ADV-05",
                "category": "benign_sync_delay",
                "file_name": "Quarterly_Plan.pptx",
                "expected_positive": False,
                "expected_classification": "none",
                "expected_rules": [],
                "description": "Benign 95s cross-provider sync propagation delay with matching hash, size, device, and monotonic order (negative control).",
            },
            {
                "scenario_id": "ADV-06",
                "category": "incomplete_collection",
                "file_name": "Client_Intake_Partial.docx",
                "expected_positive": True,
                "expected_classification": "missing_evidence",
                "expected_rules": ["RULE_MISSING_ARTIFACT"],
                "description": "Partial client log missing content hash telemetry.",
            },
        ],
        "correlation_pairs": [
            {
                "pair_id": "CP-01",
                "file_name": "Contract_NDA.pdf",
                "provider_a": "google_drive",
                "provider_b": "dropbox",
                "expected_same_file_match": True,
                "note": "Identical SHA-256 & size despite 900s backdated timestamp (naive baseline misses due to >300s window).",
            },
            {
                "pair_id": "CP-02",
                "file_name": "Quarterly_Plan.pptx",
                "provider_a": "google_drive",
                "provider_b": "onedrive",
                "expected_same_file_match": True,
                "note": "Benign 95s cross-provider sync with identical hash, size, device, and account.",
            },
            {
                "pair_id": "CP-03",
                "file_name": "Vendor_Invoice.pdf",
                "provider_a": "onedrive",
                "provider_b": "icloud",
                "expected_same_file_match": True,
                "note": "Same content hash across OneDrive and iCloud despite metadata size discrepancy.",
            },
            {
                "pair_id": "CP-04",
                "file_name": "Status_Report.pdf",
                "provider_a": "google_drive",
                "provider_b": "dropbox",
                "expected_same_file_match": False,
                "note": "Adversarial filename collision trap: same name & 70s window, but different hashes, sizes (102400 vs 28400), devices, and users.",
            },
            {
                "pair_id": "CP-05",
                "file_name": "Audit_Working_Notes.txt",
                "provider_a": "google_drive",
                "provider_b": "dropbox",
                "expected_same_file_match": True,
                "note": "Same file hash across upload and deletion trace.",
            },
        ],
    }
    adv_gt_path.write_text(json.dumps(adversarial_gt, indent=2), encoding="utf-8")

    docs_path.write_text(DATASET_DOCS, encoding="utf-8")
    return {
        "status": "generated" if not force_reset else "reset",
        "sample_dir": str(SAMPLE_DATASET_DIR),
        "clean_dir": str(clean_dir),
        "tampered_dir": str(tampered_dir),
        "adv_dir": str(adv_dir),
    }
