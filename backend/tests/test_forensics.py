"""Comprehensive automated test suite for the Quantum-Secure Cross-Provider Cloud Forensics backend."""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import MANIFESTS_DIR, REPORTS_DIR, VAULT_DIR
from app.database import init_db
from app.main import app
from app.services.correlator import evaluate_artifact_pair
from app.services.pqc_crypto import ALGORITHMS
from app.services.sample_data import ensure_sample_datasets


@pytest.fixture(scope="module")
def client() -> TestClient:
    init_db()
    ensure_sample_datasets(force_reset=True)
    with TestClient(app) as c:
        yield c


def test_health_and_system_info(client: TestClient) -> None:
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert r.json()["offline_mode"] is True

    sys_info = client.get("/api/system-info")
    assert sys_info.status_code == 200
    assert "ML-DSA" in sys_info.json()["pqc_backend"]


def test_correlation_guardrail_filename_alone_never_proves_same_file() -> None:
    """Matching file names alone without hash, size, or timestamp proximity must NOT produce 'Matching artifact'."""
    a = {
        "artifact_id": "A1",
        "provider": "google_drive",
        "file_name": "report.pdf",
        "file_path": "/a/report.pdf",
        "event_type": "upload",
        "event_timestamp": "2026-11-01T10:00:00+00:00",
        "file_size": None,
        "file_hash": None,
        "device_id": None,
        "account_id": None,
    }
    b = {
        "artifact_id": "B1",
        "provider": "dropbox",
        "file_name": "report.pdf",
        "file_path": "/b/report.pdf",
        "event_type": "download",
        "event_timestamp": "2026-11-05T10:00:00+00:00",
        "file_size": None,
        "file_hash": None,
        "device_id": None,
        "account_id": None,
    }
    rel, exp, matched = evaluate_artifact_pair(
        a,
        b,
        {"timestamp_proximity_seconds": 300, "near_timestamp_seconds": 3600, "size_tolerance_bytes": 128, "min_correlation_score": 35.0},
    )
    assert matched == ["file_name"]
    assert rel == "Weak correlation"
    assert any("Matching file names alone" in w for w in exp["weakening_evidence"])


def test_unsupported_binary_preserved_without_fake_events(client: TestClient) -> None:
    res = client.post("/api/cases", json={"title": "Test Binary Preservation", "investigator": "Tester"})
    assert res.status_code == 200
    cid = res.json()["case_id"]
    try:
        files = [("files", ("random_opaque.bin", b"\x00\x01\x02\x03OPAQUE_DATA", "application/octet-stream"))]
        ing = client.post(f"/api/cases/{cid}/ingest/files", data={"provider": "auto"}, files=files)
        assert ing.status_code == 200
        body = ing.json()
        assert body["ingested_count"] == 1
        assert body["artifacts_extracted"] == 0
        assert body["evidence"][0]["extraction_status"] == "unsupported_preserved"

        arts = client.get(f"/api/cases/{cid}/artifacts").json()
        assert arts == []
    finally:
        client.delete(f"/api/cases/{cid}")


def test_zip_ingestion_and_zip_slip_rejection(client: TestClient) -> None:
    res = client.post("/api/cases", json={"title": "ZIP Test Case", "investigator": "Tester"})
    cid = res.json()["case_id"]
    try:
        # Valid ZIP
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "dropbox_log.json",
                json.dumps(
                    {
                        "provider": "dropbox",
                        "events": [
                            {
                                "file_name": "budget.xlsx",
                                "file_path": "/Finance/budget.xlsx",
                                "event_type": "upload",
                                "timestamp": "2026-11-10T12:00:00Z",
                                "file_size": 1024,
                                "sha256": "abcd" * 16,
                            }
                        ],
                    }
                ),
            )
        buf.seek(0)
        r_ok = client.post(
            f"/api/cases/{cid}/ingest/zip",
            data={"provider": "auto"},
            files={"archive": ("evidence.zip", buf.getvalue(), "application/zip")},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["artifacts_extracted"] == 1

        # Malicious zip-slip path traversal archive
        bad_buf = io.BytesIO()
        with zipfile.ZipFile(bad_buf, "w") as zf:
            zf.writestr("../../evil.txt", "traversal")
        r_bad = client.post(
            f"/api/cases/{cid}/ingest/zip",
            data={"provider": "auto"},
            files={"archive": ("evil.zip", bad_buf.getvalue(), "application/zip")},
        )
        assert r_bad.status_code == 400
    finally:
        client.delete(f"/api/cases/{cid}")


def test_full_end_to_end_forensic_workflow_integrity_pqc_and_reports(client: TestClient) -> None:
    # 1. Create case & ingest tampered synthetic dataset
    c_res = client.post(
        "/api/cases",
        json={"title": "E2E Tampered Investigation", "description": "Synthetic verification", "investigator": "Alice"},
    )
    assert c_res.status_code == 200
    cid = c_res.json()["case_id"]

    try:
        s_res = client.post(f"/api/cases/{cid}/ingest/sample", json={"dataset_variant": "tampered_scenario"})
        assert s_res.status_code == 200
        s_data = s_res.json()
        assert s_data["ingestion"]["ingested_count"] == 6
        assert s_data["ingestion"]["artifacts_extracted"] >= 10
        assert s_data["correlation_count"] >= 3
        assert s_data["finding_count"] >= 6

        # 2. Verify SHA-256 integrity (all should start Verified)
        ver_res = client.post(f"/api/cases/{cid}/integrity/verify")
        assert ver_res.status_code == 200
        assert ver_res.json()["summary"]["Verified"] == 6
        assert ver_res.json()["summary"]["Modified"] == 0

        # 3. Check timeline & filters
        tl_all = client.get(f"/api/cases/{cid}/timeline").json()
        assert len(tl_all) >= 10
        tl_conflicts = client.get(f"/api/cases/{cid}/timeline", params={"event_type": "timestamp_conflict"}).json()
        assert len(tl_conflicts) >= 1

        # 4. Check findings & explainable confidence structure
        findings_resp = client.get(f"/api/cases/{cid}/findings").json()
        rules_seen = {f["detection_rule"] for f in findings_resp["findings"]}
        assert "RULE_HASH_MISMATCH" in rules_seen
        assert "RULE_TIMESTAMP_CONFLICT" in rules_seen
        assert "RULE_DELETION_INDICATOR" in rules_seen
        assert "RULE_CONTRADICTORY_EVENTS" in rules_seen
        for f in findings_resp["findings"]:
            assert "rule_contributions" in f["confidence_explanation"]
            assert "limitations" in f["confidence_explanation"]

        # 5. Sign manifest with real FIPS 204 ML-DSA-65
        sign_res = client.post(f"/api/cases/{cid}/pqc/sign", json={"algorithm": "ML-DSA-65"})
        assert sign_res.status_code == 200
        sign_body = sign_res.json()
        assert sign_body["verification_status"] == "VALID"
        assert sign_body["public_key_bytes"] == 1952
        assert sign_body["signature_bytes"] == 3309

        # 6. Verify signature passes cleanly before tamper
        verify_ok = client.post(f"/api/cases/{cid}/pqc/verify")
        assert verify_ok.status_code == 200
        assert verify_ok.json()["verification_status"] == "VALID"
        assert verify_ok.json()["crypto_valid"] is True

        # 7. Generate HTML and PDF forensic reports while manifest is VALID
        rpt_res = client.post(
            f"/api/cases/{cid}/reports",
            json={"investigator_name": "Alice", "organization": "Lab", "notes": "Automated E2E test"},
        )
        assert rpt_res.status_code == 200
        rpt_id = rpt_res.json()["report_id"]

        html_dl = client.get(f"/api/reports/{rpt_id}/download/html")
        assert html_dl.status_code == 200
        assert "Quantum-Secure Cross-Provider Cloud Forensic Report" in html_dl.text

        pdf_dl = client.get(f"/api/reports/{rpt_id}/download/pdf")
        assert pdf_dl.status_code == 200
        assert pdf_dl.content.startswith(b"%PDF-")

        # 8. Simulate manifest tamper on disk & confirm ML-DSA rejects it
        tamper_res = client.post(f"/api/cases/{cid}/pqc/simulate-tamper")
        assert tamper_res.status_code == 200
        assert tamper_res.json()["crypto_valid"] is False
        assert tamper_res.json()["verification_status"] == "INVALID_SIGNATURE"

        # 9. Simulate vault modification & confirm SHA-256 integrity detects Modified
        ev_list = client.get(f"/api/cases/{cid}/evidence").json()
        target_ev = ev_list[0]["evidence_id"]
        sim_res = client.post(f"/api/cases/{cid}/integrity/simulate", json={"evidence_id": target_ev, "mode": "append_byte"})
        assert sim_res.status_code == 200
        assert sim_res.json()["summary"]["Modified"] >= 1

        # 10. Dashboard reflects real DB data
        dash = client.get("/api/dashboard", params={"case_id": cid}).json()
        assert dash["metrics"]["integrity_failures"] >= 1
        assert dash["metrics"]["investigation_findings"] >= 6
    finally:
        client.delete(f"/api/cases/{cid}")


def test_research_evaluation_runs_and_measures_real_metrics(client: TestClient) -> None:
    res = client.post("/api/evaluation/run")
    assert res.status_code == 200
    body = res.json()
    s = body["summary"]
    assert s["precision"] >= 0.8
    assert s["recall"] >= 0.8
    assert s["f1_score"] >= 0.8
    assert s["artifacts_analyzed"] >= 15
    assert len(body["scenarios"]) == 9
    assert len(body["pqc_benchmarks"]) == 3
    for b in body["pqc_benchmarks"]:
        assert b["verified_ok"] is True
        assert b["keygen_ms"] > 0
        assert b["sign_ms"] > 0
        assert b["verify_ms"] > 0
