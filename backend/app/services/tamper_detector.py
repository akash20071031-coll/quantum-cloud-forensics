"""Rule-based tamper and forensic inconsistency detection engine."""
from __future__ import annotations

import json
import uuid
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..database import db_session, get_settings, log_activity, rows_to_dicts, utc_now_iso
from .scoring import build_explainable_score

TAMPER_CAVEAT = (
    "Investigative Indicator Caveat: Detected anomalies, missing artifacts, or timestamp discrepancies "
    "are investigative indicators requiring corroboration—NOT conclusive proof of malicious tampering."
)


CLASSIFICATIONS = (
    "integrity_failure",
    "missing_evidence",
    "conflicting_evidence",
    "suspicious_timestamp_inconsistency",
    "possible_anti_forensic_manipulation",
)


def _parse_dt(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _insert_finding(
    conn: Any,
    case_id: str,
    severity: str,
    finding_classification: str,
    affected_artifact: str,
    detection_rule: str,
    reason: str,
    supporting: List[str],
    conflicting: List[str],
    explanation: Dict[str, Any],
    uncertainty_note: str,
    recommended_action: str,
    created_at: str,
) -> Dict[str, Any]:
    finding_id = f"FND-{uuid.uuid4().hex[:8].upper()}"
    conn.execute(
        """
        INSERT INTO tamper_findings (
            finding_id, case_id, severity, finding_classification, affected_artifact, detection_rule,
            reason, supporting_evidence_json, conflicting_evidence_json,
            confidence_score, confidence_explanation_json, uncertainty_note,
            recommended_action, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            finding_id,
            case_id,
            severity,
            finding_classification,
            affected_artifact,
            detection_rule,
            reason,
            json.dumps(supporting),
            json.dumps(conflicting),
            explanation["overall_score"],
            json.dumps(explanation),
            uncertainty_note,
            recommended_action,
            created_at,
        ),
    )
    return {
        "finding_id": finding_id,
        "severity": severity,
        "finding_classification": finding_classification,
        "affected_artifact": affected_artifact,
        "detection_rule": detection_rule,
        "reason": reason,
        "supporting_evidence": supporting,
        "conflicting_evidence": conflicting,
        "confidence_score": explanation["overall_score"],
        "confidence_explanation": explanation,
        "uncertainty_note": uncertainty_note,
        "recommended_action": recommended_action,
        "created_at": created_at,
    }


def detect_tampering_and_inconsistencies(case_id: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Run all 9 forensic consistency and tamper-indicator rules for a case."""
    settings = get_settings(db_path)
    conflict_window_sec = int(settings.get("tamper_timestamp_conflict_seconds", 120))
    prox_sec = int(settings.get("timestamp_proximity_seconds", 300))
    now = utc_now_iso()
    findings: List[Dict[str, Any]] = []

    with db_session(db_path) as conn:
        evidence_files = rows_to_dicts(
            conn.execute("SELECT * FROM evidence_files WHERE case_id = ?", (case_id,)).fetchall()
        )
        artifacts = rows_to_dicts(
            conn.execute("SELECT * FROM normalized_artifacts WHERE case_id = ?", (case_id,)).fetchall()
        )
        pqc_sigs = rows_to_dicts(
            conn.execute("SELECT * FROM pqc_signatures WHERE case_id = ? ORDER BY signed_at DESC", (case_id,)).fetchall()
        )
        manifests = rows_to_dicts(
            conn.execute("SELECT * FROM manifests WHERE case_id = ? ORDER BY version DESC", (case_id,)).fetchall()
        )
        conn.execute("DELETE FROM tamper_findings WHERE case_id = ?", (case_id,))
        conn.execute(
            "DELETE FROM timeline_events WHERE case_id = ? AND event_type = 'timestamp_conflict'",
            (case_id,),
        )

        # Rule 1 & 2: Vault evidence file hash mismatches and missing files
        for ev in evidence_files:
            if ev["integrity_status"] == "Modified":
                exp = build_explainable_score(
                    contributions=[
                        {"rule": "VAULT_SHA256_MISMATCH", "delta": 90.0, "detail": "Stored vault SHA-256 differs from baseline ingestion hash."}
                    ],
                    supporting_evidence=[
                        f"Initial SHA-256: {ev['sha256_initial']}",
                        f"Latest SHA-256: {ev['sha256_latest']}",
                    ],
                    weakening_evidence=[],
                    missing_information=["Cause of post-ingestion modification (filesystem action vs storage fault) not captured."],
                )
                findings.append(
                    _insert_finding(
                        conn,
                        case_id,
                        "Critical",
                        "integrity_failure",
                        f"{ev['evidence_id']} ({ev['original_filename']})",
                        "RULE_HASH_MISMATCH",
                        "Vaulted evidence file SHA-256 hash changed after initial forensic ingestion.",
                        [f"Baseline hash: {ev['sha256_initial']}", f"Current hash: {ev['sha256_latest']}"],
                        [f"File size: {ev['file_size']} bytes"],
                        exp,
                        "Post-ingestion modification indicates vault alteration or storage corruption; pre-collection state cannot be inferred from hash alone.",
                        "Quarantine the altered vault file, preserve filesystem audit logs, and re-acquire from read-only forensic image.",
                        now,
                    )
                )
            elif ev["integrity_status"] == "Missing":
                exp = build_explainable_score(
                    contributions=[
                        {"rule": "VAULT_FILE_MISSING", "delta": 85.0, "detail": "Expected evidence file absent from vault path."}
                    ],
                    supporting_evidence=[f"Expected path: {ev['vault_path']}", f"Recorded SHA-256: {ev['sha256_initial']}"],
                    weakening_evidence=[],
                    missing_information=["Whether deletion was accidental or intentional is unknown from vault state alone."],
                )
                findings.append(
                    _insert_finding(
                        conn,
                        case_id,
                        "Critical",
                        "missing_evidence",
                        f"{ev['evidence_id']} ({ev['original_filename']})",
                        "RULE_MISSING_ARTIFACT",
                        "Expected evidence file recorded in case database/manifest is missing from the vault.",
                        [f"Database record {ev['evidence_id']} references missing file."],
                        [],
                        exp,
                        "Absence of a vaulted artifact is an integrity indicator, not direct proof of malicious erasure.",
                        "Check Windows event/file logs and restore original evidence copy from offline backup media.",
                        now,
                    )
                )

        # Rule 9: Manifest integrity failures
        if pqc_sigs:
            latest_sig = pqc_sigs[0]
            if latest_sig["verification_status"] != "VALID":
                exp = build_explainable_score(
                    contributions=[
                        {"rule": "ML_DSA_VERIFICATION_FAILED", "delta": 92.0, "detail": f"PQC signature check returned '{latest_sig['verification_status']}'."}
                    ],
                    supporting_evidence=[latest_sig.get("verification_detail") or "Signature mismatch on canonical manifest."],
                    weakening_evidence=[],
                    missing_information=["Exact actor responsible for manifest or signature alteration."],
                )
                findings.append(
                    _insert_finding(
                        conn,
                        case_id,
                        "Critical",
                        "integrity_failure",
                        f"Manifest {latest_sig['manifest_id']}",
                        "RULE_MANIFEST_FAILURE",
                        f"Post-quantum ({latest_sig['algorithm']}) manifest integrity verification failed ({latest_sig['verification_status']}).",
                        [latest_sig.get("verification_detail", "ML-DSA verify returned False")],
                        [f"Signed at {latest_sig['signed_at']} with key {latest_sig['key_id']}"],
                        exp,
                        "Manifest failure indicates post-signing modification of manifest JSON, signature, or evidence hashes.",
                        "Compare current evidence hashes against archived offline manifest and re-verify key provenance.",
                        now,
                    )
                )
        elif manifests and len(evidence_files) > 0:
            # Check if manifest entries diverge from current evidence_files
            latest_man_entries = {e["evidence_id"]: e for e in json.loads(manifests[0]["entries_json"])}
            current_ids = {ev["evidence_id"] for ev in evidence_files}
            missing_from_current = set(latest_man_entries.keys()) - current_ids
            if missing_from_current:
                exp = build_explainable_score(
                    contributions=[{"rule": "MANIFEST_ENTRY_MISSING", "delta": 80.0, "detail": "Prior manifest entries absent from current inventory."}],
                    supporting_evidence=[f"Missing IDs: {', '.join(sorted(missing_from_current))}"],
                    weakening_evidence=[],
                    missing_information=["Manifest was not yet PQC-signed."],
                )
                findings.append(
                    _insert_finding(
                        conn,
                        case_id,
                        "High",
                        "missing_evidence",
                        f"Manifest {manifests[0]['manifest_id']}",
                        "RULE_MANIFEST_FAILURE",
                        "Prior integrity manifest references evidence IDs no longer present in the case.",
                        [f"Missing evidence IDs: {', '.join(sorted(missing_from_current))}"],
                        [],
                        exp,
                        "Inventory mismatch may result from manual deletion or incomplete case export.",
                        "Reconcile case inventory against prior manifest JSON and re-import missing evidence.",
                        now,
                    )
                )

        # Group artifacts by file_name (case-insensitive) for cross-record & cross-provider checks
        by_name: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for art in artifacts:
            by_name[(art.get("file_name") or "").strip().lower()].append(art)

        all_providers = sorted({a["provider"] for a in artifacts if a.get("provider") != "generic"})

        for fname, group in by_name.items():
            if not fname:
                continue

            # Rule 1 (Artifact-level hash mismatch): same file_name & close timestamps, conflicting hashes
            hashes = {a["file_hash"] for a in group if a.get("file_hash")}
            if len(hashes) > 1:
                exp = build_explainable_score(
                    contributions=[
                        {"rule": "MULTI_HASH_SAME_FILENAME", "delta": 62.0, "detail": f"{len(hashes)} distinct file hashes observed for '{fname}'."},
                        {"rule": "AMBIGUITY_PENALTY", "delta": -10.0, "detail": "Different hashes could reflect legitimate edits vs tampering."},
                    ],
                    supporting_evidence=[f"Observed hashes: {', '.join(h[:12] + '...' for h in sorted(hashes))}"],
                    weakening_evidence=["Legitimate unlogged file edits between sync cycles can also produce distinct hashes."],
                    missing_information=["Full version history / block-level diffs not present in local client artifacts."],
                )
                findings.append(
                    _insert_finding(
                        conn,
                        case_id,
                        "High",
                        "conflicting_evidence",
                        group[0]["file_name"],
                        "RULE_HASH_MISMATCH",
                        f"Multiple conflicting content hashes detected across artifacts sharing filename '{group[0]['file_name']}'.",
                        [f"{a['provider']} ({a['artifact_id']}): hash={a['file_hash'][:12]}... at {a['event_timestamp']}" for a in group if a.get("file_hash")],
                        [f"Providers involved: {', '.join(sorted({a['provider'] for a in group}))}"],
                        exp,
                        "Differing hashes may indicate either legitimate file modification or unrecorded replacement/tampering.",
                        "Inspect timeline sequence around hash transition and verify local file version history.",
                        now,
                    )
                )

            # Rule 3: Conflicting timestamps & anti-forensic causal inversion / timestomping
            by_hash: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
            for a in group:
                if a.get("file_hash"):
                    by_hash[a["file_hash"]].append(a)
            for hval, hgroup in by_hash.items():
                dts = [(a, _parse_dt(a.get("event_timestamp"))) for a in hgroup]
                valid_dts = [(a, dt) for a, dt in dts if dt is not None]
                if len(valid_dts) >= 2:
                    valid_dts.sort(key=lambda x: x[1])
                    earliest_art, earliest_dt = valid_dts[0]
                    latest_art, latest_dt = valid_dts[-1]
                    spread = (latest_dt - earliest_dt).total_seconds()

                    # Causal inversion check: e.g., modification/deletion/sync recorded BEFORE upload for identical content hash
                    uploads = [(a, dt) for a, dt in valid_dts if a["event_type"] == "upload"]
                    if uploads:
                        upload_art, upload_dt = uploads[0]
                        earlier_non_uploads = [
                            (a, dt) for a, dt in valid_dts
                            if a["artifact_id"] != upload_art["artifact_id"]
                            and a["event_type"] in {"modification", "deletion_indicator", "synchronization"}
                            and (upload_dt - dt).total_seconds() > 60
                        ]
                        if earlier_non_uploads:
                            inv_art, inv_dt = earlier_non_uploads[0]
                            inv_delta = int((upload_dt - inv_dt).total_seconds())
                            exp_ts = build_explainable_score(
                                contributions=[
                                    {"rule": "CAUSAL_TIMESTAMP_INVERSION", "delta": 76.0, "detail": f"{inv_art['event_type']} precedes upload by {inv_delta}s for identical hash."},
                                    {"rule": "CLOCK_DRIFT_CHECK", "delta": -10.0, "detail": "Cross-device clock skew could partially account for inversion."},
                                ],
                                supporting_evidence=[
                                    f"Earlier {inv_art['event_type']}: {inv_art['provider']} at {inv_art['event_timestamp']} ({inv_art['timestamp_source']})",
                                    f"Later upload: {upload_art['provider']} at {upload_art['event_timestamp']} ({upload_art['timestamp_source']})",
                                ],
                                weakening_evidence=["Uncalibrated endpoint device clocks can invert apparent cross-device ordering."],
                                missing_information=["NTP offset logs and host filesystem $FILE_NAME creation timestamps."],
                            )
                            findings.append(
                                _insert_finding(
                                    conn,
                                    case_id,
                                    "High",
                                    "possible_anti_forensic_manipulation",
                                    f"{group[0]['file_name']} (hash {hval[:10]}...)",
                                    "RULE_TIMESTOMPING_INDICATOR",
                                    f"Causal timestamp inversion: '{inv_art['event_type']}' ({inv_art['provider']}) precedes 'upload' ({upload_art['provider']}) by {inv_delta}s for identical hash.",
                                    [f"{inv_art['artifact_id']} at {inv_art['event_timestamp']}", f"{upload_art['artifact_id']} at {upload_art['event_timestamp']}"],
                                    [f"Hash: {hval[:16]}..."],
                                    exp_ts,
                                    "Inverse causal ordering is a timestomping or clock-skew indicator, not proof of intentional backdating.",
                                    "Compare NTFS $STANDARD_INFORMATION vs $FILE_NAME or APFS birthtime against local client DB.",
                                    now,
                                )
                            )

                    # Distinguish benign sync propagation delay (upload -> sync within proximity window, same hash & size)
                    is_benign_sync_delay = (
                        earliest_art["event_type"] in {"upload", "download"}
                        and latest_art["event_type"] == "synchronization"
                        and earliest_art.get("file_size") == latest_art.get("file_size")
                        and spread <= max(conflict_window_sec, prox_sec)
                    )
                    if spread > conflict_window_sec and earliest_art["provider"] != latest_art["provider"] and not is_benign_sync_delay:
                        exp = build_explainable_score(
                            contributions=[
                                {"rule": "CROSS_PROVIDER_TS_SKEW", "delta": 58.0, "detail": f"Identical hash {hval[:10]}... has timestamps {int(spread)}s apart."},
                                {"rule": "CLOCK_DRIFT_UNCERTAINTY", "delta": -12.0, "detail": "Local device clock skew or timezone offset could explain part of delta."},
                            ],
                            supporting_evidence=[
                                f"{earliest_art['provider']}: {earliest_art['event_timestamp']} ({earliest_art['timestamp_source']})",
                                f"{latest_art['provider']}: {latest_art['event_timestamp']} ({latest_art['timestamp_source']})",
                            ],
                            weakening_evidence=["Client clock skew, deferred offline sync, or timezone misinterpretation can cause timestamp divergence."],
                            missing_information=["NTP synchronization logs for the host device at event time."],
                        )
                        findings.append(
                            _insert_finding(
                                conn,
                                case_id,
                                "Medium",
                                "suspicious_timestamp_inconsistency",
                                f"{group[0]['file_name']} (hash {hval[:10]}...)",
                                "RULE_TIMESTAMP_CONFLICT",
                                f"Identical content hash shows {int(spread)}s timestamp discrepancy between {earliest_art['provider']} and {latest_art['provider']}.",
                                [f"Delta={int(spread)}s (threshold={conflict_window_sec}s)", f"Hash={hval[:16]}..."],
                                [f"Uncertainty: {earliest_art['timestamp_uncertainty']} vs {latest_art['timestamp_uncertainty']}"],
                                exp,
                                "Timestamp mismatch is an investigative indicator (could be clock skew, delayed sync, or timestomping), not proof of tampering.",
                                "Correlate with OS NTFS/APFS timestamps ($STANDARD_INFORMATION vs $FILE_NAME) and NTP logs.",
                                now,
                            )
                        )
                        # Add explicit timestamp_conflict timeline marker
                        conn.execute(
                            """
                            INSERT INTO timeline_events (
                                event_id, case_id, artifact_id, provider, event_type, severity,
                                event_timestamp, timestamp_source, timestamp_uncertainty,
                                file_name, file_path, description, metadata_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                f"EVT-{uuid.uuid4().hex[:8].upper()}",
                                case_id,
                                latest_art["artifact_id"],
                                f"{earliest_art['provider']}+{latest_art['provider']}",
                                "timestamp_conflict",
                                "High",
                                latest_art["event_timestamp"],
                                "cross_provider_correlation",
                                "high (conflicting provider timestamps)",
                                group[0]["file_name"],
                                latest_art["file_path"],
                                f"Timestamp conflict ({int(spread)}s skew) for '{group[0]['file_name']}' between {earliest_art['provider']} and {latest_art['provider']}",
                                json.dumps({"spread_seconds": int(spread), "hash": hval}),
                            ),
                        )

            # Case B: Missing timestamps or missing hashes (incomplete collection)
            missing_ts_arts = [a for a in group if not a.get("event_timestamp")]
            if missing_ts_arts:
                exp = build_explainable_score(
                    contributions=[{"rule": "MISSING_EVENT_TIMESTAMP", "delta": 45.0, "detail": f"{len(missing_ts_arts)} record(s) lack valid timestamps."}],
                    supporting_evidence=[f"{a['artifact_id']} ({a['provider']}): uncertainty={a['timestamp_uncertainty']}" for a in missing_ts_arts],
                    weakening_evidence=["Some local cache tables omit per-event timestamps by design."],
                    missing_information=["Authoritative event timestamp for affected record(s)."],
                )
                findings.append(
                    _insert_finding(
                        conn,
                        case_id,
                        "Low",
                        "missing_evidence",
                        group[0]["file_name"],
                        "RULE_TIMESTAMP_CONFLICT",
                        f"Missing or unparseable timestamp on {len(missing_ts_arts)} artifact(s) for '{group[0]['file_name']}'.",
                        [f"{a['artifact_id']} from {a['source_file']}" for a in missing_ts_arts],
                        [],
                        exp,
                        "Incomplete timestamps limit chronological certainty but may be normal schema behavior.",
                        "Examine parent SQLite row metadata or adjacent log entries for temporal anchoring.",
                        now,
                    )
                )

            # Rule 4: Duplicate or contradictory events
            seen_sigs: Dict[tuple, List[Dict[str, Any]]] = defaultdict(list)
            for a in group:
                sig_key = (a["provider"], a["event_type"], a.get("event_timestamp"))
                seen_sigs[sig_key].append(a)
            for sig_key, dup_list in seen_sigs.items():
                if len(dup_list) > 1:
                    distinct_sizes = {d.get("file_size") for d in dup_list if d.get("file_size") is not None}
                    distinct_hashes = {d.get("file_hash") for d in dup_list if d.get("file_hash")}
                    is_contradictory_dup = len(distinct_sizes) > 1 or len(distinct_hashes) > 1
                    exp = build_explainable_score(
                        contributions=[
                            {"rule": "DUPLICATE_RECORD", "delta": 48.0 if not is_contradictory_dup else 72.0, "detail": f"{len(dup_list)} identical-key records found."}
                        ],
                        supporting_evidence=[f"{d['artifact_id']} (size={d.get('file_size')}, hash={d.get('file_hash')})" for d in dup_list],
                        weakening_evidence=["Client retry loops can occasionally emit duplicate log lines."] if not is_contradictory_dup else [],
                        missing_information=["Sync daemon internal transaction IDs."],
                    )
                    findings.append(
                        _insert_finding(
                            conn,
                            case_id,
                            "High" if is_contradictory_dup else "Low",
                            "conflicting_evidence",
                            group[0]["file_name"],
                            "RULE_CONTRADICTORY_EVENTS",
                            (
                                f"Contradictory duplicate records at identical timestamp/provider for '{group[0]['file_name']}'."
                                if is_contradictory_dup
                                else f"Duplicate event records ({len(dup_list)}x) detected for '{group[0]['file_name']}'."
                            ),
                            [f"{d['artifact_id']} in {d['source_file']}" for d in dup_list],
                            [f"Sizes={sorted(distinct_sizes)}, Hashes={len(distinct_hashes)}"],
                            exp,
                            "Duplicate logs may stem from retry behavior or log concatenation; contradictory attributes merit closer inspection.",
                            "Inspect raw original_metadata for both records to determine whether one was injected or retried.",
                            now,
                        )
                    )

            # Contradictory upload/sync vs deletion within short window
            deletions = [a for a in group if a["event_type"] == "deletion_indicator"]
            actives = [a for a in group if a["event_type"] in {"upload", "synchronization", "download"}]
            for d_art in deletions:
                d_dt = _parse_dt(d_art.get("event_timestamp"))
                # Rule 7: Possible deletion traces
                exp_del = build_explainable_score(
                    contributions=[{"rule": "DELETION_EVENT_TRACE", "delta": 65.0, "detail": f"Deletion indicator '{d_art['operation_type']}' observed."}],
                    supporting_evidence=[f"{d_art['provider']} artifact {d_art['artifact_id']} at {d_art.get('event_timestamp')}"],
                    weakening_evidence=["User-initiated cleanup or automatic sync pruning also creates deletion indicators."],
                    missing_information=["User intent / interactive session logs."],
                )
                findings.append(
                    _insert_finding(
                        conn,
                        case_id,
                        "Medium",
                        "possible_anti_forensic_manipulation",
                        f"{d_art['file_name']} ({d_art['provider']})",
                        "RULE_DELETION_INDICATOR",
                        f"Possible deletion trace ('{d_art['operation_type']}') detected in {d_art['provider']} evidence.",
                        [f"Source: {d_art['source_file']} | Path: {d_art['file_path']}"],
                        [],
                        exp_del,
                        "Deletion traces indicate file removal/unlinking occurred, not necessarily malicious spoliation.",
                        "Check cloud trash/recycle bin retention artifacts and correlate across other synced providers.",
                        now,
                    )
                )

                for a_art in actives:
                    a_dt = _parse_dt(a_art.get("event_timestamp"))
                    if d_dt and a_dt and abs((d_dt - a_dt).total_seconds()) <= conflict_window_sec:
                        exp_con = build_explainable_score(
                            contributions=[
                                {"rule": "CONFLICTING_LIFECYCLE_OPS", "delta": 74.0, "detail": f"Active '{a_art['event_type']}' and '{d_art['event_type']}' within {int(abs((d_dt - a_dt).total_seconds()))}s."}
                            ],
                            supporting_evidence=[
                                f"{a_art['provider']}: {a_art['event_type']} at {a_art['event_timestamp']}",
                                f"{d_art['provider']}: {d_art['event_type']} at {d_art['event_timestamp']}",
                            ],
                            weakening_evidence=["Rapid user delete-after-upload or sync conflict resolution could explain close events."],
                            missing_information=["Cloud server-side authoritative revision log."],
                        )
                        findings.append(
                            _insert_finding(
                                conn,
                                case_id,
                                "High",
                                "conflicting_evidence",
                                d_art["file_name"],
                                "RULE_CONTRADICTORY_EVENTS",
                                f"Contradictory active sync/upload ({a_art['provider']}) and deletion ({d_art['provider']}) within {conflict_window_sec}s.",
                                [f"{a_art['artifact_id']} vs {d_art['artifact_id']}"],
                                [f"Time delta: {int(abs((d_dt - a_dt).total_seconds()))}s"],
                                exp_con,
                                "Rapid contradictory states warrant verification of multi-device conflict resolution.",
                                "Review device identifiers and sequence numbers for both client databases.",
                                now,
                            )
                        )

            # Rule 5: Unexpected metadata changes / metadata spoofing
            meta_changes = [a for a in group if a["event_type"] == "metadata_change"]
            sizes = {a["file_size"] for a in group if a.get("file_size") is not None}
            mod_events = [a for a in group if a["event_type"] == "modification"]
            if meta_changes or (len(sizes) > 1 and not mod_events):
                same_hash_different_size = len(hashes) == 1 and len(sizes) > 1
                meta_class = "possible_anti_forensic_manipulation" if same_hash_different_size else "conflicting_evidence"
                exp_meta = build_explainable_score(
                    contributions=[
                        {"rule": "METADATA_SIZE_OR_ATTR_ANOMALY", "delta": 70.0 if same_hash_different_size else 64.0, "detail": "Metadata/size divergence detected without matching modification record."}
                    ],
                    supporting_evidence=[
                        f"Observed sizes: {sorted(sizes)}" if sizes else "Explicit metadata_change event recorded",
                        f"Explicit modification events: {len(mod_events)}",
                    ],
                    weakening_evidence=["Provider-specific header/xattr encoding can alter reported size slightly."],
                    missing_information=["Raw file content bytes to confirm payload change."],
                )
                findings.append(
                    _insert_finding(
                        conn,
                        case_id,
                        "High" if same_hash_different_size else "Medium",
                        meta_class,
                        group[0]["file_name"],
                        "RULE_METADATA_ANOMALY",
                        (
                            f"Metadata spoofing indicator: identical content hash reports diverging sizes {sorted(sizes)} for '{group[0]['file_name']}'."
                            if same_hash_different_size
                            else f"Unexpected metadata or file-size variation detected for '{group[0]['file_name']}' without corresponding modification event."
                        ),
                        [f"{a['provider']} ({a['artifact_id']}): size={a.get('file_size')}, op={a['operation_type']}" for a in group],
                        [],
                        exp_meta,
                        "Metadata discrepancies can stem from permission/xattr updates, spoofing, or incomplete sync logging.",
                        "Inspect original_metadata JSON fields (permissions, owner, extended attributes) across records.",
                        now,
                    )
                )

            # Rule 6 & 8: Inconsistent sync records & Evidence gaps between providers
            providers_for_file = sorted({a["provider"] for a in group if a["provider"] != "generic"})
            if len(all_providers) >= 2 and len(providers_for_file) == 1 and any(a["event_type"] in {"upload", "modification", "deletion_indicator"} for a in group):
                # Check if same account/device appears in other providers too
                acct_set = {a["account_id"] for a in group if a.get("account_id")}
                other_providers_same_acct = sorted(
                    {
                        art["provider"]
                        for art in artifacts
                        if art["provider"] not in providers_for_file
                        and art["provider"] != "generic"
                        and (not acct_set or art.get("account_id") in acct_set)
                    }
                )
                if other_providers_same_acct and len(group) >= 1 and any(a["event_type"] in {"modification", "deletion_indicator"} for a in group):
                    exp_gap = build_explainable_score(
                        contributions=[
                            {"rule": "CROSS_PROVIDER_EVIDENCE_GAP", "delta": 52.0, "detail": f"File present in {providers_for_file[0]} but absent from {', '.join(other_providers_same_acct)}."}
                        ],
                        supporting_evidence=[f"Observed only in {providers_for_file[0]} ({len(group)} artifact(s))."],
                        weakening_evidence=["Selective sync or intentionally non-mirrored folders legitimately cause single-provider presence."],
                        missing_information=["Selective sync exclusion lists from client configuration files."],
                    )
                    findings.append(
                        _insert_finding(
                            conn,
                            case_id,
                            "Low",
                            "missing_evidence",
                            group[0]["file_name"],
                            "RULE_CROSS_PROVIDER_GAP",
                            f"Cross-provider evidence gap: '{group[0]['file_name']}' shows activity in {providers_for_file[0]} with no corresponding record in {', '.join(other_providers_same_acct)}.",
                            [f"Active provider: {providers_for_file[0]}"],
                            [f"Other active case providers: {', '.join(other_providers_same_acct)}"],
                            exp_gap,
                            "Single-provider presence may simply reflect selective folder syncing rather than missing or purged evidence.",
                            "Verify whether the parent directory is configured for multi-provider backup/sync.",
                            now,
                        )
                    )

            # Incomplete collection check: records lacking content hash when peer records in case provide hashes
            missing_hash_arts = [a for a in group if not a.get("file_hash")]
            if missing_hash_arts and any(a.get("file_hash") for a in artifacts):
                exp_inc = build_explainable_score(
                    contributions=[{"rule": "MISSING_CONTENT_HASH", "delta": 46.0, "detail": f"{len(missing_hash_arts)} artifact(s) lack content hash telemetry."}],
                    supporting_evidence=[f"{a['artifact_id']} ({a['provider']}, {a['source_file']}) lacks file_hash" for a in missing_hash_arts],
                    weakening_evidence=["Some local client logs omit content hashes by design."],
                    missing_information=["Content hash / full local file acquisition for affected artifact(s)."],
                )
                findings.append(
                    _insert_finding(
                        conn,
                        case_id,
                        "Low",
                        "missing_evidence",
                        group[0]["file_name"],
                        "RULE_MISSING_ARTIFACT",
                        f"Incomplete forensic telemetry: {len(missing_hash_arts)} record(s) for '{group[0]['file_name']}' lack content hashes.",
                        [f"{a['provider']} ({a['artifact_id']}): hash absent" for a in missing_hash_arts],
                        [],
                        exp_inc,
                        "Missing hashes reduce cross-provider identity certainty and reflect partial/incomplete collection rather than tampering.",
                        "Acquire full client SQLite cache or local synced payload to compute authoritative SHA-256.",
                        now,
                    )
                )

            # Rule 6: Sync inconsistency within/across providers (e.g. local upload without sync or error state)
            sync_errors = [
                a for a in group
                if any(tok in (a.get("operation_type") or "").lower() for tok in ("fail", "error", "conflict", "unsynced", "pending"))
            ]
            if sync_errors:
                exp_sync = build_explainable_score(
                    contributions=[{"rule": "SYNC_STATE_INCONSISTENCY", "delta": 66.0, "detail": f"Sync error/conflict state observed in {len(sync_errors)} record(s)."}],
                    supporting_evidence=[f"{a['provider']} ({a['artifact_id']}): op={a['operation_type']}" for a in sync_errors],
                    weakening_evidence=["Transient offline network states frequently generate sync_conflict or pending records."],
                    missing_information=["Local client connectivity status at timestamp."],
                )
                findings.append(
                    _insert_finding(
                        conn,
                        case_id,
                        "Medium",
                        "conflicting_evidence",
                        group[0]["file_name"],
                        "RULE_SYNC_INCONSISTENCY",
                        f"Inconsistent synchronization state reported for '{group[0]['file_name']}'.",
                        [f"{a['provider']}: {a['operation_type']} at {a.get('event_timestamp')}" for a in sync_errors],
                        [],
                        exp_sync,
                        "Sync conflict states indicate client-server divergence during local capture.",
                        "Compare local cached copy hash with surviving cloud logs or other endpoint devices.",
                        now,
                    )
                )

    log_activity(case_id, "TAMPER_ANALYSIS_COMPLETED", f"Generated {len(findings)} tamper/inconsistency findings", db_path)
    return {
        "case_id": case_id,
        "finding_count": len(findings),
        "caveat": TAMPER_CAVEAT,
        "findings": findings,
    }
