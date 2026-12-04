"""Professional HTML and PDF forensic report generation from actual case data."""
from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from xml.sax.saxutils import escape

from jinja2 import Template
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from ..config import REPORTS_DIR
from ..database import db_session, log_activity, rows_to_dicts, utc_now_iso
from .integrity import INTEGRITY_CAVEAT
from .pqc_crypto import PQC_SCOPE_CAVEAT
from .scoring import SCORING_LIMITATION
from .tamper_detector import TAMPER_CAVEAT

HTML_REPORT_TEMPLATE = Template("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Forensic Investigation Report - {{ case.case_id }}</title>
<style>
  body { font-family: 'Segoe UI', Roboto, Arial, sans-serif; background: #0b1220; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.55; }
  .container { max-width: 1120px; margin: 0 auto; background: #111a2e; border: 1px solid #1e293b; border-radius: 12px; padding: 36px; }
  h1, h2, h3 { color: #38bdf8; margin-top: 28px; }
  h1 { margin-top: 0; font-size: 26px; border-bottom: 2px solid #0284c7; padding-bottom: 12px; }
  h2 { font-size: 18px; border-left: 4px solid #06b6d4; padding-left: 10px; }
  .meta-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; background: #0f172a; padding: 16px; border-radius: 8px; border: 1px solid #1e293b; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; }
  .Verified, .VALID { background: #064e3b; color: #34d399; }
  .Modified, .Missing, .INVALID_SIGNATURE, .MANIFEST_MODIFIED, .Critical, .High { background: #7f1d1d; color: #fca5a5; }
  .Medium, .EVIDENCE_DRIFT { background: #78350f; color: #fcd34d; }
  .Low, .Info, .Unverified { background: #1e3a8a; color: #93c5fd; }
  table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
  th, td { border: 1px solid #1e293b; padding: 8px 10px; text-align: left; vertical-align: top; }
  th { background: #0f172a; color: #7dd3fc; }
  .caveat { background: #172554; border-left: 4px solid #38bdf8; padding: 12px 14px; border-radius: 6px; margin: 12px 0; font-size: 13px; }
  code { background: #0f172a; padding: 2px 5px; border-radius: 4px; font-size: 12px; color: #67e8f9; }
  @media print { body { background: #fff; color: #111; } .container { background: #fff; border: none; } th { background: #f1f5f9; color: #0f172a; } }
</style>
</head>
<body>
<div class="container">
  <h1>Quantum-Secure Cross-Provider Cloud Forensic Report</h1>
  <p><strong>Report ID:</strong> <code>{{ report_id }}</code> &nbsp;|&nbsp; <strong>Generated:</strong> {{ generated_at }}</p>

  <h2>1. Case Information &amp; Investigator Details</h2>
  <div class="meta-grid">
    <div><strong>Case ID:</strong> {{ case.case_id }}</div>
    <div><strong>Case Title:</strong> {{ case.title }}</div>
    <div><strong>Status:</strong> {{ case.status }}</div>
    <div><strong>Lead Investigator:</strong> {{ investigator_name }}</div>
    <div><strong>Organization:</strong> {{ organization }}</div>
    <div><strong>Case Created:</strong> {{ case.created_at }}</div>
    <div style="grid-column: span 2;"><strong>Case Description:</strong> {{ case.description or 'N/A' }}</div>
    <div style="grid-column: span 2;"><strong>Investigator Notes:</strong> {{ notes or 'None provided.' }}</div>
  </div>

  <h2>2. Evidence Inventory &amp; Hash Verification Results</h2>
  <div class="caveat">{{ integrity_caveat }}</div>
  <table>
    <thead><tr><th>Evidence ID</th><th>Filename</th><th>Provider</th><th>Size (B)</th><th>Initial SHA-256</th><th>Status</th><th>Extraction</th></tr></thead>
    <tbody>
    {% for ev in evidence_files %}
      <tr>
        <td><code>{{ ev.evidence_id }}</code></td>
        <td>{{ ev.original_filename }}</td>
        <td>{{ ev.provider }}</td>
        <td>{{ ev.file_size }}</td>
        <td><code>{{ ev.sha256_initial[:20] }}...</code></td>
        <td><span class="badge {{ ev.integrity_status }}">{{ ev.integrity_status }}</span></td>
        <td>{{ ev.extraction_status }}</td>
      </tr>
    {% endfor %}
    </tbody>
  </table>

  <h2>3. Source Providers Summary</h2>
  <ul>
  {% for prov, cnt in provider_counts.items() %}
    <li><strong>{{ prov }}</strong>: {{ cnt }} normalized artifact(s)</li>
  {% endfor %}
  </ul>

  <h2>4. Normalized Artifacts ({{ artifacts|length }})</h2>
  <table>
    <thead><tr><th>Artifact ID</th><th>Provider</th><th>Event</th><th>File Name</th><th>Timestamp (UTC)</th><th>Source</th><th>Hash</th></tr></thead>
    <tbody>
    {% for art in artifacts[:60] %}
      <tr>
        <td><code>{{ art.artifact_id }}</code></td>
        <td>{{ art.provider }}</td>
        <td>{{ art.event_type }}</td>
        <td>{{ art.file_name }}</td>
        <td>{{ art.event_timestamp or 'N/A' }}</td>
        <td>{{ art.timestamp_source }}</td>
        <td><code>{{ (art.file_hash or 'N/A')[:16] }}</code></td>
      </tr>
    {% endfor %}
    </tbody>
  </table>

  <h2>5. Cross-Provider Correlated Events ({{ correlations|length }})</h2>
  <table>
    <thead><tr><th>Correlation ID</th><th>Artifact A</th><th>Artifact B</th><th>Relationship</th><th>Score</th><th>Matched Attributes</th></tr></thead>
    <tbody>
    {% for c in correlations[:50] %}
      <tr>
        <td><code>{{ c.correlation_id }}</code></td>
        <td>{{ c.artifact_a_id }}</td>
        <td>{{ c.artifact_b_id }}</td>
        <td>{{ c.relationship_type }}</td>
        <td>{{ c.confidence_score }} ({{ c.confidence_label }})</td>
        <td>{{ c.matched_attributes | join(', ') }}</td>
      </tr>
    {% endfor %}
    </tbody>
  </table>

  <h2>6. Investigation Timeline ({{ timeline|length }} events)</h2>
  <table>
    <thead><tr><th>Timestamp</th><th>Provider</th><th>Event Type</th><th>Severity</th><th>File</th><th>Source / Uncertainty</th></tr></thead>
    <tbody>
    {% for ev in timeline[:80] %}
      <tr>
        <td>{{ ev.event_timestamp or 'Missing' }}</td>
        <td>{{ ev.provider }}</td>
        <td>{{ ev.event_type }}</td>
        <td><span class="badge {{ ev.severity }}">{{ ev.severity }}</span></td>
        <td>{{ ev.file_name }}</td>
        <td>{{ ev.timestamp_source }} ({{ ev.timestamp_uncertainty }})</td>
      </tr>
    {% endfor %}
    </tbody>
  </table>

  <h2>7. Tamper &amp; Inconsistency Findings ({{ findings|length }})</h2>
  <div class="caveat">{{ tamper_caveat }}</div>
  <table>
    <thead><tr><th>Finding ID</th><th>Severity</th><th>Rule</th><th>Affected Artifact</th><th>Reason</th><th>Confidence</th><th>Recommended Action</th></tr></thead>
    <tbody>
    {% for f in findings %}
      <tr>
        <td><code>{{ f.finding_id }}</code></td>
        <td><span class="badge {{ f.severity }}">{{ f.severity }}</span></td>
        <td><code>{{ f.detection_rule }}</code></td>
        <td>{{ f.affected_artifact }}</td>
        <td>{{ f.reason }}</td>
        <td>{{ f.confidence_score }}</td>
        <td>{{ f.recommended_action }}</td>
      </tr>
    {% endfor %}
    </tbody>
  </table>

  <h2>8. Confidence Score Explanations</h2>
  <div class="caveat">{{ scoring_limitation }}</div>
  {% for f in findings[:15] %}
    <p><strong>{{ f.finding_id }} ({{ f.detection_rule }}) - Score: {{ f.confidence_score }}/100 ({{ f.confidence_explanation.confidence_label }})</strong><br/>
    Supporting: {{ f.supporting_evidence | join('; ') or 'None' }}<br/>
    Weakening/Uncertainties: {{ f.confidence_explanation.weakening_evidence | join('; ') or 'None' }}<br/>
    Missing Info: {{ f.confidence_explanation.missing_information | join('; ') or 'None' }}</p>
  {% endfor %}

  <h2>9. Post-Quantum (FIPS 204 ML-DSA) Signature Verification</h2>
  <div class="caveat">{{ pqc_caveat }}</div>
  {% if pqc_signatures %}
    {% set sig = pqc_signatures[0] %}
    <p><strong>Signature ID:</strong> <code>{{ sig.signature_id }}</code> | <strong>Algorithm:</strong> {{ sig.algorithm }} |
    <strong>Key ID:</strong> <code>{{ sig.key_id }}</code> |
    <strong>Status:</strong> <span class="badge {{ sig.verification_status }}">{{ sig.verification_status }}</span><br/>
    <strong>Signed At:</strong> {{ sig.signed_at }} | <strong>Detail:</strong> {{ sig.verification_detail }}</p>
  {% else %}
    <p>No ML-DSA manifest signature has been generated for this case yet.</p>
  {% endif %}

  <h2>10. Limitations &amp; Caveats</h2>
  <ul>
    <li>{{ integrity_caveat }}</li>
    <li>{{ tamper_caveat }}</li>
    <li>{{ scoring_limitation }}</li>
    <li>{{ pqc_caveat }}</li>
  </ul>

  <h2>11. Conclusion</h2>
  <p>{{ conclusion }}</p>

  <h2>12. Evidence Appendix</h2>
  {% for ev in evidence_files %}
    <p><strong>{{ ev.evidence_id }} - {{ ev.original_filename }}</strong> ({{ ev.provider }}, {{ ev.source_type }})<br/>
    Vault SHA-256: <code>{{ ev.sha256_initial }}</code><br/>
    Notes: {{ ev.extraction_notes }}</p>
  {% endfor %}
</div>
</body>
</html>
""")


def _collect_case_bundle(case_id: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    with db_session(db_path) as conn:
        case_row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if not case_row:
            raise ValueError(f"Case {case_id} not found")
        evidence_files = rows_to_dicts(conn.execute("SELECT * FROM evidence_files WHERE case_id = ? ORDER BY imported_at ASC", (case_id,)).fetchall())
        artifacts = rows_to_dicts(conn.execute("SELECT * FROM normalized_artifacts WHERE case_id = ? ORDER BY event_timestamp ASC", (case_id,)).fetchall())
        corr_rows = rows_to_dicts(conn.execute("SELECT * FROM correlations WHERE case_id = ? ORDER BY confidence_score DESC", (case_id,)).fetchall())
        timeline = rows_to_dicts(conn.execute("SELECT * FROM timeline_events WHERE case_id = ? ORDER BY COALESCE(event_timestamp, '9999') ASC", (case_id,)).fetchall())
        finding_rows = rows_to_dicts(conn.execute("SELECT * FROM tamper_findings WHERE case_id = ? ORDER BY confidence_score DESC", (case_id,)).fetchall())
        pqc_sigs = rows_to_dicts(conn.execute("SELECT * FROM pqc_signatures WHERE case_id = ? ORDER BY signed_at DESC", (case_id,)).fetchall())

    correlations = []
    for c in corr_rows:
        c["matched_attributes"] = json.loads(c.pop("matched_attributes_json"))
        c["scoring_explanation"] = json.loads(c.pop("scoring_explanation_json"))
        correlations.append(c)

    findings = []
    for f in finding_rows:
        f["supporting_evidence"] = json.loads(f.pop("supporting_evidence_json"))
        f["conflicting_evidence"] = json.loads(f.pop("conflicting_evidence_json"))
        f["confidence_explanation"] = json.loads(f.pop("confidence_explanation_json"))
        findings.append(f)

    provider_counts: Dict[str, int] = {}
    for a in artifacts:
        provider_counts[a["provider"]] = provider_counts.get(a["provider"], 0) + 1

    critical_or_high = sum(1 for f in findings if f["severity"] in {"Critical", "High"})
    verified_cnt = sum(1 for e in evidence_files if e["integrity_status"] == "Verified")
    conclusion = (
        f"Case {case_id} analyzed {len(evidence_files)} evidence file(s) ({verified_cnt} verified) yielding "
        f"{len(artifacts)} normalized artifact(s), {len(correlations)} cross-provider correlation(s), and "
        f"{len(findings)} investigative indicator(s) ({critical_or_high} Critical/High). "
        "All findings should be reviewed alongside host OS artifacts and provider retention policies."
    )

    return {
        "case": dict(case_row),
        "evidence_files": evidence_files,
        "artifacts": artifacts,
        "correlations": correlations,
        "timeline": timeline,
        "findings": findings,
        "pqc_signatures": pqc_sigs,
        "provider_counts": provider_counts,
        "conclusion": conclusion,
    }


def _build_pdf_report(pdf_path: Path, ctx: Dict[str, Any]) -> None:
    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=letter,
        rightMargin=0.55 * inch,
        leftMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("QTitle", parent=styles["Title"], fontSize=16, textColor=colors.HexColor("#0f172a"))
    h2_style = ParagraphStyle("QH2", parent=styles["Heading2"], fontSize=12, textColor=colors.HexColor("#0369a1"), spaceBefore=10)
    body = ParagraphStyle("QBody", parent=styles["Normal"], fontSize=8.5, leading=11)

    story: List[Any] = [
        Paragraph("Quantum-Secure Cross-Provider Cloud Forensic Report", title_style),
        Paragraph(f"Report ID: {escape(ctx['report_id'])} | Generated: {escape(ctx['generated_at'])}", body),
        Spacer(1, 8),
        Paragraph("1. Case & Investigator Information", h2_style),
        Paragraph(
            f"<b>Case:</b> {escape(ctx['case']['case_id'])} - {escape(ctx['case']['title'])}<br/>"
            f"<b>Investigator:</b> {escape(ctx['investigator_name'])} ({escape(ctx['organization'])})<br/>"
            f"<b>Notes:</b> {escape(ctx['notes'] or 'None')}",
            body,
        ),
        Paragraph("2. Evidence Integrity Summary", h2_style),
        Paragraph(escape(ctx["integrity_caveat"]), body),
        Spacer(1, 4),
    ]

    ev_table_data = [["ID", "Filename", "Provider", "Size", "Status", "SHA-256 (prefix)"]]
    for ev in ctx["evidence_files"][:30]:
        ev_table_data.append([
            ev["evidence_id"],
            ev["original_filename"][:26],
            ev["provider"],
            str(ev["file_size"]),
            ev["integrity_status"],
            ev["sha256_initial"][:18] + "...",
        ])
    t_ev = Table(ev_table_data, repeatRows=1)
    t_ev.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
    ]))
    story.extend([t_ev, Spacer(1, 6)])

    story.append(Paragraph(f"3. Tamper & Inconsistency Findings ({len(ctx['findings'])})", h2_style))
    story.append(Paragraph(escape(ctx["tamper_caveat"]), body))
    story.append(Spacer(1, 4))
    f_data = [["ID", "Severity", "Rule", "Artifact", "Score", "Summary"]]
    for f in ctx["findings"][:25]:
        f_data.append([
            f["finding_id"],
            f["severity"],
            f["detection_rule"],
            f["affected_artifact"][:22],
            str(f["confidence_score"]),
            f["reason"][:55] + ("..." if len(f["reason"]) > 55 else ""),
        ])
    if len(f_data) > 1:
        t_f = Table(f_data, repeatRows=1)
        t_f.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ]))
        story.append(t_f)
    else:
        story.append(Paragraph("No tamper or inconsistency indicators detected.", body))

    story.append(Paragraph(f"4. Cross-Provider Correlations ({len(ctx['correlations'])})", h2_style))
    c_data = [["ID", "Artifact A", "Artifact B", "Relationship", "Score"]]
    for c in ctx["correlations"][:25]:
        c_data.append([c["correlation_id"], c["artifact_a_id"], c["artifact_b_id"], c["relationship_type"], str(c["confidence_score"])])
    if len(c_data) > 1:
        t_c = Table(c_data, repeatRows=1)
        t_c.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0369a1")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ]))
        story.append(t_c)

    story.append(Paragraph("5. Post-Quantum (FIPS 204 ML-DSA) Verification", h2_style))
    story.append(Paragraph(escape(ctx["pqc_caveat"]), body))
    if ctx["pqc_signatures"]:
        sig = ctx["pqc_signatures"][0]
        story.append(Paragraph(
            f"Signature {escape(sig['signature_id'])} | Algorithm: {escape(sig['algorithm'])} | "
            f"Status: <b>{escape(sig['verification_status'])}</b> | Detail: {escape(sig['verification_detail'])}",
            body,
        ))
    else:
        story.append(Paragraph("Manifest not yet signed with ML-DSA.", body))

    story.append(Paragraph("6. Conclusion & Limitations", h2_style))
    story.append(Paragraph(escape(ctx["conclusion"]), body))
    story.append(Paragraph(escape(ctx["scoring_limitation"]), body))

    doc.build(story)


def generate_case_report(
    case_id: str,
    investigator_name: str,
    organization: str,
    notes: str = "",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Generate downloadable HTML and PDF forensic reports from real case data."""
    bundle = _collect_case_bundle(case_id, db_path=db_path)
    report_id = f"RPT-{case_id}-{uuid.uuid4().hex[:6].upper()}"
    generated_at = utc_now_iso()

    ctx = {
        **bundle,
        "report_id": report_id,
        "generated_at": generated_at,
        "investigator_name": investigator_name,
        "organization": organization,
        "notes": notes,
        "integrity_caveat": INTEGRITY_CAVEAT,
        "tamper_caveat": TAMPER_CAVEAT,
        "scoring_limitation": SCORING_LIMITATION,
        "pqc_caveat": PQC_SCOPE_CAVEAT,
    }

    html_path = REPORTS_DIR / f"{report_id}.html"
    pdf_path = REPORTS_DIR / f"{report_id}.pdf"
    html_content = HTML_REPORT_TEMPLATE.render(**ctx)
    html_path.write_text(html_content, encoding="utf-8")
    _build_pdf_report(pdf_path, ctx)

    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO reports (report_id, case_id, investigator_name, organization, notes, html_path, pdf_path, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (report_id, case_id, investigator_name, organization, notes, str(html_path), str(pdf_path), generated_at),
        )

    log_activity(case_id, "REPORT_GENERATED", f"Generated HTML and PDF forensic report {report_id}", db_path)
    return {
        "report_id": report_id,
        "case_id": case_id,
        "investigator_name": investigator_name,
        "organization": organization,
        "created_at": generated_at,
        "html_path": str(html_path),
        "pdf_path": str(pdf_path),
        "html_preview": html_content,
    }
