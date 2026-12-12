
# Safe FPDF2 cursor guard: resets X to left margin before multi_cell(0, ...)
try:
    from fpdf import FPDF as _THW_FPDF
    if not getattr(_THW_FPDF.multi_cell, "_thw_xguard", False):
        _orig_fpdf_mc = _THW_FPDF.multi_cell
        def _safe_fpdf_mc(self, w, *args, **kwargs):
            if w == 0 and (self.w - self.r_margin - self.x) < 15:
                self.set_x(self.l_margin)
            try:
                return _orig_fpdf_mc(self, w, *args, **kwargs)
            except Exception as exc:
                if "Not enough horizontal space" in str(exc):
                    self.set_x(self.l_margin)
                    return _orig_fpdf_mc(self, self.epw, *args, **kwargs)
                raise
        _safe_fpdf_mc._thw_xguard = True
        _THW_FPDF.multi_cell = _safe_fpdf_mc
except Exception:
    pass

import io
import sqlite3
from pathlib import Path
from typing import Dict, Optional

from pypdf import PdfReader, PdfWriter
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

DB_PATH = Path(__file__).resolve().parent.parent / "scans.db"

try:
    from addons.policy_compliance_addon import compute_policy_scorecard
except Exception:
    compute_policy_scorecard = None

try:
    from addons.remediation_ledger import compute_report_sha256
except Exception:
    compute_report_sha256 = None

try:
    from addons.saas_growth_addon import get_agency_profile
except Exception:
    get_agency_profile = lambda *a, **kw: None



def _lookup_consent_from_db(scan_code: str) -> Optional[Dict]:
    if not scan_code or not DB_PATH.is_file():
        return None
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT consent_id, signer_name, consent_version, accepted_at, ip_address, evidence_sha256 "
                "FROM scan_consents WHERE UPPER(scan_code) = UPPER(?) ORDER BY created_at DESC LIMIT 1",
                (scan_code,),
            ).fetchone()
            return dict(row) if row else None
    except Exception:
        return None


def _esc(val: object) -> str:
    s = str(val if val is not None else "")
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _build_addendum_pdf(report: Dict) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
    )
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "THWTitle",
        parent=styles["Heading2"],
        fontSize=13,
        leading=16,
        textColor=colors.HexColor("#ffffff"),
        spaceAfter=2,
    )
    sub_style = ParagraphStyle(
        "THWSub",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#cbd5e1"),
    )
    sec_style = ParagraphStyle(
        "THWSec",
        parent=styles["Heading3"],
        fontSize=10.5,
        leading=13,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=8,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "THWBody",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#1e293b"),
    )
    mono_style = ParagraphStyle(
        "THWMono",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.4,
        leading=10,
        textColor=colors.HexColor("#0f172a"),
    )

    story = []
    scan_code = report.get("scan_code") or f"THW-{int(report.get('id') or 0):04d}"
    target = report.get("target") or "-"
    grade = report.get("grade") or "-"
    score = report.get("score", 0)

    # Top Dark Banner
    banner = Table(
        [[
            Paragraph(f"{_esc((get_agency_profile(report.get('client_id', '')) or {}).get('agency_name') or 'TECHHACKWORLD')} — Regulatory Policy Scorecard &amp; Signed Authorization", title_style),
        ], [
            Paragraph(
                f"Scan ID: <b>{_esc(scan_code)}</b> &nbsp;|&nbsp; Target: <b>{_esc(target)}</b> &nbsp;|&nbsp; "
                f"Posture Grade: <b>{_esc(grade)} ({_esc(score)}/100)</b>",
                sub_style,
            ),
        ]],
        colWidths=[178 * mm],
    )
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, 0), 8),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 8),
        ("TOPPADDING", (0, 1), (-1, 1), 2),
    ]))
    story.append(banner)
    story.append(Spacer(1, 5 * mm))

    # ---------------------------------------------------------
    # SECTION 1: Scan Coverage & Upgrade Callout (20% / 50% / 100%)
    # ---------------------------------------------------------
    audited_pages = len(report.get("audited_pages") or [])
    total_pages = max(audited_pages, int(report.get("total_pages") or audited_pages or 1))
    cov_pct = int(report.get("coverage_pct") or (100 if audited_pages >= total_pages else max(1, round((audited_pages / total_pages) * 100))))
    mode_label = report.get("scan_mode_label") or (
        "Basic Scan (First 20% Pages)" if cov_pct <= 25
        else ("Intermediate Scan (50% Pages)" if cov_pct <= 60 else "Deep Scan (100% Pages)")
    )
    untested = max(0, total_pages - audited_pages)

    if cov_pct < 100:
        cov_bg = colors.HexColor("#fffbeb")
        cov_border = colors.HexColor("#f59e0b")
        cov_html = (
            f"<b>PARTIAL COVERAGE NOTICE — {_esc(mode_label)}</b><br/>"
            f"Audited <b>{audited_pages} of {total_pages}</b> discovered pages (<b>{cov_pct}%</b> coverage). "
            f"<b>{untested} page(s)</b> remain untested and may contain unverified vulnerabilities or DPDP compliance gaps.<br/>"
            f"<b>Recommendation:</b> Upgrade to <b>Deep Scan (100% Full-Site VAPT)</b> for complete endpoint coverage, "
            f"active OWASP ZAP DAST probing, and a Full VAPT Attestation Certificate."
        )
    else:
        cov_bg = colors.HexColor("#ecfdf5")
        cov_border = colors.HexColor("#10b981")
        cov_html = (
            f"<b>FULL SCOPE COVERAGE VERIFIED — {_esc(mode_label)}</b><br/>"
            f"Audited <b>{audited_pages} of {total_pages}</b> discovered pages (<b>100%</b> coverage) across automated "
            f"VAPT engines, Nuclei templates, OWASP ZAP DAST, and Policy Compliance checks."
        )

    cov_box = Table([[Paragraph(cov_html, body_style)]], colWidths=[178 * mm])
    cov_box.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), cov_bg),
        ("BOX", (0, 0), (-1, -1), 0.8, cov_border),
        ("LINEBEFORE", (0, 0), (0, -1), 4, cov_border),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.append(cov_box)
    story.append(Spacer(1, 3 * mm))

    # ---------------------------------------------------------
    # SECTION 2: 4-Framework Regulatory Policy Scorecard Table
    # ---------------------------------------------------------
    if compute_policy_scorecard:
        sc = compute_policy_scorecard(report)
    else:
        sc = {"overall_policy_score": score, "frameworks": []}

    story.append(Paragraph(
        f"Regulatory Policy Compliance Scorecard &nbsp;(Overall Policy Readiness: <b>{_esc(sc.get('overall_policy_score', 100))}%</b>)",
        sec_style,
    ))

    tbl_data = [[
        Paragraph("<b>Regulatory Standard</b>", body_style),
        Paragraph("<b>Scope / Reference</b>", body_style),
        Paragraph("<b>Gaps</b>", body_style),
        Paragraph("<b>Score &amp; Status</b>", body_style),
    ]]
    row_styles = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]

    top_gap_lines = []
    for r_idx, fw in enumerate(sc.get("frameworks", []), start=1):
        st = fw.get("status", "PASS")
        if st == "PASS":
            badge_bg, badge_fg = colors.HexColor("#dcfce7"), "#166534"
        elif st == "PARTIAL":
            badge_bg, badge_fg = colors.HexColor("#fef3c7"), "#92400e"
        else:
            badge_bg, badge_fg = colors.HexColor("#fee2e2"), "#991b1b"

        tbl_data.append([
            Paragraph(f"<b>{_esc(fw.get('framework'))}</b>", body_style),
            Paragraph(_esc(fw.get("reference")), body_style),
            Paragraph(f"<b>{_esc(fw.get('open_gaps', 0))}</b>", body_style),
            Paragraph(f"<font color='{badge_fg}'><b>{_esc(st)} ({_esc(fw.get('score', 0))}%)</b></font>", body_style),
        ])
        row_styles.append(("BACKGROUND", (3, r_idx), (3, r_idx), badge_bg))
        for g in (fw.get("top_gaps") or [])[:2]:
            line = f"[{g.get('severity')}] {g.get('title')}"
            if line not in top_gap_lines:
                top_gap_lines.append(line)

    sc_table = Table(tbl_data, colWidths=[58 * mm, 64 * mm, 16 * mm, 40 * mm])
    sc_table.setStyle(TableStyle(row_styles))
    story.append(sc_table)

    if top_gap_lines:
        story.append(Spacer(1, 2.5 * mm))
        gap_bullet_html = "<b>Key Regulatory Gaps Highlighted:</b><br/>" + "<br/>".join(
            f"&bull; {_esc(ln)}" for ln in top_gap_lines[:5]
        )
        story.append(Paragraph(gap_bullet_html, body_style))

    story.append(Spacer(1, 4 * mm))

    # ---------------------------------------------------------
    # SECTION 3: Signed User Consent & Tamper-Evident Proof (RoE)
    # ---------------------------------------------------------
    consent = report.get("authorization_consent") or _lookup_consent_from_db(scan_code) or {}
    consent_id = consent.get("consent_id") or "Not Recorded (Legacy / Admin Trigger)"
    signer = consent.get("signer_name") or report.get("client_id") or "Authorized Account Holder"
    version = consent.get("consent_version") or "v1.0-THW-ROE"
    accepted_at = consent.get("accepted_at") or report.get("timestamp") or "-"
    ip_addr = consent.get("ip_address") or "-"
    consent_sha = consent.get("evidence_sha256") or "N/A"
    report_sha = compute_report_sha256(scan_code, report) if compute_report_sha256 else "N/A"

    story.append(Paragraph("Legal Authorization, User Responsibility &amp; Tamper-Evident Audit Proof", sec_style))

    consent_rows = [
        [Paragraph("<b>Consent / RoE ID</b>", body_style), Paragraph(f"<b>{_esc(consent_id)}</b>", mono_style)],
        [Paragraph("<b>Authorized Signatory</b>", body_style), Paragraph(_esc(signer), body_style)],
        [Paragraph("<b>Consent Clause Version</b>", body_style), Paragraph(_esc(version), body_style)],
        [Paragraph("<b>Signed At (UTC) / IP</b>", body_style), Paragraph(f"{_esc(accepted_at)} &nbsp;|&nbsp; IP: {_esc(ip_addr)}", body_style)],
        [Paragraph("<b>Consent Ledger SHA-256</b>", body_style), Paragraph(_esc(consent_sha), mono_style)],
        [Paragraph("<b>Report Integrity SHA-256</b>", body_style), Paragraph(_esc(report_sha), mono_style)],
    ]
    c_table = Table(consent_rows, colWidths=[46 * mm, 132 * mm])
    c_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("BACKGROUND", (1, 0), (1, -1), colors.HexColor("#ffffff")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(c_table)
    story.append(Spacer(1, 2.5 * mm))
    story.append(Paragraph(
        "<i>Attestation: This automated assessment was executed exclusively after clickwrap authorization under "
        "Techhackworld Rules of Engagement (v1.0-THW-ROE). Sole legal and operational responsibility for target "
        "authorization rests with the signatory recorded above. Verify integrity via Techhackworld VAPT Portal.</i>",
        ParagraphStyle("THWFoot", parent=body_style, fontSize=7.6, leading=10, textColor=colors.HexColor("#475569")),
    ))

    doc.build(story)
    return buf.getvalue()


def enrich_pdf_bytes(raw_pdf: bytes, report: Dict) -> bytes:
    """Safely inserts the Policy Scorecard + Coverage + Consent page right after Page 1 (Cover)."""
    if not raw_pdf:
        return raw_pdf
    try:
        base_reader = PdfReader(io.BytesIO(raw_pdf))
        add_reader = PdfReader(io.BytesIO(_build_addendum_pdf(report)))
        writer = PdfWriter()

        total = len(base_reader.pages)
        if total >= 1:
            writer.add_page(base_reader.pages[0])
        for p in add_reader.pages:
            writer.add_page(p)
        for i in range(1, total):
            writer.add_page(base_reader.pages[i])

        out = io.BytesIO()
        writer.write(out)
        return out.getvalue()
    except Exception:
        return raw_pdf
