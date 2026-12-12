from io import BytesIO
from pathlib import Path
from typing import Dict
from fpdf import FPDF


def _clean(text: str) -> str:
    return str(text or "").encode("latin-1", "replace").decode("latin-1")


def generate_pdf_bytes(report: Dict, client_name: str = "", auditor_name: str = "Techhackworld Security") -> bytes:
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)

    # Filter out False Positives for clean client report
    active_findings = [f for f in report.get("findings", []) if f.get("status", "Confirmed") != "False Positive"]
    summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in active_findings:
        sev = f.get("severity", "Info")
        summary[sev] = summary.get(sev, 0) + 1

    # ==================== PAGE 1: COVER PAGE ====================
    pdf.add_page()
    pdf.set_fill_color(11, 17, 32)
    pdf.rect(0, 0, 210, 297, "F")

    pdf.set_fill_color(56, 189, 248)
    pdf.rect(0, 0, 8, 297, "F")

    pdf.set_text_color(56, 189, 248)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_xy(22, 45)
    pdf.cell(0, 8, _clean(auditor_name.upper()), ln=1)

    pdf.set_text_color(248, 250, 252)
    pdf.set_font("Helvetica", "B", 26)
    pdf.set_xy(22, 62)
    pdf.multi_cell(165, 12, "Web Application\nVulnerability Assessment &\nPenetration Testing Report")

    pdf.set_draw_color(51, 65, 85)
    pdf.line(22, 118, 188, 118)

    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(203, 213, 225)
    pdf.set_xy(22, 128)
    pdf.cell(0, 8, _clean(f"Prepared For:   {client_name or 'Valued Client'}"), ln=1)
    pdf.set_x(22)
    pdf.cell(0, 8, _clean(f"Target Scope:   {report.get('target', '-')}"), ln=1)
    pdf.set_x(22)
    pdf.cell(0, 8, _clean(f"Report ID:       VAPT-{report.get('id', '000')}"), ln=1)
    pdf.set_x(22)
    pdf.cell(0, 8, _clean(f"Assessment Date: {str(report.get('timestamp', ''))[:10]}"), ln=1)
    pdf.set_x(22)
    pdf.cell(0, 8, _clean(f"Security Grade:  {report.get('grade', '-')} ({report.get('score', 0)}/100)"), ln=1)

    pdf.set_xy(22, 245)
    pdf.set_font("Helvetica", "I", 9)
    pdf.set_text_color(148, 163, 184)
    pdf.multi_cell(165, 5, "CONFIDENTIAL: This document contains sensitive security assessment findings intended solely for the authorized client and remediation team. Mapped to OWASP Top 10:2025, CWE, PCI-DSS, ISO 27001, CERT-In, and DPDP Act 2023.")

    # ==================== PAGE 2: EXECUTIVE SUMMARY & ROADMAP ====================
    pdf.add_page()
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 15)
    pdf.cell(0, 10, "1. Executive Summary & Risk Overview", ln=1)

    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(
        0, 6,
        _clean(
            f"An automated and manual-assisted Web Security Posture Assessment was conducted against {report.get('target')}. "
            f"A total of {len(report.get('audited_pages', []))} in-scope page(s) were evaluated across transport security, "
            f"browser protections, authentication hygiene, API/file exposure, and DNS/email posture. "
            f"The application achieved an overall posture grade of {report.get('grade')} ({report.get('score')}/100) "
            f"with {len(active_findings)} confirmed/accepted findings."
        ),
    )
    pdf.ln(4)

    # Visual Severity Bar Chart
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 8, "Severity Distribution", ln=1)
    colors = {
        "Critical": (239, 68, 68),
        "High": (249, 115, 22),
        "Medium": (234, 179, 8),
        "Low": (56, 189, 248),
        "Info": (148, 163, 184),
    }
    max_val = max(1, max(summary.values()))
    for level in ("Critical", "High", "Medium", "Low", "Info"):
        count = summary[level]
        y = pdf.get_y()
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(26, 7, f"{level} ({count})")
        bar_w = max(2, (count / max_val) * 130)
        r, g, b = colors[level]
        pdf.set_fill_color(r, g, b)
        pdf.rect(38, y + 1, bar_w, 5, "F")
        pdf.ln(8)

    pdf.ln(4)

    # 30-60-90 Day Remediation Roadmap
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, "2. 30-60-90 Day Remediation Roadmap", ln=1)
    pdf.set_font("Helvetica", "", 9.5)
    roadmap = [
        ("Immediate (0-7 Days)", f"Remediate all Critical ({summary['Critical']}) and High ({summary['High']}) findings to eliminate direct data exposure or compromise risks."),
        ("Short-Term (30 Days)", f"Resolve Medium ({summary['Medium']}) configuration, cookie, CSP, and outdated library findings."),
        ("Medium-Term (60 Days)", f"Address Low ({summary['Low']}) hardening gaps, DNS CAA/DMARC enforcement, and security.txt publication."),
        ("Ongoing (90+ Days)", "Enable scheduled posture monitoring, CI/CD security gates, and quarterly re-testing."),
    ]
    for phase, desc in roadmap:
        pdf.set_font("Helvetica", "B", 9.5)
        pdf.cell(42, 6, phase)
        pdf.set_font("Helvetica", "", 9.5)
        pdf.multi_cell(0, 6, _clean(desc))
    pdf.ln(4)

    # ==================== DETAILED FINDINGS ====================
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, f"3. Detailed Technical Findings ({len(active_findings)})", ln=1)

    for idx, f in enumerate(active_findings, start=1):
        pdf.set_font("Helvetica", "B", 10.5)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(0, 6, _clean(f"{idx}. [{f.get('severity')}] {f.get('title')}  (CVSS: {f.get('cvss_score', 'N/A')} | {f.get('status', 'Confirmed')})"))

        pdf.set_font("Helvetica", "I", 8.5)
        pdf.set_text_color(71, 85, 105)
        comp = ", ".join(f.get("compliance", []))
        pdf.multi_cell(0, 5, _clean(f"Module: {f.get('module')} | {f.get('owasp')} | {f.get('cwe')} | Compliance: {comp}"))

        pdf.set_text_color(15, 23, 42)
        pdf.set_font("Helvetica", "", 9)
        import re as _re_url
        _rep = locals().get("report") if isinstance(locals().get("report"), dict) else {}
        _root_u = (_rep.get("url") or _rep.get("target") or "").rstrip("/")
        _ev_str = str(f.get("evidence") or "")
        _ev_match = _re_url.search(r"\[(https?://[^\]\s]+)\]", _ev_str) or _re_url.search(r"(https?://[^\s\'\"<>\]]+)", _ev_str)
        _cand_u = (f.get("url") or f.get("source") or f.get("endpoint") or "").strip()
        if _ev_match and (not _cand_u or _cand_u.rstrip("/") == _root_u):
            _aff_url = _ev_match.group(1)
        else:
            _aff_url = _cand_u or _rep.get("url") or _rep.get("target") or "N/A"
        pdf.set_text_color(2, 132, 199)
        pdf.set_font("Helvetica", "B", 9)
        pdf.multi_cell(0, 5, _clean(f"Affected URL: {_aff_url}"))
        pdf.set_text_color(15, 23, 42)
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(0, 5, _clean(f"Business Impact: {f.get('business_impact', '')}"))
        pdf.multi_cell(0, 5, _clean(f"Description: {f.get('description', '')}"))
        pdf.multi_cell(0, 5, _clean(f"Evidence: {f.get('evidence', '')}"))
        pdf.set_font("Helvetica", "B", 9)
        pdf.multi_cell(0, 5, _clean(f"Remediation: {f.get('remediation', '')}"))

        # Embed PoC screenshot if present
        poc_path = f.get("poc_path", "")
        if poc_path and Path(poc_path).is_file():
            try:
                pdf.ln(2)
                pdf.image(poc_path, w=140)
            except Exception:
                pass
        pdf.ln(4)

    # ==================== FINAL PAGE: VAPT COMPLETION CERTIFICATE ====================
    pdf.add_page()
    pdf.set_draw_color(15, 23, 42)
    pdf.set_line_width(1.2)
    pdf.rect(12, 12, 186, 273)
    pdf.set_line_width(0.3)
    pdf.rect(16, 16, 178, 265)

    pdf.set_xy(20, 40)
    pdf.set_font("Helvetica", "B", 20)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(170, 12, "CERTIFICATE OF SECURITY ASSESSMENT", align="C", ln=1)

    pdf.set_font("Helvetica", "I", 11)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(170, 8, "Web Application VAPT & Security Posture Attestation", align="C", ln=1)
    pdf.ln(14)

    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "", 11)
    pdf.set_x(25)
    pdf.multi_cell(
        160, 7,
        _clean(
            f"This certifies that {auditor_name} performed a Web Application Vulnerability Assessment and "
            f"Security Posture Audit for {client_name or 'the authorized organization'} covering the target scope below."
        ),
        align="C",
    )
    pdf.ln(10)

    cert_rows = [
        ("Certificate / Report ID", f"VAPT-{report.get('id', '000')}"),
        ("Organization / Client", client_name or "Authorized Client"),
        ("Target Application", report.get("target", "-")),
        ("Assessment Date", str(report.get("timestamp", ""))[:10]),
        ("Posture Grade & Score", f"{report.get('grade', '-')} ({report.get('score', 0)}/100)"),
        ("Standards Evaluated", "OWASP Top 10:2025, CWE, PCI-DSS, ISO 27001, CERT-In, DPDP Act 2023"),
        ("Open Critical / High", f"{summary['Critical']} Critical, {summary['High']} High"),
    ]
    for label, val in cert_rows:
        pdf.set_x(28)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(52, 8, label + ":")
        pdf.set_font("Helvetica", "", 10)
        pdf.multi_cell(105, 8, _clean(val))

    pdf.ln(28)
    pdf.set_x(28)
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(75, 6, "Authorized Signatory", align="L")
    pdf.cell(75, 6, "Assessment Authority", align="R", ln=1)
    pdf.set_x(28)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(75, 6, "_________________________", align="L")
    pdf.cell(75, 6, _clean(auditor_name), align="R", ln=1)

    buf = BytesIO()
    pdf.output(buf)
    return buf.getvalue()
