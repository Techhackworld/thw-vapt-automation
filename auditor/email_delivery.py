import os
import smtplib
from email.message import EmailMessage
from typing import Dict, Tuple


def send_report_email(to_email: str, report: Dict, pdf_bytes: bytes) -> Tuple[bool, str]:
    to_addr = (to_email or "").strip()
    if not to_addr:
        return False, "No recipient email configured."

    host = os.environ.get("SMTP_HOST", "").strip()
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASS", "").strip()
    sender = os.environ.get("SMTP_FROM", user).strip()

    if not host or not user or not password:
        return False, "SMTP env vars (SMTP_HOST, SMTP_USER, SMTP_PASS) not configured."

    scan_code = report.get("scan_code") or f"THW-{report.get('id', 0)}"
    msg = EmailMessage()
    msg["Subject"] = f"[Techhackworld VAPT] Security Report {scan_code} — {report.get('target')} (Grade {report.get('grade')})"
    msg["From"] = sender
    msg["To"] = to_addr
    msg.set_content(
        f"Hello,\n\n"
        f"Your automated Web VAPT scan ({scan_code}) for {report.get('target')} is complete.\n"
        f"Mode: {report.get('scan_mode_label', report.get('scan_mode', 'Standard'))}\n"
        f"Pages Audited: {len(report.get('audited_pages', []))} / {report.get('total_pages', 0)}\n"
        f"Security Grade: {report.get('grade')} ({report.get('score')}/100)\n\n"
        f"Your White-Label PDF report is attached.\n\n"
        f"— Techhackworld Security (Where AI Meets Cyber Security)\n"
    )
    msg.add_attachment(
        pdf_bytes,
        maintype="application",
        subtype="pdf",
        filename=f"Techhackworld-VAPT-{scan_code}.pdf",
    )

    try:
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.starttls()
            server.login(user, password)
            server.send_message(msg)
        return True, f"Report emailed to {to_addr}"
    except Exception as exc:
        return False, f"Email failed: {exc}"
