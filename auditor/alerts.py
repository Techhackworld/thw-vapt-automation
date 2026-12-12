from typing import Dict
import requests


def send_webhook_alert(webhook_url: str, report: Dict) -> bool:
    if not webhook_url:
        return False
    summary = report.get("summary", {})
    text = (
        f"VAPT Audit Complete: {report.get('target')}\n"
        f"Grade: {report.get('grade')} ({report.get('score')}/100)\n"
        f"Critical: {summary.get('Critical', 0)} | High: {summary.get('High', 0)} | "
        f"Medium: {summary.get('Medium', 0)} | Low: {summary.get('Low', 0)}"
    )
    try:
        # Works for Slack (text) and Discord (content)
        payload = {"content": text, "text": text}
        r = requests.post(webhook_url, json=payload, timeout=8)
        return r.status_code < 300
    except requests.RequestException:
        return False
