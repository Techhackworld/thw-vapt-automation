# Techhackworld VAPT (`thw-vapt`) — Autonomous Web Security Posture Auditor

> **Where AI Meets Cyber Security** — An automated web vulnerability assessment, posture auditing, and pentest orchestration suite built with Python, Flask, Playwright, and AI-assisted analysis.

---

## Overview

**Techhackworld VAPT** (`web-posture-auditor`) is a local-first web application security auditing and VAPT dashboard designed for security analysts and penetration testers. It combines automated browser crawling, passive/active security checks, an autonomous AI Pentest Agent, and live execution monitoring into a unified interface.

---

## Key Features

- **Autonomous AI Pentest Agent (Live Brain):**
  - Target-driven automated web security posture audits with optional authenticated session headers (`Cookie` / `Bearer` token).
  - Per-user isolated AI key configuration, persistent Brain Memory, plugin/wordlist integration, run history, and HTML/TXT report export.
  - Non-blocking floating UI card (toggleable and movable) with live execution logs.
- **Automated VAPT Engines (14 Modules Ready):**
  - Playwright Full Crawler & Site Map Discovery
  - JS Secret & Key Scanner
  - TLS / SSL Cipher Audit
  - CSP & Security Headers Inspection
  - Cookie & Session Flags Audit
  - CORS Policy Prober
  - Exposed `.env` / `.git` / API Endpoint Checks
  - WAF & Origin IP Leak Detection
  - Subdomain Takeover & DNS / SPF / DMARC / CAA Checks
  - Outdated Tech & Library Fingerprinting
  - Cache & Rate-Limit Checks
  - White-Label PDF + Certificate Reporting
- **Live Agent Terminal & Multi-Scan Queue:**
  - Real-time command and scan log streaming (`Pause`, `Copy`, `Clear`) alongside multi-scan background job queuing.
- **Resource & RAM Guard (`thw_ram_guard.sh` & `start.sh`):**
  - Live terminal RAM status indicator during server operation.
  - Non-destructive process pause/resume (`SIGSTOP` / `SIGCONT` at 90% / 85% RAM thresholds) to prevent system-wide freezes on low-memory VMs.

---

## Project Structure

```text
web-posture-auditor/
├── app.py                 # Main Flask server & API endpoints
├── cli.py                 # Command-line scanning interface
├── start.sh               # Foreground server launcher with live RAM bar
├── start_all.sh           # Extended service/script launcher
├── requirements.txt       # Python dependencies
├── Dockerfile             # Containerized deployment setup
├── auditor/               # Core scanning, crawling & analysis modules
├── addons/                # Extended security check modules
├── extensions/            # Custom extensions
├── scripts/               # RAM guard, live RAM bar & maintenance scripts
├── templates/             # Web dashboard UI (dashboard.html)
└── wordlists/             # Fuzzing & discovery wordlists
