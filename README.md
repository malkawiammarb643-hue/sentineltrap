# SentinelTrap - SOC Honeypot Platform

A live, passive, multi-port **SOC Honeypot & Threat Intelligence Platform** for capturing real-world internet attacks, correlating Suricata IDS alerts, enforcing 4-role RBAC, and generating live AI threat briefings.

> **Safety Notice:** Strictly defensive and passive. Captured malware samples are never executed; triage uses SHA-256 hash lookups and static inspection (`file -b`, `strings -n 6`) only.

## Key Features
- **Multi-Port Decoys:** Cowrie (SSH 22->2222, Telnet 23->2223), `multi_honeypot.py` (FTP 21->2121, MySQL 3306->33306), and `portscan_detector.py` (T1595 via UFW logs).
- **Suricata 7.0.3 IDS:** Passive monitoring on `eth0` with ET Open and 4 custom rules (`ids/local.rules`, `sid:9000001-9000004`).
- **Auth & 4-Role RBAC:** React `Login.jsx`, `scrypt` password hashes, HMAC-SHA256 `HttpOnly; SameSite=Lax; Secure` cookies, 3-attempt/15-min lockout (`admin`, `analyst`, `socops`, `auditor`).
- **Mini-SIEM IP Inspector:** GeoIP, ASN, ISP, network type badges, live AbuseIPDB score, Suricata correlation, behavioral classification, and timeline.
- **Live AI Analyst:** Gemini AI (`gemini-3.5-flash-lite`) briefings with ready-to-copy `ufw` deny rules (plus rule-based fallback).
- **Static File Triage:** Safe `file` + `strings` analysis and hash-only VirusTotal lookups.
- **SQLite Analytics:** Read-only `MITRE & Behavior` matrix and global `Commands` explorer querying `attacks.db` (`mode=ro`) with zero Supabase Disk IO.
- **External Servers:** One-line `remote_agent.py` onboarding with heartbeat status badges.
- **Performance:** 5-day Supabase hot retention, 5-min disk cache (`stats_snapshot.json`), and `flock`-guarded 3-min incremental sync.

## Structure
- `api/` - Express API (`server.js`), Python decoys, sync worker, report generator, `remote_agent.py`, and `.env.example`
- `ids/` - Custom passive Suricata rules (`local.rules`)
- `web/` - React (Vite 6) 7-tab SOC console and login UI

## Setup
Copy `api/.env.example` to `api/.env` (`chmod 600`) and configure `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `ADMIN_USER`, `ADMIN_PASS_HASH`, `SESSION_SECRET`, and optional `GEMINI_API_KEY`, `VT_API_KEY`, and `ABUSEIPDB_API_KEY`.

## Author
Built by **Ammar Alsaleh** (Amman, Jordan) - CysTech Camp Capstone, mentored by **Eng. Mustafa Al-Jabali**.
