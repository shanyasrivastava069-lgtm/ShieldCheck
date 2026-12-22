# ShieldCheck v2 — Full-Stack Scam & Threat Awareness Platform

A full-stack cybersecurity awareness and threat-scoring web application built with **Node.js built-in HTTP + `node:sqlite`** (zero external npm dependencies required!).

## Live : https://shieldcheck-xhww.onrender.com/

## Features
- **Threat Scanner (`POST /api/analyze`)**: Scores pasted SMS, WhatsApp messages, emails, and URLs (`0–100`) using structural URL heuristics, live regex rules from SQLite, and known malicious/allowlisted threat-intelligence indicators.
- **Persistent SQLite DBMS (`data/shieldcheck.db`)**: WAL-mode relational schema with foreign keys and indexes across 9 tables:
  - `users`, `sessions`, `threat_rules`, `known_indicators`, `scans`, `scan_findings`, `scam_reports`, `quiz_questions`, `quiz_attempts`
- **Analytics Dashboard**: Live SQL aggregations (total scans, average risk score, severity distribution, 7-day scan activity, top triggered rules, searchable scan explorer, CSV/JSON export with formula-injection neutralization).
- **Community Scam Reports**: Submit suspected scams (auto-scored on ingest) and view verified community threat alerts.
- **Admin Console**: Moderate community reports (approving a report with a URL auto-promotes its domain to `known_indicators`), manage blocklists/allowlists, and create/toggle/delete dynamic regex detection rules live.
- **Awareness Library & DB-Backed Quiz**: Interactive guides covering Phishing, Digital Arrest Scams, and Malicious Apps (APKs), plus a server-graded quiz saving attempt history.
- **Security**: `scrypt` salted password hashing, SHA-256 hashed DB sessions, `HttpOnly; SameSite=Lax` cookies, RBAC enforcement, CSP + security headers, strict static-file allowlist, and XSS-safe rendering.

## Quick Start

Requires **Node.js v22.5+** (built-in `node:sqlite`). No `npm install` needed!

```bash
npm start
```

Open `http://127.0.0.1:3000` in your browser.

### Demo Admin Credentials
- **Email:** `admin@shieldcheck.local`
- **Password:** `Admin@123`

*(Override anytime using `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `PORT`, `HOST`, or `DB_PATH` environment variables.)*

## Run Automated Tests

```bash
npm test
```

## Key API Endpoints
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/health` | Server status, SQLite engine, table counts |
| `POST` | `/api/auth/register` / `login` / `logout` | Account auth & session cookies |
| `GET` | `/api/auth/me` | Current user & personal stats |
| `POST` | `/api/analyze` | Score text/URL & persist scan + findings |
| `GET` | `/api/scans` | Search/filter saved scan history |
| `GET` | `/api/scans/export?format=csv\|json` | Export saved scans |
| `DELETE` | `/api/scans/:id` / `/api/scans` | Delete one scan or clear history |
| `GET` | `/api/stats` | SQL analytics for dashboard |
| `GET` / `POST` | `/api/reports` | Community threat feed & report submission |
| `PATCH` / `DELETE` | `/api/reports/:id` | Admin moderation (+ auto-promote URL to intel) |
| `GET` / `POST` / `DELETE` | `/api/indicators` | Threat intel blocklist / allowlist |
| `GET` / `POST` / `PATCH` / `DELETE` | `/api/rules` | Dynamic regex detection rules |
| `GET` / `POST` | `/api/quiz/questions` / `/api/quiz/attempts` | DB-backed quiz & attempt grading |

## Note
- The frontend also degrades gracefully to client-side offline mode if you open `index.html` directly via `file://` without starting the Node.js server.
