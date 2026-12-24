# Web Security Assessment Platform

A self-hosted dashboard that scans a web application and its source code for common security problems, stores evidence for each finding, and exports a report.

**Stack:** FastAPI, SQLAlchemy and SQLite on the backend; React, TypeScript, Tailwind CSS and Recharts on the frontend.

## What it checks

| Scanner | What it looks for |
|---|---|
| Source code | Rule-based matches for insecure code patterns, such as hardcoded credentials and CORS origin reflection |
| Secrets | Hardcoded API keys, passwords and other credentials |
| Dependencies | Package versions on a small built-in list of known vulnerable releases |
| HTTP headers | Missing security headers and server version disclosure |
| CORS | Wildcard origins, origin reflection and permissive preflight responses |
| API | HTTP TRACE, error-message leaks, technology disclosure and missing HTTPS redirects |

Findings carry a severity, a confidence level, a CWE reference and supporting evidence. Reports export as HTML or Markdown.

## How it works

```mermaid
graph LR
    UI[React dashboard] --> API[FastAPI]
    API --> Engine[Scan engine]
    Engine --> Code[Source, secrets and dependency scanners]
    Engine --> Web[Header, CORS and API scanners]
    Code --> DB[(SQLite: findings and evidence)]
    Web --> DB
    DB --> Report[HTML / Markdown report]
```

## Quick start

You need Python 3.11 and Node.js 20 or newer.

```bash
git clone https://github.com/hems06/SOC.git
cd SOC

# 1. Build the frontend (the backend serves it)
cd frontend
npm ci
npm run build

# 2. Set up the backend
cd ../backend
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 3. Run it
python -m uvicorn app.main:app --port 8000
```

Open http://localhost:8000. The interactive API docs are at http://localhost:8000/docs.

## Try it on the bundled test target

`test-target/server.py` is a small, deliberately vulnerable app. Its credentials are fake.

1. In a second terminal, run `python test-target/server.py` from the project root. It listens on `127.0.0.1:5173`.
2. In the dashboard, create a project with the target URL `http://127.0.0.1:5173` and the full path of the `test-target` folder as the local source path.
3. Start a full scan. It should finish with 16 findings, 5 of them high severity.

## Responsible use

Scan only systems you own or have written permission to test. Safe mode is on by default and limits network scans to the addresses in `allowed_targets` in `backend/app/config.py`.

## Limitations

- The dependency scanner uses a short built-in list, not a live vulnerability database.
- Source and secret checks are pattern-based, so review findings by hand.
- The dashboard has no login. Run it locally and do not expose it to the internet.
- There is no automated test suite yet.

## Project structure

```
backend/app/
  api/        REST endpoints
  models/     Database models
  scanners/   Scan engine and the six scanners
  risk/       CVSS scoring
  reports/    Report generator
frontend/src/ React dashboard
test-target/  Deliberately vulnerable demo app
```
