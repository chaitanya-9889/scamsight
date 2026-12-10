# ScamSight — Project Context & Agent Rules

## 1. Project Overview
ScamSight is a solo-built, full-stack explainable phishing and scam detection platform consisting of a React web portal, a FastAPI backend, an explainable ML scoring engine, and a lightweight Chrome Manifest V3 browser extension. Target completion: first week of April.

## 2. Repository Structure
- `backend/` — FastAPI app (`app/main.py`, `app/routers/`, `app/services/`, `app/models/`), Python virtual environment (`backend/.venv`), secrets (`backend/.env`).
- `frontend/` — Vite + React + Tailwind CSS (`@tailwindcss/vite`) + Recharts + Lucide React + Axios.
- `ml/` — Training scripts (`train_url.py`, `train_text.py`), saved lightweight joblib models, and gitignored datasets in `ml/data/`:
  - `india_spam_sms.csv`
  - `phishing_legit_dataset_KD_10000.csv`
  - `phishing_site_urls.csv`
  - `PhiUSIIL_Phishing_URL_Dataset.csv`
- `extension/` — Chrome Manifest V3 extension (`manifest.json` + popup UI).
- `docs/` — Project documentation and diagrams.

## 3. Tech Stack & Hosting Targets (All Free-Tier)
- **OS / Shell:** Windows (PowerShell).
- **Backend:** Python 3.11+, FastAPI, Uvicorn, SQLAlchemy, psycopg2-binary, Pydantic, `python-whois`, `pytest`, `httpx`.
- **ML:** Scikit-learn, XGBoost, Joblib (fast, lightweight models loaded once at startup — no heavy GPU dependencies).
- **Database:** PostgreSQL on Neon (`DATABASE_URL` in `backend/.env`).
- **Frontend:** React (Vite), Tailwind CSS, Recharts, Lucide React, Axios.
- **Deployment Targets:** Vercel (frontend), Render free tier (backend), Neon (PostgreSQL), Chrome Load Unpacked (extension).

## 4. Core Features & Strict Domain Rules
1. **Multi-Channel Submission:** Users can submit URLs, SMS texts, or email bodies for analysis.
2. **Explainable Risk Scoring:** Return a 0–100 risk score plus the top human-readable features/red flags that drove the prediction (URL lexical/structural signals for URLs; TF-IDF + linear/tree feature weights for SMS/email, including Indian UPI/KYC/banking scam patterns).
3. **Resilient WHOIS & Domain-Age Lookup:** Enforce a strict 3-second timeout, cache all lookups in PostgreSQL (`whois_data`), and fall back gracefully to `"WHOIS Unavailable / Privacy Protected"` (treat as a signal, never throw a 500 error).
4. **Report Lifecycle (Strict 5-State Machine):**
   `Submitted` -> `Auto-scored` -> `Under Review` -> `Confirmed` | `False Positive`
   Analysts can inspect flagged reports, transition states, override verdicts, and save audit notes (`review_logs`).
5. **Role-Based Access Control (JWT):** Roles are `User`, `Analyst`, and `Admin`. Strictly protect analyst and admin endpoints (return 403 for unauthorized roles).
6. **Community Reporting Feed:** Public, searchable feed showing `Confirmed` scams.
7. **Admin Analytics Dashboard:** Recharts visualizations tracking submission volumes, detection accuracy, false-positive rates, and trending attack vectors.
8. **Thin Browser Extension (Manifest V3):** Reads active tab URL via `tabs.query`, calls the FastAPI backend, shows the risk score + top reasons in the popup, and supports one-click reporting. Do NOT run ML inside the extension.

## 5. Core Database Tables (PostgreSQL)
- `users`
- `reports`
- `risk_features`
- `whois_data`
- `review_logs`

## 6. Mandatory Operating Rules for Antigravity
- **Explore & Plan First:** For any non-trivial feature, inspect relevant files and present a concise step-by-step plan before editing code. Wait for approval if creating multiple files or changing schemas.
- **Windows & Venv Discipline:** Always use Windows PowerShell syntax. Always run Python/pip/pytest using `backend\.venv\Scripts\python.exe` (never global Python).
- **Secrets & Git Safety:** NEVER print, log, or commit `backend/.env` or `DATABASE_URL`. Keep `.env`, `.venv/`, `node_modules/`, and `ml/data/*.csv` ignored in `.gitignore`. Never force-push to `main`.
- **Naming Conventions:** Lowercase with underscores for Python files/folders; PascalCase for React components; ALL CAPS for `.env` keys; lowercase for Git branches (`main`, `dev`, `feat/...`).
- **Verify Before Claiming Done:** After backend edits, run `pytest` (using `FastAPI TestClient` where applicable). After frontend edits, verify there are no build or lint errors.
- **Keep Scope Focused:** Do not add out-of-scope features (no Gmail/inbox syncing, no headless browser sandboxing, no mobile apps, no paid APIs).
