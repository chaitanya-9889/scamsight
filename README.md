# ZeroRisk

**ZeroRisk** is a full-stack explainable phishing and scam detection platform featuring a React web portal, a FastAPI backend, a hybrid two-layer ML + semantic verification engine, cached WHOIS domain-age enrichment, and a lightweight Chrome Manifest V3 browser extension.

Repository: `https://github.com/chaitanya-9889/zerorisk`

## Architecture & Live Stack
- **Frontend (`frontend/`):** React, Vite, Tailwind CSS (`@tailwindcss/vite`), React Router, Axios, Lucide React, Recharts
- **Backend (`backend/`):** Python 3.11+, FastAPI, Uvicorn, SQLAlchemy, `psycopg2-binary`, PyJWT, `bcrypt`, `python-whois`, `httpx`, `pytest`
- **Database:** PostgreSQL on Neon (`users`, `reports`, `risk_features`, `whois_data`, `review_logs`)
- **Explainable Scoring (`ml/` + Layer 2):**
  - **Layer 1 (Local ML):** XGBoost URL lexical classifier (`url_model.joblib` with TreeSHAP explanations) + TF-IDF & structural-intent Logistic Regression text classifier (`text_model.joblib`)
  - **Layer 2 (Semantic Verifier):** Gemini REST API (`ai_verifier.py`) with strict 6s timeout and seamless fallback to Layer 1
- **Browser Extension (`extension/`):** Chrome Manifest V3 popup (`ZeroRisk`)

## Key Capabilities
1. **Multi-Channel Submission:** Analyze URLs, SMS messages, and email bodies (`POST /reports/submit`) with 0–100 risk scores and human-readable red flags.
2. **Resilient WHOIS Enrichment:** 7-day Neon cache + 3-second Windows-safe timeout with `"WHOIS Unavailable / Privacy Protected"` fallback (`GET /whois/{domain}`).
3. **Strict 5-State Report Lifecycle & RBAC:** `Submitted -> Auto-scored -> Under Review -> Confirmed | False Positive` with JWT RBAC (`User`, `Analyst`, `Admin`), audit notes (`review_logs`), searchable public feed (`GET /reports/feed`), and admin SQL analytics (`GET /admin/analytics`).

## Quick Local Run
```powershell
# Backend (FastAPI)
.\backend\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --reload

# Frontend (Vite)
npm --prefix frontend run dev

# Backend Tests
.\backend\.venv\Scripts\python.exe -m pytest backend/tests -v
```
