# ScamSight — Software Project Plan & Baseline Specification

## 1. Project Overview
**ScamSight** is a solo-built, full-stack explainable phishing and scam detection platform consisting of a centralized web portal and a lightweight Chrome Manifest V3 browser extension. Users can submit suspicious URLs, SMS messages, or email bodies through the web application or analyze active browser tabs in one click via the extension.

An automated machine learning pipeline evaluates lexical, structural, and text indicators to compute a **0–100 risk score** alongside the **top human-readable red flags** driving the prediction. URL submissions are enriched with cached WHOIS and domain-age lookups. Flagged reports move through a structured five-state human-in-the-loop lifecycle (`Submitted -> Auto-scored -> Under Review -> Confirmed | False Positive`), feeding a searchable public community warning feed and an administrative analytics dashboard.

* **Team Size:** Solo Developer (1)
* **Target Completion:** First week of April (~15-week schedule)
* **Core Stack:** React (Vite) + Tailwind CSS + Recharts, Chrome Manifest V3, Python FastAPI, Scikit-learn / XGBoost, `python-whois`, PostgreSQL (Neon), `pytest` + Selenium

---

## 2. Software Development Process Model

### 2.1 Selected Model: Iterative-Incremental with Agile Practices
ScamSight follows an **Iterative-Incremental Process Model** combined with lightweight **Agile (2-week sprint / Kanban)** practices.

* **Iterative ML Refinement:** Phishing classifiers for URLs, SMS, and emails require repeated feature engineering, classification threshold tuning, and explainability calibration that cannot be frozen upfront.
* **Modular Vertical Slices:** The architecture separates cleanly into independent layers—ML scoring engine, FastAPI backend + WHOIS service, React portal, analyst/admin workflows, and browser extension—allowing each increment to be built, verified, and demoed independently.
* **Solo Risk Isolation:** Delivering working software at every 2-week milestone ensures that delays in peripheral enhancements (such as the browser extension) never block core portal functionality.
* **Continuous Design-to-Code Alignment:** Each modeling artifact (schema, data flows, state machine, UML diagrams) immediately drives the implementation of that increment.

### 2.2 Comparative Model Evaluation

| Process Model | Core Strength | Fit Assessment for ScamSight | Decision |
| :--- | :--- | :--- | :--- |
| **Waterfall** | Strict sequential phase gates and upfront specification | Unsuitable because ML feature tuning and threshold calibration require iterative experimentation; delays working software until late in the schedule. | Rejected |
| **V-Model** | Strong verification and validation mapped to each design stage | Offers solid testing discipline, but assumes static, unchanging requirements from Week 1. | Rejected |
| **Spiral Model** | Explicit risk analysis at every cycle | Heavy documentation and risk-modeling overhead designed for large enterprise teams rather than a solo 15-week build. | Rejected |
| **Iterative-Incremental (Agile)** | Delivers working vertical slices every 2 weeks with built-in feedback loops | Matches solo pacing, isolates ML and external WHOIS API risks early, and guarantees a demo-ready system well before the April deadline. | **Selected** |

### 2.3 Planned Delivery Increments

| Increment | Timeline | Core Deliverables |
| :--- | :--- | :--- |
| **Increment 1** | Weeks 1–4 | Repository & SCM setup, Neon PostgreSQL schema, baseline URL and SMS/email ML classifiers, and feature-level explainable risk scores. |
| **Increment 2** | Weeks 5–6 | FastAPI REST endpoints (`/submit`, `/reports`, `/whois`) and cached WHOIS/domain-age lookup with timeout fallback. |
| **Increment 3** | Weeks 7–8 | Core React web portal with JWT authentication, multi-channel submission forms, and the Explainable Risk Card UI. |
| **Increment 4** | Weeks 9–10 | Analyst Review Queue (5-state report lifecycle + audit notes) and searchable public Community Reporting Feed. |
| **Increment 5** | Weeks 11–15 | Chrome Manifest V3 browser extension, Admin Analytics Dashboard, automated `pytest` + Selenium test suite, and live cloud deployment. |

---

## 3. Work Breakdown Structure (Four-View Decomposition)

### 3.1 Process-Based WBS (Organized by SDLC Phases)
* **1.0 Initiation & Planning**
  * 1.1 Process model selection & feasibility evaluation
  * 1.2 Scope boundary definition, 4-view WBS, and Risk Register
  * 1.3 Monorepo setup, `.gitignore` rules, and branching workflow
* **2.0 Requirements & System Design**
  * 2.1 Functional & Non-Functional Requirements and starter RTM
  * 2.2 Data & functional modeling (ER Diagram, Context Diagram, Level-1 DFD)
  * 2.3 Behavioral & UI modeling (Report State Transition Diagram, Storyboards, Wireframes)
  * 2.4 Object-oriented & deployment modeling (Use Case, Class, Sequence, Component, Deployment Diagrams)
* **3.0 Implementation & Integration**
  * 3.1 Dataset curation, feature engineering, and URL/text ML model training
  * 3.2 FastAPI backend, SQLAlchemy models, RBAC auth, and cached WHOIS service
  * 3.3 React web frontend (Submission Portal, Risk Card, Analyst Queue, Feed, Admin Dashboard)
  * 3.4 Chrome Manifest V3 extension popup and API bridge
* **4.0 Verification, Validation & QA**
  * 4.1 Black-Box test suite (Equivalence Partitioning, Boundary Value Analysis, Decision Tables)
  * 4.2 White-Box structural testing & Cyclomatic Complexity analysis on scoring logic
  * 4.3 Automated `pytest` API tests, Selenium E2E browser tests, and latency benchmarking
* **5.0 Deployment & Closure**
  * 5.1 Cloud hosting setup (Vercel frontend, Render backend, Neon PostgreSQL)
  * 5.2 Final architecture/testing documentation alignment and live demo verification

### 3.2 Product-Based WBS (Organized by System Modules)
* **1.0 Web Application (React + Vite + Tailwind CSS)**
  * 1.1 Authentication & Role-Based Navigation (User, Analyst, Admin)
  * 1.2 Multi-Channel Submission Interface (URL, SMS, Email)
  * 1.3 Explainable Risk Score Card (0–100 Gauge, Top Red Flags, Domain Age Badge)
  * 1.4 Analyst Review Queue & Audit Note Drawer
  * 1.5 Public Community Reporting Feed with Search & Channel Filters
  * 1.6 Admin Analytics Dashboard (Recharts volume, accuracy, false-positive, and vector charts)
* **2.0 Browser Extension (Chrome Manifest V3)**
  * 2.1 Active-Tab URL Extractor (`chrome.tabs.query`)
  * 2.2 Popup Risk Score & Top Reasons Display
  * 2.3 One-Click Threat Submission Action
* **3.0 Backend & Intelligence API (FastAPI)**
  * 3.1 JWT Authentication & RBAC Middleware
  * 3.2 Report Lifecycle State Engine (`Submitted -> Auto-scored -> Under Review -> Confirmed | False Positive`)
  * 3.3 Cached WHOIS & Domain-Age Service (3-second timeout + graceful fallback)
  * 3.4 Analytics Aggregation & Feed Query Endpoints
* **4.0 Explainable ML Engine (Scikit-learn / XGBoost)**
  * 4.1 URL Lexical & Structural Feature Extractor + Classifier
  * 4.2 SMS/Email TF-IDF Vectorizer + Classifier
  * 4.3 Feature Contribution Explainer (top positive risk signals per prediction)
* **5.0 Data Layer (PostgreSQL on Neon)**
  * 5.1 Relational Schema (`users`, `reports`, `risk_features`, `whois_data`, `review_logs`)
  * 5.2 Indexes, Foreign Keys, and WHOIS Cache Lookup Keys

### 3.3 Geographical-Based WBS (Organized by Threat & Infrastructure Regions)
* **1.0 Global Web & Domain Infrastructure Intelligence**
  * 1.1 International Top-Level Domain (TLD) & Global WHOIS Registry Lookups
  * 1.2 Global Brand Impersonation Patterns (banking, cloud, e-commerce login spoofing)
  * 1.3 Cross-Border Phishing URL Training Corpus
* **2.0 India-Specific Regional Threat Intelligence**
  * 2.1 Regional SMS Scam Templates (UPI payment requests, KYC suspension, utility bill, and parcel delivery lures)
  * 2.2 Localized Scam Keyword & Sender Heuristics
  * 2.3 Regional Threat Categorization in the Community Reporting Feed
* **3.0 Cloud & Edge Execution Distribution**
  * 3.1 Edge Client Environment (Chrome Manifest V3 extension running locally in user's browser)
  * 3.2 Asia-Pacific Cloud Region (Neon PostgreSQL in Singapore `ap-southeast-1` paired with Render API & Vercel CDN)

### 3.4 Role-Based WBS (Engineering Hats Executed Solo)
* **1.0 Project Manager & Business Analyst**
  * 1.1 Milestone scheduling, scope control, Risk Register, and RTM tracking
  * 1.2 System modeling documentation (DFDs, ER, UML, and State diagrams)
* **2.0 Machine Learning Engineer**
  * 2.1 Dataset cleaning, balanced sampling, and feature extraction pipelines
  * 2.2 Model training, F1/Precision/Recall tuning, and explainability mapping
* **3.0 Backend & Security Engineer**
  * 3.1 PostgreSQL schema design and FastAPI REST API implementation
  * 3.2 JWT RBAC enforcement, input validation, and WHOIS fault tolerance
* **4.0 Frontend & Extension Developer**
  * 4.1 Responsive React portal UI, Risk Card visualization, and Recharts analytics
  * 4.2 Manifest V3 extension popup and API integration
* **5.0 QA & DevOps Engineer**
  * 5.1 Git branching hygiene (`main`, `dev`, `feat/*`), PR reviews, and secret management
  * 5.2 `pytest` + Selenium test automation, performance checks, and cloud deployment

---

## 4. Project Scope Boundary

### In Scope
* Multi-channel submission of URLs, SMS text, and email bodies via web portal.
* Automated ML risk scoring (0–100) with top human-readable contributing red flags.
* Automated WHOIS registrar and domain-age enrichment with PostgreSQL caching and timeout fallback.
* Five-state human-in-the-loop analyst review workflow with verdict overrides and audit logs.
* Searchable public community reporting feed displaying confirmed threats.
* Admin analytics dashboard tracking volumes, false-positive rates, and attack trends.
* Thin Chrome Manifest V3 browser extension for active-tab scanning and one-click reporting.

### Out of Scope
* Real-time Gmail/IMAP inbox integration or background email scraping.
* Headless browser screenshot sandboxing or dynamic malware detonation.
* Native iOS/Android mobile applications.
* Automated domain registrar takedown requests or paid threat-intelligence APIs.

---

## 5. Risk Register

| Risk ID | Risk Description | Likelihood | Impact | Mitigation Strategy |
| :--- | :--- | :--- | :--- | :--- |
| **R-01** | Public WHOIS servers rate-limit or time out during live analysis. | High | High | Enforce a strict 3-second timeout, cache all responses in `whois_data`, and fall back to `"WHOIS Unavailable / Privacy Protected"` as a risk indicator instead of raising a 500 error. |
| **R-02** | High false-positive rate on legitimate shortened URLs or benign transactional SMS. | Medium | High | Tune classification thresholds using Precision-Recall curves and provide analyst override capability (`False Positive` terminal state) to track and refine accuracy. |
| **R-03** | Solo schedule slippage across multiple full-stack and ML components. | Medium | High | Freeze baseline ML models by Week 4 and keep the Chrome extension thin (API wrapper only) so it builds within a single sprint. |
| **R-04** | CORS or Manifest V3 host-permission blocks between extension and FastAPI. | Medium | Medium | Configure explicit FastAPI CORS policies and verify extension-to-API requests early during Increment 5. |
| **R-05** | Free-tier backend cold starts causing high latency during live evaluation. | High | Medium | Keep `joblib` model artifacts lightweight (loaded once at FastAPI startup) and warm the `/health` endpoint 5 minutes before demos. |

---

## 6. Starter Requirements Traceability Matrix (RTM)

| Req ID | Requirement Description | Category | Target Module | Design Artifact | Verification Method |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FR-01** | Users can submit a URL, SMS text, or email body for scam analysis. | Functional | Web Portal & FastAPI `/submit` | Use Case Diagram, Level-1 DFD | Equivalence Partitioning, BVA & Selenium E2E |
| **FR-02** | System computes a 0–100 ML risk score and returns top contributing red flags. | Functional | ML Engine & `risk_features` | Sequence Diagram, Class Diagram | `pytest` unit tests & Cyclomatic Complexity check |
| **FR-03** | System retrieves and caches WHOIS registrar and domain age for URL submissions. | Functional | WHOIS Service & `whois_data` | ER Diagram, Sequence Diagram | Mocked timeout & DB cache integration tests |
| **FR-04** | Analysts transition flagged reports through lifecycle states and log audit notes. | Functional | Analyst Queue & `review_logs` | State Transition Diagram | State transition table & RBAC tests |
| **FR-05** | Confirmed scam reports appear in a searchable public community feed. | Functional | Community Feed & FastAPI `/reports` | Level-1 DFD, UI Storyboard | API query & Selenium search filter tests |
| **FR-06** | Chrome extension reads the active tab URL, displays risk score, and allows one-click reporting. | Functional | Chrome Manifest V3 Extension | Component & Deployment Diagram | Unpacked extension manual & API contract test |
| **FR-07** | Admins view submission volumes, false-positive rates, and attack trends on a dashboard. | Functional | Admin Dashboard & Analytics API | Use Case Diagram, UI Wireframe | Aggregation query unit tests |
| **NFR-01** | End-to-end scoring API responds in under 3 seconds (including WHOIS timeout fallback). | Non-Functional | FastAPI Backend & ML Engine | Deployment Diagram | Automated latency benchmark script |
| **NFR-02** | JWT role-based access prevents standard users from accessing analyst or admin routes. | Non-Functional | Auth Middleware | Class Diagram | Unauthorized `403 Forbidden` security tests |
| **NFR-03** | System remains available without unhandled server errors when external WHOIS fails. | Non-Functional | WHOIS Service | Sequence Diagram | Fault-injection unit test |