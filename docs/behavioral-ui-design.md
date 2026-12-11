# ScamSight — Behavioral & UI Design

## 1. Report Lifecycle State Machine (Strict 5-State Workflow)

```mermaid
stateDiagram-v2
    [*] --> Submitted : "POST /reports/submit creates row"
    Submitted --> Auto_scored : "ML prediction + WHOIS enrichment complete"
    Auto_scored --> Under_Review : "Analyst claims via PATCH /reports/{id}/status"
    Under_Review --> Confirmed : "Analyst confirms threat + review_logs audit"
    Under_Review --> False_Positive : "Analyst overrides as benign + review_logs audit"
    Confirmed --> [*]
    False_Positive --> [*]
```

* **Allowed Analyst Transitions (`PATCH /reports/{report_id}/status`):**
  * `Auto-scored` -> `Under Review`
  * `Under Review` -> `Confirmed` | `False Positive`
* **Rejected Transitions (`400 Bad Request`):**
  * Skipping `Under Review` (`Auto-scored` -> `Confirmed` / `False Positive`)
  * Re-opening or modifying terminal states (`Confirmed`, `False Positive`)

---

## 2. User, Analyst, Admin & Extension Storyboards

### Storyboard A — Standard User Suspicious URL/SMS Submission
1. User registers or logs in (`POST /auth/register`, `POST /auth/login`) and receives a Bearer JWT (`role="User"`).
2. User selects channel (`url`, `sms`, or `email`) and pastes suspicious content (e.g., `https://secure-sbi-kyc-update-login.xyz/verify`).
3. Frontend calls `POST /reports/submit`; FastAPI computes the 0–100 ML score, enriches URLs via cached `GET /whois/{domain}` (3s timeout + fallback), stores `risk_features`, and returns the Explainable Risk Card (`status="Auto-scored"`).
4. User views the Risk Gauge, top plain-English red flags, and WHOIS badge, or checks past submissions in `GET /reports/my`.

### Storyboard B — Chrome Manifest V3 Extension Quick Scan
1. User opens the ScamSight popup on any browser tab; extension reads the active tab URL via `chrome.tabs.query`.
2. Extension sends the URL to the FastAPI backend (`POST /reports/submit` or `GET /whois/{domain}`) using configured CORS `chrome-extension://*`.
3. Popup displays the 0–100 score, top 3–5 red flags, and domain age badge with one-click reporting.

### Storyboard C — Analyst Triage & Audit Trail
1. Analyst logs in (`role="Analyst"`) and opens the Review Queue (`GET /analyst/queue?status=Auto-scored&min_risk=70`).
2. Analyst inspects full report details (`GET /reports/{id}`) including `risk_features` and `whois`.
3. Analyst moves the report to `Under Review` (`PATCH /reports/{id}/status`), verifies the indicator, adds investigation notes, and transitions it to `Confirmed` or `False Positive` (persisted in `review_logs`).
4. `Confirmed` reports immediately appear in the public searchable Community Feed (`GET /reports/feed`).

### Storyboard D — Admin Analytics Monitoring
1. Admin logs in (`role="Admin"`) and opens the Analytics Dashboard (`GET /admin/analytics`).
2. Dashboard renders total volume, status breakdown, channel vectors (`url` / `sms` / `email`), average risk score, false-positive rate, and 14-day daily trends via Recharts.

---

## 3. ASCII UI Wireframes

### 3.1 Multi-Channel Submission & Explainable Risk Card
```text
+-------------------------------------------------------------------------+
| ScamSight   [Submit] [My Reports] [Community Feed]     [User: ... ] [->]|
+-------------------------------------------------------------------------+
|  Analyze Suspicious Content                                             |
|  Channel:  (o) URL   ( ) SMS   ( ) Email                                |
|  +-------------------------------------------------------------------+  |
|  | https://secure-sbi-kyc-update-login.xyz/verify                    |  |
|  +-------------------------------------------------------------------+  |
|                                              [ Analyze & Submit Report ]|
+-------------------------------------------------------------------------+
|  Explainable Risk Card                       Status: [ Auto-scored ]    |
|  +-------------------+   WHOIS Enrichment:                              |
|  |   RISK SCORE      |   Domain: secure-sbi-kyc-update-login.xyz        |
|  |     [ 98 / 100 ]  |   Status: WHOIS Unavailable / Privacy Protected  |
|  |    HIGH RISK      |   Age:    Unavailable                            |
|  +-------------------+                                                  |
|  Top Contributing Red Flags:                                            |
|   1. [+] phishing_keyword_count = 5 (login, verify, secure, update, kyc)|
|   2. [+] hyphen_count = 4 (lookalike phishing domain pattern)           |
|   3. [+] is_suspicious_tld = True (.xyz)                                |
|   4. [+] whois_status = WHOIS Unavailable / Privacy Protected           |
+-------------------------------------------------------------------------+
```

### 3.2 Analyst Review Queue & Audit Note Drawer
```text
+-------------------------------------------------------------------------+
| Analyst Queue        Filter: Status [All Queue v] Channel [All v] Min 0 |
+------------------------------------+------------------------------------+
| Flagged Reports                    | Report #42 Detail & Review         |
| #42 [URL] Score: 98  Auto-scored   | Content: http://sbi-kyc.tk/login   |
| #41 [SMS] Score: 95  Under Review  | Features: is_https=False, kyc, .tk |
| #39 [EML] Score: 82  Auto-scored   | Review Logs:                       |
|                                    |  - Auto-scored -> Under Review     |
|                                    | Notes: [ Matches SBI KYC kit     ] |
|                                    | [Mark Confirmed] [False Positive]  |
+------------------------------------+------------------------------------+
```

### 3.3 Public Community Reporting Feed
```text
+-------------------------------------------------------------------------+
| Community Scam Feed (Confirmed Threats)                                 |
| Search: [ sbi / kyc / upi         ]   Channel: [ All v ]    [ Search ]  |
+-------------------------------------------------------------------------+
| [URL] Score: 98  | http://sbi-kyc-verify.tk/login      | Confirmed      |
| [SMS] Score: 97  | "URGENT: SBI KYC will expire..."    | Confirmed      |
| [EML] Score: 91  | "Reset your corporate password..."  | Confirmed      |
+-------------------------------------------------------------------------+
```

### 3.4 Admin Analytics Dashboard & Chrome Extension Popup
```text
+----------------------------------------------+  +----------------------+
| Admin Analytics Dashboard                    |  | ScamSight Ext (MV3)  |
| Total: 148 | Avg Risk: 64.2 | FP Rate: 4.5%  |  | Tab: example.tk      |
| +--------------------+ +-------------------+ |  | Risk: [ 96 / 100 ]   |
| | 14-Day Trend       | | Channel Vectors   | |  | Age:  3 days         |
| | [Recharts Line]    | | URL:62 SMS:54 E:32| |  | Flags:               |
| +--------------------+ +-------------------+ |  |  - .tk TLD           |
| Status: Sub:0 Auto:22 Rev:14 Conf:107 FP:5   |  |  - No HTTPS          |
|                                              |  | [ Report This URL ]  |
+----------------------------------------------+  +----------------------+
```
