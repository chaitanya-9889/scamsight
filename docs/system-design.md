# ScamSight — Data & Functional Architecture

## 1. Entity Relationship Diagram (Database Schema)

```mermaid
erDiagram
    USERS ||--o{ REPORTS : submits
    USERS ||--o{ REVIEW_LOGS : audits
    REPORTS ||--|{ RISK_FEATURES : explains
    REPORTS ||--o{ REVIEW_LOGS : tracks
    WHOIS_DATA ||--o{ REPORTS : enriches_domain

    USERS {
        int id PK
        string email UK
        string password_hash
        string role "User | Analyst | Admin"
        timestamp created_at
    }

    REPORTS {
        int id PK
        int user_id FK
        string channel "url | sms | email"
        text content
        float risk_score "0-100"
        string status "Submitted | Auto-scored | Under Review | Confirmed | False Positive"
        timestamp created_at
        timestamp updated_at
    }

    RISK_FEATURES {
        int id PK
        int report_id FK
        string feature_name
        string feature_value
        float impact_score
        string description
    }

    WHOIS_DATA {
        int id PK
        string domain UK
        string registrar
        timestamp creation_date
        int domain_age_days
        string status "OK | Privacy Protected | Unavailable"
        timestamp fetched_at
    }

    REVIEW_LOGS {
        int id PK
        int report_id FK
        int analyst_id FK
        string previous_status
        string new_status
        text notes
        timestamp reviewed_at
    }
```

---

## 2. Level-0 Context Diagram

```mermaid
flowchart LR
    U["Standard User (Web Portal & Chrome Extension)"]
    A["Security Analyst"]
    AD["Platform Admin"]
    SS["ScamSight Platform (React Portal + FastAPI API + ML Engine + Neon PostgreSQL)"]
    W["External WHOIS Registries"]

    U -->|"Submit URL, SMS, or email; browse Confirmed feed"| SS
    SS -->|"0-100 risk score, red flags, domain age, feed"| U
    A -->|"Inspect queue, transition states, log audit notes"| SS
    SS -->|"Flagged reports, risk features, review history"| A
    AD -->|"Request platform analytics & accuracy metrics"| SS
    SS -->|"Volume, channel, and false-positive aggregations"| AD
    SS -->|"Domain WHOIS query (3s timeout)"| W
    W -->|"Registrar & creation date (or timeout/redacted)"| SS
```

---

## 3. Level-1 Data Flow Diagram (DFD)

```mermaid
flowchart TD
    EXT_U["User / Chrome Extension"]
    EXT_A["Analyst / Admin"]
    EXT_W["External WHOIS Server"]

    P1["1.0 Authenticate & Enforce RBAC (JWT + bcrypt)"]
    P2["2.0 Submit & Validate Report (URL / SMS / Email)"]
    P3["3.0 Explainable ML Scoring Engine (XGBoost URL + TF-IDF Text)"]
    P4["4.0 Cached WHOIS Enrichment (7-Day TTL, 3s Timeout)"]
    P5["5.0 Analyst Review State Machine & Audit Logger"]
    P6["6.0 Community Feed & Admin Analytics Aggregator"]

    D1[("D1: users")]
    D2[("D2: reports")]
    D3[("D3: risk_features")]
    D4[("D4: whois_data")]
    D5[("D5: review_logs")]

    EXT_U -->|"Credentials / Bearer JWT"| P1
    EXT_A -->|"Credentials / Bearer JWT"| P1
    P1 <-->|"Verify user & role"| D1

    EXT_U -->|"Channel + content"| P2
    P2 -->|"Create Submitted report"| D2
    P2 -->|"Normalized input"| P3
    P3 -->|"Score (0-100) + top features"| D3
    P3 -->|"Update risk_score & Auto-scored"| D2
    P2 -->|"URL hostname"| P4
    P4 <-->|"Read/write 7-day cache"| D4
    P4 <-->|"Fallback query (3s limit)"| EXT_W
    P4 -->|"Age / unavailable signal"| D3

    EXT_A -->|"Queue query / status update + notes"| P5
    P5 -->|"Read/update status"| D2
    P5 -->|"Append transition record"| D5

    EXT_U -->|"Search Confirmed feed"| P6
    EXT_A -->|"Request Admin analytics"| P6
    D2 -->|"Confirmed reports & SQL metrics"| P6
    D3 -->|"Explainability cards"| P6
    P6 -->|"Feed items / dashboard charts"| EXT_U
    P6 -->|"Aggregated metrics"| EXT_A
```
