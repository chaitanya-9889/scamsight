# ScamSight — Object-Oriented Architecture & Behavioral Diagrams

## 1. Use Case Model

```mermaid
flowchart LR
    User["Everyday User"]
    Analyst["Security Analyst"]
    Admin["Platform Admin"]
    Ext["Chrome Extension (MV3)"]
    WhoisReg["External WHOIS Registry"]

    subgraph ScamSight["ScamSight Platform"]
        UC_Auth(["Register & JWT Login"])
        UC_Submit(["Submit URL, SMS, or Email"])
        UC_Card(["Inspect Explainable Risk Card & History"])
        UC_Whois(["Enrich Domain via Cached WHOIS"])
        UC_Feed(["Browse Public Confirmed Feed"])
        UC_Queue(["Triage Queue & Override Verdict"])
        UC_Analytics(["View Admin Analytics Dashboard"])
    end

    User --> UC_Auth
    User --> UC_Submit
    User --> UC_Card
    User --> UC_Feed

    Ext --> UC_Submit
    Ext --> UC_Whois

    Analyst --> UC_Auth
    Analyst --> UC_Card
    Analyst --> UC_Queue
    Analyst --> UC_Feed

    Admin --> UC_Auth
    Admin --> UC_Queue
    Admin --> UC_Analytics

    UC_Submit -.->|"include (URL channel)"| UC_Whois
    UC_Whois -->|"3s timeout query"| WhoisReg
```

---

## 2. Class Diagram (ORM Domain Entities & Services)

```mermaid
classDiagram
    class User {
        +int id
        +str email
        +str password_hash
        +UserRole role
        +datetime created_at
    }

    class Report {
        +int id
        +int user_id
        +ReportChannel channel
        +str content
        +float risk_score
        +ReportStatus status
        +datetime created_at
        +datetime updated_at
    }

    class RiskFeature {
        +int id
        +int report_id
        +str feature_name
        +str feature_value
        +float impact_score
        +str description
    }

    class WhoisData {
        +int id
        +str domain
        +str registrar
        +datetime creation_date
        +int domain_age_days
        +str status
        +datetime fetched_at
    }

    class ReviewLog {
        +int id
        +int report_id
        +int analyst_id
        +ReportStatus previous_status
        +ReportStatus new_status
        +str notes
        +datetime reviewed_at
    }

    class AuthService {
        +hash_password(plain_password) str
        +verify_password(plain_password, password_hash) bool
        +create_access_token(user) str
        +decode_access_token(token) dict
        +get_current_user(credentials, db) User
        +require_roles(allowed_roles) Callable
    }

    class MLPredictor {
        +warm_up_models() None
        +extract_url_signals(url) ParsedUrlSignals
        +predict_url(url) dict
        +predict_text(text) dict
    }

    class WhoisService {
        +timedelta CACHE_TTL
        +float WHOIS_TIMEOUT_SECONDS
        +normalize_domain(value) str
        +get_cached_whois(db, url_or_domain) WhoisResponse
        +lookup_whois(db, url_or_domain) WhoisResponse
    }

    class LifecycleService {
        +dict ANALYST_TRANSITIONS
        +transition_report_status(db, report, analyst, new_status, notes) Report
        +build_report_detail_response(db, report, whois_resp) ReportDetailResponse
    }

    User "1" --> "0..*" Report : submits
    User "1" --> "0..*" ReviewLog : authors
    Report "1" *-- "1..*" RiskFeature : explained_by
    Report "1" *-- "0..*" ReviewLog : audited_by
    WhoisData "0..1" ..> "0..*" Report : enriches_url

    AuthService ..> User : authenticates
    MLPredictor ..> RiskFeature : generates
    WhoisService ..> WhoisData : reads_writes_cache
    LifecycleService ..> Report : transitions
    LifecycleService ..> ReviewLog : records
```

---

## 3. Sequence Diagram 1 — Multi-Channel Submission, ML Scoring & Cached WHOIS

```mermaid
sequenceDiagram
    actor U as User (ScanPage / Extension)
    participant API as FastAPI (/reports/submit)
    participant Auth as AuthService (JWT)
    participant DB as Neon PostgreSQL
    participant ML as MLPredictor (XGBoost / TF-IDF)
    participant WHOIS as WhoisService (7d Cache / 3s Timeout)
    participant Reg as External WHOIS Server

    U->>API: POST /reports/submit (Bearer JWT, channel, content)
    API->>Auth: get_current_user(JWT)
    Auth->>DB: SELECT user by sub id
    DB-->>Auth: User record
    Auth-->>API: Authenticated User

    API->>DB: INSERT Report (status="Submitted")
    DB-->>API: report.id

    alt channel == "url"
        API->>ML: predict_url(content)
        ML-->>API: risk_score (0-100) + top TreeSHAP features
        API->>WHOIS: lookup_whois(db, content)
        WHOIS->>DB: SELECT whois_data WHERE domain = normalized
        alt Cache hit (< 7 days)
            DB-->>WHOIS: Cached WhoisData
        else Cache miss or stale
            WHOIS->>Reg: whois.whois(domain) [3.0s ThreadPoolExecutor]
            alt Success with creation_date
                Reg-->>WHOIS: Registrar + creation_date
                WHOIS->>DB: Upsert WhoisData (status="OK")
            else Timeout / Error / Redacted
                WHOIS->>DB: Upsert WhoisData (status="WHOIS Unavailable / Privacy Protected")
            end
        end
        WHOIS-->>API: WhoisResponse (add age <30d or unavailable RiskFeature)
    else channel == "sms" or "email"
        API->>ML: predict_text(content)
        ML-->>API: risk_score (0-100) + top TF-IDF weights
    end

    API->>DB: INSERT RiskFeature rows + UPDATE Report (status="Auto-scored")
    DB-->>API: Committed Report + features
    API-->>U: 201 Created (Explainable Risk Card JSON)
```

---

## 4. Sequence Diagram 2 — Analyst Review, Verdict Override & Community Feed

```mermaid
sequenceDiagram
    actor A as Security Analyst
    actor Public as Community User
    participant API as FastAPI (analyst.py / reports.py)
    participant Auth as AuthService (require_roles)
    participant LC as LifecycleService
    participant DB as Neon PostgreSQL

    A->>API: GET /analyst/queue (Bearer JWT)
    API->>Auth: require_roles("Analyst", "Admin")
    Auth-->>API: Authorized Analyst (or 403 for User)
    API->>DB: SELECT reports WHERE status IN ("Auto-scored", "Under Review")
    DB-->>API: Queue items sorted by risk_score DESC
    API-->>A: 200 OK (ReportListResponse)

    A->>API: PATCH /reports/{id}/status (new_status="Under Review")
    API->>LC: transition_report_status(db, report, analyst, "Under Review")
    LC->>LC: Validate ANALYST_TRANSITIONS["Auto-scored"]
    LC->>DB: UPDATE reports.status="Under Review" + INSERT review_logs
    DB-->>LC: Committed Report
    LC-->>API: ReportDetailResponse
    API-->>A: 200 OK (status="Under Review")

    A->>API: PATCH /reports/{id}/status (new_status="Confirmed", notes="SBI KYC phishing")
    API->>LC: transition_report_status(db, report, analyst, "Confirmed", notes)
    LC->>LC: Validate ANALYST_TRANSITIONS["Under Review"]
    LC->>DB: UPDATE reports.status="Confirmed" + INSERT review_logs
    DB-->>LC: Committed Report
    API-->>A: 200 OK (status="Confirmed", updated review_logs)

    Note over A,DB: Any invalid jump or edit on Confirmed / False Positive returns 400 Bad Request

    Public->>API: GET /reports/feed?channel=url&search=kyc (no auth)
    API->>DB: SELECT reports WHERE status="Confirmed"
    DB-->>API: Confirmed scam reports
    API-->>Public: 200 OK (Public Community Feed)
```
