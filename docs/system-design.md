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