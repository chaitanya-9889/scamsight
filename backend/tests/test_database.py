"""Database schema and health endpoint verification tests."""

from fastapi.testclient import TestClient
from sqlalchemy import inspect
from sqlalchemy.orm import Session

from app.database import engine
from app.main import app
from app.models import Report, ReportChannel, ReportStatus, ReviewLog, RiskFeature, User, UserRole, WhoisData

EXPECTED_TABLES = {
    "users",
    "reports",
    "risk_features",
    "whois_data",
    "review_logs",
}


def test_health_endpoint() -> None:
    """GET /health returns 200 and expected status payload."""
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_health_db_endpoint() -> None:
    """GET /health/db executes SELECT 1 against Neon and returns 200."""
    with TestClient(app) as client:
        response = client.get("/health/db")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "connected"}


def test_core_tables_and_foreign_keys_exist() -> None:
    """All 5 core tables and their foreign keys exist in Neon PostgreSQL."""
    inspector = inspect(engine)
    table_names = set(inspector.get_table_names(schema="public"))
    assert EXPECTED_TABLES.issubset(table_names)

    report_fks = {fk["referred_table"] for fk in inspector.get_foreign_keys("reports")}
    feature_fks = {fk["referred_table"] for fk in inspector.get_foreign_keys("risk_features")}
    review_fks = {fk["referred_table"] for fk in inspector.get_foreign_keys("review_logs")}

    assert "users" in report_fks
    assert "reports" in feature_fks
    assert {"reports", "users"}.issubset(review_fks)


def test_orm_models_round_trip_rolled_back() -> None:
    """ORM relationships and constraints persist cleanly inside a rolled-back transaction."""
    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            with Session(bind=connection) as session:
                user = User(
                    email="pytest-user@scamsight.local",
                    password_hash="hashed-secret",
                    role=UserRole.ANALYST,
                )
                session.add(user)
                session.flush()

                report = Report(
                    user_id=user.id,
                    channel=ReportChannel.URL,
                    content="https://example-kyc-update.test",
                    risk_score=85.0,
                    status=ReportStatus.AUTO_SCORED,
                )
                session.add(report)
                session.flush()

                feature = RiskFeature(
                    report_id=report.id,
                    feature_name="suspicious_keyword",
                    feature_value="kyc",
                    impact_score=0.45,
                    description="Contains banking KYC lure keyword.",
                )
                whois = WhoisData(
                    domain="example-kyc-update.test",
                    registrar=None,
                    creation_date=None,
                    domain_age_days=None,
                    status="WHOIS Unavailable / Privacy Protected",
                )
                review = ReviewLog(
                    report_id=report.id,
                    analyst_id=user.id,
                    previous_status=ReportStatus.AUTO_SCORED,
                    new_status=ReportStatus.CONFIRMED,
                    notes="Confirmed phishing pattern during pytest verification.",
                )
                session.add_all([feature, whois, review])
                session.flush()

                assert report.id is not None
                assert feature.report_id == report.id
                assert review.analyst_id == user.id
                assert whois.id is not None
        finally:
            transaction.rollback()
