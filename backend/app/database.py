"""Database engine, session lifecycle, and declarative base configuration."""

import os
from collections.abc import Generator
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

ENV_PATH = Path(__file__).resolve().parents[1] / ".env"
load_dotenv(dotenv_path=ENV_PATH)

def _normalize_database_url(url: str) -> str:
    """Normalize Neon PostgreSQL URLs to explicitly use the installed psycopg2 driver."""
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql+psycopg2://", 1)
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+psycopg2://", 1)
    return url


DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is not configured. Check backend/.env.")

# pool_pre_ping prevents stale-connection failures after Neon auto-suspend.
engine = create_engine(_normalize_database_url(DATABASE_URL), pool_pre_ping=True)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    """Shared SQLAlchemy declarative base for all ScamSight ORM models."""


def get_db() -> Generator[Session, None, None]:
    """Yield a request-scoped database session and ensure it always closes."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
