"""Database initialization helper to create all core ScamSight tables."""

from .database import Base, engine
from .models import Report, ReviewLog, RiskFeature, User, WhoisData  # noqa: F401


def init_db() -> None:
    """Create all ORM tables in the configured database if they do not exist."""
    Base.metadata.create_all(bind=engine)


if __name__ == "__main__":
    init_db()
    print("Database tables initialized successfully.")
