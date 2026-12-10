"""ScamSight FastAPI application entrypoint and health endpoints."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, status
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from .database import get_db
from .init_db import init_db


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
    """Ensure core database tables exist when the API starts."""
    init_db()
    yield


app = FastAPI(title="ScamSight API", lifespan=lifespan)


@app.get("/health")
def health_check() -> dict[str, str]:
    """Lightweight liveness check."""
    return {"status": "ok"}


@app.get("/health/db")
def database_health_check(db: Session = Depends(get_db)) -> dict[str, str]:
    """Verify connectivity to Neon PostgreSQL with a lightweight SELECT 1 query."""
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database connection failed",
        ) from exc
    return {"status": "ok", "database": "connected"}
