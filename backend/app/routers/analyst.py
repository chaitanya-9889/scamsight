"""Analyst review queue and report lifecycle state-transition endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from ..core.security import require_roles
from ..database import get_db
from ..models import Report, ReportChannel, ReportStatus, User, UserRole
from ..schemas.reports import (
    ReportDetailResponse,
    ReportListResponse,
    ReportStatusUpdateRequest,
    ReportSummaryResponse,
)
from ..services.lifecycle import build_report_detail_response, transition_report_status

router = APIRouter(
    tags=["Analyst"],
    dependencies=[Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN))],
)

QUEUE_STATUSES = (ReportStatus.AUTO_SCORED, ReportStatus.UNDER_REVIEW)


@router.get("/analyst/queue", response_model=ReportListResponse)
def get_analyst_queue(
    status_filter: ReportStatus | None = Query(default=None, alias="status"),
    channel: ReportChannel | None = None,
    min_risk: float | None = Query(default=None, ge=0, le=100),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
) -> ReportListResponse:
    """List Auto-scored and Under Review reports for analyst triage."""
    if status_filter is not None and status_filter not in QUEUE_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Queue status filter must be 'Auto-scored' or 'Under Review'.",
        )

    conditions = [Report.status.in_(QUEUE_STATUSES)]
    if status_filter is not None:
        conditions.append(Report.status == status_filter)
    if channel is not None:
        conditions.append(Report.channel == channel)
    if min_risk is not None:
        conditions.append(Report.risk_score >= min_risk)

    total = db.scalar(select(func.count(Report.id)).where(*conditions)) or 0
    rows = db.scalars(
        select(Report)
        .options(selectinload(Report.risk_features))
        .where(*conditions)
        .order_by(Report.risk_score.desc().nullslast(), Report.created_at.desc(), Report.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return ReportListResponse(
        items=[ReportSummaryResponse.model_validate(r) for r in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@router.patch("/reports/{report_id}/status", response_model=ReportDetailResponse)
def update_report_status(
    report_id: int,
    payload: ReportStatusUpdateRequest,
    db: Session = Depends(get_db),
    current_analyst: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> ReportDetailResponse:
    """Transition a report through the strict analyst lifecycle and record a review_log."""
    report = db.scalar(
        select(Report)
        .options(selectinload(Report.risk_features), selectinload(Report.review_logs))
        .where(Report.id == report_id)
    )
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")

    updated = transition_report_status(
        db=db,
        report=report,
        analyst=current_analyst,
        new_status=payload.new_status,
        notes=payload.notes,
    )
    loaded = db.scalar(
        select(Report)
        .options(selectinload(Report.risk_features), selectinload(Report.review_logs))
        .where(Report.id == updated.id)
    )
    assert loaded is not None
    return build_report_detail_response(db, loaded)
