"""Multi-channel report submission, user history, community feed, and report detail endpoints."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

REPO_ROOT = str(Path(__file__).resolve().parents[3])
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from ml.predictor import predict_text, predict_url  # noqa: E402

from ..core.security import get_current_user  # noqa: E402
from ..database import get_db  # noqa: E402
from ..models import Report, ReportChannel, ReportStatus, RiskFeature, User, UserRole  # noqa: E402
from ..schemas.reports import (  # noqa: E402
    ReportDetailResponse,
    ReportListResponse,
    ReportSubmitRequest,
    ReportSummaryResponse,
)
from ..schemas.whois import WhoisResponse  # noqa: E402
from ..services.lifecycle import build_report_detail_response  # noqa: E402
from ..services.whois_service import FALLBACK_STATUS, lookup_whois  # noqa: E402

router = APIRouter(prefix="/reports", tags=["Reports"])


def _build_whois_feature(whois_resp: WhoisResponse | None) -> RiskFeature | None:
    """Create an explainable RiskFeature when a URL domain is newly registered or WHOIS fails."""
    if whois_resp is None:
        return RiskFeature(
            feature_name="whois_status",
            feature_value=FALLBACK_STATUS,
            impact_score=0.35,
            description="WHOIS lookup could not verify domain registration details.",
        )

    if whois_resp.domain_age_days is not None and whois_resp.domain_age_days < 30:
        return RiskFeature(
            feature_name="whois_domain_age",
            feature_value=f"{whois_resp.domain_age_days} days",
            impact_score=0.85,
            description=(
                f"Domain '{whois_resp.domain}' was registered {whois_resp.domain_age_days} "
                f"day(s) ago (under 30 days)."
            ),
        )

    if whois_resp.status == FALLBACK_STATUS or whois_resp.domain_age_days is None:
        return RiskFeature(
            feature_name="whois_status",
            feature_value=FALLBACK_STATUS,
            impact_score=0.35,
            description=f"WHOIS data for '{whois_resp.domain}' is unavailable or privacy-protected.",
        )

    return None


@router.post("/submit", response_model=ReportDetailResponse, status_code=status.HTTP_201_CREATED)
def submit_report(
    payload: ReportSubmitRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportDetailResponse:
    """Submit a URL, SMS, or email for explainable ML scoring and optional WHOIS enrichment."""
    report = Report(
        user_id=current_user.id,
        channel=payload.channel,
        content=payload.content,
        status=ReportStatus.SUBMITTED,
    )
    db.add(report)
    db.flush()

    if payload.channel == ReportChannel.URL:
        prediction = predict_url(payload.content)
        try:
            whois_resp: WhoisResponse | None = lookup_whois(db, payload.content)
        except ValueError:
            whois_resp = None
    else:
        prediction = predict_text(payload.content)
        whois_resp = None

    features = [
        RiskFeature(
            report_id=report.id,
            feature_name=item["feature_name"],
            feature_value=item["feature_value"],
            impact_score=item["impact_score"],
            description=item["description"],
        )
        for item in prediction["top_features"]
    ]

    if payload.channel == ReportChannel.URL:
        whois_feature = _build_whois_feature(whois_resp)
        if whois_feature is not None:
            whois_feature.report_id = report.id
            features.append(whois_feature)

    db.add_all(features)
    report.risk_score = float(prediction["risk_score"])
    report.status = ReportStatus.AUTO_SCORED
    report.updated_at = datetime.now(timezone.utc)
    db.commit()

    loaded = db.scalar(
        select(Report)
        .options(selectinload(Report.risk_features), selectinload(Report.review_logs))
        .where(Report.id == report.id)
    )
    assert loaded is not None
    return build_report_detail_response(db, loaded, whois_resp)


@router.get("/my", response_model=ReportListResponse)
def get_my_reports(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportListResponse:
    """Return reports submitted by the logged-in user, newest first."""
    base_filter = Report.user_id == current_user.id
    total = db.scalar(select(func.count(Report.id)).where(base_filter)) or 0
    rows = db.scalars(
        select(Report)
        .options(selectinload(Report.risk_features))
        .where(base_filter)
        .order_by(Report.created_at.desc(), Report.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return ReportListResponse(
        items=[ReportSummaryResponse.model_validate(r) for r in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@router.get("/feed", response_model=ReportListResponse)
def get_community_feed(
    channel: ReportChannel | None = None,
    search: str | None = None,
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
) -> ReportListResponse:
    """Public searchable feed displaying only Confirmed scam reports."""
    conditions = [Report.status == ReportStatus.CONFIRMED]
    if channel is not None:
        conditions.append(Report.channel == channel)
    if search and search.strip():
        conditions.append(Report.content.ilike(f"%{search.strip()}%"))

    total = db.scalar(select(func.count(Report.id)).where(*conditions)) or 0
    rows = db.scalars(
        select(Report)
        .options(selectinload(Report.risk_features))
        .where(*conditions)
        .order_by(Report.updated_at.desc(), Report.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return ReportListResponse(
        items=[ReportSummaryResponse.model_validate(r) for r in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@router.get("/{report_id}", response_model=ReportDetailResponse)
def get_report_detail(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportDetailResponse:
    """Return full report details including risk features, WHOIS cache, and review logs."""
    report = db.scalar(
        select(Report)
        .options(selectinload(Report.risk_features), selectinload(Report.review_logs))
        .where(Report.id == report_id)
    )
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")

    is_privileged = current_user.role in (UserRole.ANALYST, UserRole.ADMIN)
    is_owner = report.user_id == current_user.id
    is_confirmed = report.status == ReportStatus.CONFIRMED
    if not (is_privileged or is_owner or is_confirmed):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to view this report",
        )

    return build_report_detail_response(db, report)
