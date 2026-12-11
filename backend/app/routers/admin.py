"""Admin analytics aggregation endpoints."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from ..core.security import require_roles
from ..database import get_db
from ..models import Report, ReportChannel, ReportStatus, UserRole
from ..schemas.admin import AdminAnalyticsResponse, DailyTrendPoint

router = APIRouter(
    prefix="/admin",
    tags=["Admin"],
    dependencies=[Depends(require_roles(UserRole.ADMIN))],
)


@router.get("/analytics", response_model=AdminAnalyticsResponse)
def get_admin_analytics(db: Session = Depends(get_db)) -> AdminAnalyticsResponse:
    """Compute real-time SQL aggregations for the Admin analytics dashboard."""
    total_reports = int(db.scalar(select(func.count(Report.id))) or 0)
    avg_risk = db.scalar(select(func.avg(Report.risk_score)))
    average_risk_score = round(float(avg_risk), 2) if avg_risk is not None else 0.0

    counts_by_status: dict[str, int] = {status.value: 0 for status in ReportStatus}
    for row_status, count in db.execute(
        select(Report.status, func.count(Report.id)).group_by(Report.status)
    ):
        key = row_status.value if isinstance(row_status, ReportStatus) else str(row_status)
        counts_by_status[key] = int(count)

    counts_by_channel: dict[str, int] = {channel.value: 0 for channel in ReportChannel}
    for row_channel, count in db.execute(
        select(Report.channel, func.count(Report.id)).group_by(Report.channel)
    ):
        key = row_channel.value if isinstance(row_channel, ReportChannel) else str(row_channel)
        counts_by_channel[key] = int(count)

    confirmed_count = counts_by_status.get(ReportStatus.CONFIRMED.value, 0)
    false_positive_count = counts_by_status.get(ReportStatus.FALSE_POSITIVE.value, 0)
    reviewed_total = confirmed_count + false_positive_count
    false_positive_rate = (
        round(false_positive_count / reviewed_total, 4) if reviewed_total > 0 else 0.0
    )

    today = datetime.now(timezone.utc).date()
    start_date = today - timedelta(days=13)
    start_dt = datetime(start_date.year, start_date.month, start_date.day, tzinfo=timezone.utc)

    date_col = func.date(Report.created_at)
    trend_rows = db.execute(
        select(
            date_col.label("day"),
            func.count(Report.id).label("total"),
            func.sum(
                case((Report.status == ReportStatus.CONFIRMED, 1), else_=0)
            ).label("confirmed"),
            func.sum(
                case((Report.status == ReportStatus.FALSE_POSITIVE, 1), else_=0)
            ).label("false_positive"),
        )
        .where(Report.created_at >= start_dt)
        .group_by(date_col)
        .order_by(date_col.asc())
    ).all()

    trend_map: dict[str, tuple[int, int, int]] = {}
    for row in trend_rows:
        day_str = row.day.isoformat() if hasattr(row.day, "isoformat") else str(row.day)
        trend_map[day_str] = (
            int(row.total or 0),
            int(row.confirmed or 0),
            int(row.false_positive or 0),
        )

    daily_trend: list[DailyTrendPoint] = []
    for offset_days in range(14):
        day = (start_date + timedelta(days=offset_days)).isoformat()
        day_total, day_confirmed, day_fp = trend_map.get(day, (0, 0, 0))
        daily_trend.append(
            DailyTrendPoint(
                date=day,
                total=day_total,
                confirmed=day_confirmed,
                false_positive=day_fp,
            )
        )

    return AdminAnalyticsResponse(
        total_reports=total_reports,
        counts_by_status=counts_by_status,
        counts_by_channel=counts_by_channel,
        average_risk_score=average_risk_score,
        confirmed_count=confirmed_count,
        false_positive_count=false_positive_count,
        false_positive_rate=false_positive_rate,
        daily_trend=daily_trend,
    )
