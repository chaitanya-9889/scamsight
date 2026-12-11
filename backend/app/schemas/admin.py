"""Schemas for the Admin analytics dashboard endpoint."""

from __future__ import annotations

from pydantic import BaseModel


class DailyTrendPoint(BaseModel):
    """Single day bucket in the 14-day submission trend."""

    date: str
    total: int
    confirmed: int
    false_positive: int


class AdminAnalyticsResponse(BaseModel):
    """Aggregated submission, accuracy, and vector analytics from Neon."""

    total_reports: int
    counts_by_status: dict[str, int]
    counts_by_channel: dict[str, int]
    average_risk_score: float
    confirmed_count: int
    false_positive_count: int
    false_positive_rate: float
    daily_trend: list[DailyTrendPoint]
