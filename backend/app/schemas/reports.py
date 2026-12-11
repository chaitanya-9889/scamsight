"""Schemas for report submission, explainable risk cards, feed, and analyst review."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..models import ReportChannel, ReportStatus
from .whois import WhoisResponse


class ReportSubmitRequest(BaseModel):
    """Payload for multi-channel scam/phishing analysis."""

    channel: ReportChannel
    content: str = Field(min_length=1, max_length=20000)

    @field_validator("content")
    @classmethod
    def reject_blank_content(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Content must not be empty or whitespace.")
        return cleaned


class RiskFeatureResponse(BaseModel):
    """Single human-readable risk feature contribution."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    feature_name: str
    feature_value: str
    impact_score: float
    description: str


class ReviewLogResponse(BaseModel):
    """Analyst status transition audit entry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    report_id: int
    analyst_id: int
    previous_status: ReportStatus
    new_status: ReportStatus
    notes: str | None = None
    reviewed_at: datetime


class ReportSummaryResponse(BaseModel):
    """Compact report representation for lists, queues, and community feed."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int | None = None
    channel: ReportChannel
    content: str
    risk_score: float | None = None
    status: ReportStatus
    created_at: datetime
    updated_at: datetime
    risk_features: list[RiskFeatureResponse] = []


class ReportDetailResponse(ReportSummaryResponse):
    """Full Explainable Risk Card including WHOIS enrichment and audit logs."""

    whois: WhoisResponse | None = None
    review_logs: list[ReviewLogResponse] = []


class ReportListResponse(BaseModel):
    """Paginated list of reports."""

    items: list[ReportSummaryResponse]
    total: int
    limit: int
    offset: int


class ReportStatusUpdateRequest(BaseModel):
    """Analyst state-transition payload."""

    new_status: ReportStatus
    notes: str | None = Field(default=None, max_length=2000)

    @field_validator("notes")
    @classmethod
    def clean_notes(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None
