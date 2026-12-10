"""SQLAlchemy ORM model for submitted URL, SMS, and email scam reports."""

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, Float, ForeignKey, Integer, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from .enums import ReportChannel, ReportStatus, str_enum_type

if TYPE_CHECKING:
    from .review_log import ReviewLog
    from .risk_feature import RiskFeature
    from .user import User


class Report(Base):
    """Submitted suspicious item tracked across the 5-state review lifecycle."""

    __tablename__ = "reports"
    __table_args__ = (
        CheckConstraint(
            "(risk_score IS NULL) OR (risk_score >= 0 AND risk_score <= 100)",
            name="ck_reports_risk_score_range",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    channel: Mapped[ReportChannel] = mapped_column(
        str_enum_type(ReportChannel, length=16),
        nullable=False,
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    status: Mapped[ReportStatus] = mapped_column(
        str_enum_type(ReportStatus, length=32),
        default=ReportStatus.SUBMITTED,
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    user: Mapped["User | None"] = relationship(back_populates="reports")
    risk_features: Mapped[list["RiskFeature"]] = relationship(
        back_populates="report",
        cascade="all, delete-orphan",
    )
    review_logs: Mapped[list["ReviewLog"]] = relationship(
        back_populates="report",
        cascade="all, delete-orphan",
    )
