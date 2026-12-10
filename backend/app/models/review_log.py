"""SQLAlchemy ORM model for analyst review audit entries."""

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, Integer, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from .enums import ReportStatus, str_enum_type

if TYPE_CHECKING:
    from .report import Report
    from .user import User


class ReviewLog(Base):
    """Audit record capturing an analyst's status transition and notes."""

    __tablename__ = "review_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("reports.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    analyst_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    previous_status: Mapped[ReportStatus] = mapped_column(
        str_enum_type(ReportStatus, length=32),
        nullable=False,
    )
    new_status: Mapped[ReportStatus] = mapped_column(
        str_enum_type(ReportStatus, length=32),
        nullable=False,
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    report: Mapped["Report"] = relationship(back_populates="review_logs")
    analyst: Mapped["User"] = relationship(back_populates="review_logs")
