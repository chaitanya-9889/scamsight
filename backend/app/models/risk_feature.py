"""SQLAlchemy ORM model for per-report explainable ML risk signals."""

from typing import TYPE_CHECKING

from sqlalchemy import Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base

if TYPE_CHECKING:
    from .report import Report


class RiskFeature(Base):
    """Human-readable feature contribution explaining a report's risk score."""

    __tablename__ = "risk_features"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("reports.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    feature_name: Mapped[str] = mapped_column(String(120), nullable=False)
    feature_value: Mapped[str] = mapped_column(String(255), nullable=False)
    impact_score: Mapped[float] = mapped_column(Float, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)

    report: Mapped["Report"] = relationship(back_populates="risk_features")
