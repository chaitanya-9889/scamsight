"""SQLAlchemy ORM model for platform users."""

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from .enums import UserRole, str_enum_type

if TYPE_CHECKING:
    from .report import Report
    from .review_log import ReviewLog


class User(Base):
    """Registered ScamSight account with role-based permissions."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[UserRole] = mapped_column(
        str_enum_type(UserRole, length=20),
        default=UserRole.USER,
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    reports: Mapped[list["Report"]] = relationship(back_populates="user")
    review_logs: Mapped[list["ReviewLog"]] = relationship(back_populates="analyst")
