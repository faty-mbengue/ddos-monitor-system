"""Modele SQLAlchemy pour les indicateurs de compromission."""

from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class IOC(Base):
    """Indicateurs de compromission pour une attaque."""
    __tablename__ = "iocs"

    id: Mapped[int] = mapped_column(primary_key=True)
    attack_id: Mapped[int] = mapped_column(ForeignKey("attacks.id", ondelete="CASCADE"))

    # Source
    source_ip: Mapped[str] = mapped_column(String(45))
    source_country: Mapped[str | None] = mapped_column(String(3), nullable=True)
    source_reputation: Mapped[str] = mapped_column(String(20), default="unknown")

    # Cible
    destination_ip: Mapped[str] = mapped_column(String(45))
    destination_port: Mapped[int] = mapped_column(Integer)
    destination_service: Mapped[str | None] = mapped_column(String(50), nullable=True)

    # Signature
    attack_type: Mapped[str] = mapped_column(String(50))
    protocol: Mapped[str] = mapped_column(String(20))
    tcp_flags: Mapped[str | None] = mapped_column(String(50), nullable=True)
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)

    # Intensite
    flows_count: Mapped[int] = mapped_column(Integer)
    packets_per_second: Mapped[float | None] = mapped_column(Float, nullable=True)
    bytes_per_second: Mapped[float | None] = mapped_column(Float, nullable=True)

    # Classification
    severity: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[float] = mapped_column(Float)
    verdict: Mapped[str] = mapped_column(String(20))

    # Metadonnees
    investigation_notes: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
