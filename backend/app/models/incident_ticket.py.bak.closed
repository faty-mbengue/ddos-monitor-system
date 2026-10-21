"""Table incident_tickets - gestion des tickets d'incidents DDoS."""

from datetime import UTC, datetime
from enum import StrEnum

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


class TicketStatus(StrEnum):
    NEW = "new"                          # Nouveau ticket
    TRIAGE = "triage"                    # En cours de qualification (N1)
    INVESTIGATING = "investigating"      # En cours d'investigation (N2)
    RESOLVED = "resolved"                # Résolu techniquement
    FALSE_POSITIVE = "false_positive"    # Faux positif
    CLOSED = "closed"                    # Clôturé par le N3 (après blocage IP)


class TicketSeverity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentTicket(Base):
    __tablename__ = "incident_tickets"

    id: Mapped[int] = mapped_column(primary_key=True)
    
    # Informations principales
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    
    # Sévérité et statut
    severity: Mapped[str] = mapped_column(String(10), default=TicketSeverity.MEDIUM, index=True)
    status: Mapped[str] = mapped_column(String(20), default=TicketStatus.NEW, index=True)
    
    # Métriques (JSON)
    metrics_snapshot: Mapped[str] = mapped_column(Text, default="{}")  # JSON stringifié
    
    # Attribution
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    assigned_to_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    
    # Caractérisation de l'attaque (N2)
    attack_type: Mapped[str | None] = mapped_column(String(20), nullable=True)
    investigation_notes: Mapped[str] = mapped_column(Text, default="")
    
    # Lien avec l'alerte
    attack_id: Mapped[int | None] = mapped_column(ForeignKey("attacks.id"), nullable=True)
    
    # Horodatage
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC)
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    
    # Relations
    created_by = relationship("User", foreign_keys=[created_by_id])
    assigned_to = relationship("User", foreign_keys=[assigned_to_id])
