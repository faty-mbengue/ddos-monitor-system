"""Schémas Pydantic pour les tickets d'incidents."""

from datetime import datetime
from pydantic import BaseModel, Field


class TicketBase(BaseModel):
    title: str
    description: str = ""
    severity: str = "medium"
    status: str = "new"


class TicketCreate(TicketBase):
    attack_id: int | None = None
    metrics_snapshot: str = "{}"


class TicketUpdate(BaseModel):
    """Mise à jour partielle d'un ticket."""
    status: str | None = None
    severity: str | None = None
    attack_type: str | None = None
    investigation_notes: str | None = None
    assigned_to_id: int | None = None


class TicketRead(TicketBase):
    id: int
    attack_type: str | None = None
    investigation_notes: str = ""
    created_by_id: int | None = None
    assigned_to_id: int | None = None
    attack_id: int | None = None
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None = None

    class Config:
        from_attributes = True
