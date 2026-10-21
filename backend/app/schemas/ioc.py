"""Schemas pour les indicateurs de compromission (IOC)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class IOCCreate(BaseModel):
    """Formulaire de caracterisation IOC."""
    # Source
    source_ip: str = Field(..., description="IP source de l'attaque")
    source_country: str | None = None
    source_reputation: Literal["unknown", "suspicious", "malicious"] = "unknown"

    # Cible
    destination_ip: str
    destination_port: int
    destination_service: str | None = None

    # Signature
    attack_type: str
    protocol: str
    tcp_flags: str | None = None
    duration_seconds: float | None = None

    # Intensite
    flows_count: int
    packets_per_second: float | None = None
    bytes_per_second: float | None = None

    # Classification
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    confidence: float = Field(..., ge=0, le=100)
    verdict: Literal["true_positive", "false_positive", "suspicious"]

    # Notes
    investigation_notes: str = ""


class IOCRead(IOCCreate):
    """IOC enregistre en base."""
    id: int
    attack_id: int
    created_by: str
    created_at: datetime
