"""Routes API pour les indicateurs de compromission."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import require_any_analyst
from app.models.ioc import IOC
from app.models.user import User
from app.schemas.ioc import IOCCreate, IOCRead

router = APIRouter(prefix="/ioc", tags=["IOC"])


@router.post("", response_model=IOCRead, status_code=status.HTTP_201_CREATED)
def create_ioc(
    payload: IOCCreate,
    attack_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_analyst),
) -> IOC:
    """Enregistre une caracterisation IOC pour une attaque."""
    ioc = IOC(
        attack_id=attack_id,
        source_ip=payload.source_ip,
        source_country=payload.source_country,
        source_reputation=payload.source_reputation,
        destination_ip=payload.destination_ip,
        destination_port=payload.destination_port,
        destination_service=payload.destination_service,
        attack_type=payload.attack_type,
        protocol=payload.protocol,
        tcp_flags=payload.tcp_flags,
        duration_seconds=payload.duration_seconds,
        flows_count=payload.flows_count,
        packets_per_second=payload.packets_per_second,
        bytes_per_second=payload.bytes_per_second,
        severity=payload.severity,
        confidence=payload.confidence,
        verdict=payload.verdict,
        investigation_notes=payload.investigation_notes,
        created_by=current_user.username,
        created_at=datetime.now(UTC),
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return ioc


@router.get("/{attack_id}", response_model=list[IOCRead])
def list_iocs_for_attack(
    attack_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_any_analyst),
) -> list[IOC]:
    """Liste les IOC enregistres pour une attaque."""
    return db.query(IOC).filter(IOC.attack_id == attack_id).all()
