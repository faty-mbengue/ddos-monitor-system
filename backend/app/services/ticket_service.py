"""Service de gestion des tickets d'incidents."""

import asyncio
import json
import logging
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app.models.attack import Attack
from app.models.incident_ticket import IncidentTicket, TicketSeverity, TicketStatus
from app.services.broadcast import CHANNEL_TICKETS, broadcaster

logger = logging.getLogger(__name__)


def _ticket_payload(ticket: IncidentTicket) -> dict:
    """Représentation légère d'un ticket pour le WebSocket."""
    return {
        "id": ticket.id,
        "title": ticket.title,
        "severity": ticket.severity,
        "status": ticket.status,
        "attack_type": ticket.attack_type,
        "assigned_to_id": ticket.assigned_to_id,
        "updated_at": ticket.updated_at.isoformat() if ticket.updated_at else None,
    }


async def notify_ticket_event(event_type: str, ticket: IncidentTicket) -> None:
    """Diffuse un événement ticket sur le canal WebSocket /ws/tickets."""
    try:
        await broadcaster.publish(
            CHANNEL_TICKETS,
            {"type": event_type, "ticket": _ticket_payload(ticket)},
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Broadcast ticket %s echoue : %s", event_type, exc)


def schedule_ticket_event(event_type: str, ticket: IncidentTicket) -> None:
    """
    Planifie la diffusion d'un événement ticket depuis un contexte synchrone.
    Ne fait rien si aucune boucle asyncio n'est active.
    """
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    loop.create_task(notify_ticket_event(event_type, ticket))


def create_ticket_from_attack(db: Session, attack: Attack) -> IncidentTicket:
    """
    Crée automatiquement un ticket d'incident à partir d'une attaque détectée.
    Appelé par le pipeline d'analyse quand une attaque est confirmée.
    """
    severity_map = {
        "LOW": TicketSeverity.LOW,
        "MEDIUM": TicketSeverity.MEDIUM,
        "HIGH": TicketSeverity.HIGH,
        "CRITICAL": TicketSeverity.CRITICAL,
    }
    severity = severity_map.get(attack.severity, TicketSeverity.MEDIUM)

    ticket = IncidentTicket(
        title=f"Alerte {attack.attack_type} - {attack.source_ip}",
        description=(
            f"Attaque {attack.attack_type} détectée depuis {attack.source_ip} "
            f"vers {attack.destination_ip}"
        ),
        severity=severity,
        status=TicketStatus.NEW,
        metrics_snapshot=json.dumps({
            "attack_type": attack.attack_type,
            "source_ip": attack.source_ip,
            "destination_ip": attack.destination_ip,
            "flows_count": attack.flows_count,
            "total_bytes": attack.total_bytes,
            "total_packets": attack.total_packets,
            "duration": attack.duration,
            "avg_confidence": attack.avg_confidence,
            "timestamp": attack.timestamp.isoformat() if attack.timestamp else None,
        }),
        attack_id=attack.id,
    )

    db.add(ticket)
    db.commit()
    db.refresh(ticket)

    # Diffuser l'événement APRÈS le commit, avant le return
    schedule_ticket_event("ticket_created", ticket)

    return ticket
