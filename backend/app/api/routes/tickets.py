from app.services.opnsense_service import bloquer_ip_opnsense
from app.api.deps import AnalystUser, DbSession
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import (
    require_admin,
    require_analyst_1,
    require_analyst_2,
    require_analyst_3,
    require_any_analyst,
)
#from app.services.opnsense_service import bloquer_ip_opnsense
from app.models.incident_ticket import IncidentTicket, TicketStatus
from app.models.user import User
from app.schemas.ticket import TicketCreate, TicketRead
from app.services.ticket_service import notify_ticket_event
from app.services.broadcast import CHANNEL_ALERTS, broadcaster

router = APIRouter(prefix="/tickets", tags=["tickets"])


@router.get("", response_model=list[TicketRead])
def list_tickets(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_analyst),
):
    """Liste tous les tickets d'incidents."""
    return db.query(IncidentTicket).order_by(IncidentTicket.created_at.desc()).all()


@router.get("/{ticket_id}", response_model=TicketRead)
def get_ticket(
    ticket_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_analyst),
):
    """Récupère un ticket par son ID."""
    ticket = db.query(IncidentTicket).filter(IncidentTicket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket introuvable")
    return ticket


@router.post("", response_model=TicketRead, status_code=201)
async def create_ticket(
    payload: TicketCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_analyst),
):
    """Crée un nouveau ticket d'incident."""
    # Refuser un ticket 'Attaque ...' sans attack_id
    if not getattr(payload, "attack_id", None) and payload.title.startswith("Attaque "):
        raise HTTPException(
            status_code=400,
            detail="Un ticket 'Attaque ...' doit avoir un attack_id",
        )

    ticket = IncidentTicket(**payload.model_dump(), created_by_id=current_user.id)
    db.add(ticket)
    db.commit()
    db.refresh(ticket)

    # Diffuser l'événement WebSocket
    await notify_ticket_event("ticket_created", ticket)

    return ticket


@router.patch("/{ticket_id}/qualify", response_model=TicketRead)
async def qualify_ticket(
    ticket_id: int,
    is_attack: bool,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_1),
):
    """
    Qualification du ticket par l'Analyste N1.
    - is_attack=True  → escalade vers N2 (status=investigating)
    - is_attack=False → faux positif (status=false_positive)
    """
    ticket = db.query(IncidentTicket).filter(IncidentTicket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket introuvable")

    if is_attack:
        ticket.status = TicketStatus.INVESTIGATING
    else:
        ticket.status = TicketStatus.FALSE_POSITIVE
        ticket.resolved_at = datetime.now(UTC)

    ticket.updated_at = datetime.now(UTC)
    db.commit()
    db.refresh(ticket)

    await notify_ticket_event("ticket_qualified", ticket)
    return ticket


@router.patch("/{ticket_id}/characterize", response_model=TicketRead)
async def characterize_ticket(
    ticket_id: int,
    attack_type: str,
    investigation_notes: str = "",
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_2),
):
    """
    Caractérisation de l'attaque par l'Analyste N2.
    - attack_type : SYN, UDP, DNS, LDAP, etc.
    """
    ticket = db.query(IncidentTicket).filter(IncidentTicket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket introuvable")

    ticket.attack_type = attack_type
    ticket.investigation_notes = investigation_notes
    ticket.assigned_to_id = current_user.id
    ticket.updated_at = datetime.now(UTC)
    db.commit()
    db.refresh(ticket)

    await notify_ticket_event("ticket_characterized", ticket)
    return ticket

# L'import en haut du fichier :
#from app.services.opnsense_service import bloquer_ip_opnsense
@router.post("/{ticket_id}/block-ip", summary="Bloquer l'IP du ticket sur OPNsense")
async def block_ticket_ip(                          # ← async maintenant
    ticket_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_3),
):
    from app.models.attack import Attack

    ticket = db.query(IncidentTicket).filter(IncidentTicket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket introuvable")

    attack = None
    source_ip = None
    if ticket.attack_id:
        attack = db.query(Attack).filter(Attack.id == ticket.attack_id).first()
        if attack:
            source_ip = attack.source_ip

    if not source_ip:
        raise HTTPException(status_code=400, detail="Aucune IP source associée à ce ticket")

    succes = bloquer_ip_opnsense(source_ip)
    if not succes:
        raise HTTPException(status_code=500, detail="Erreur de communication avec OPNsense")

    now = datetime.now(UTC)

    # Fermer toutes les attaques de cette IP
    attacks_ip = db.query(Attack).filter(Attack.source_ip == source_ip).all()
    attack_ids = []
    for a in attacks_ip:
        a.status = "CLOSED"
        attack_ids.append(a.id)

    # Fermer tous les tickets ouverts de cette IP
    open_statuses = [
        TicketStatus.NEW, TicketStatus.TRIAGE,
        TicketStatus.INVESTIGATING, TicketStatus.RESOLVED,
    ]
    siblings = (
        db.query(IncidentTicket)
        .filter(
            IncidentTicket.attack_id.in_(attack_ids),
            IncidentTicket.status.in_(open_statuses),
        )
        .all()
    )
    for t in siblings:
        t.status = TicketStatus.CLOSED
        t.resolved_at = now
        t.updated_at = now
        t.investigation_notes = (t.investigation_notes or "") + (
            f"\n[{now.isoformat()}] IP {source_ip} bloquée sur OPNsense par {current_user.username}."
        )

    db.commit()

    # 🔔 NOTIFIER LE FRONTEND (ce qui manquait !)
    for a_id in attack_ids:
        await broadcaster.publish(
            CHANNEL_ALERTS,
            {"type": "attack_closed", "data": {"id": a_id}},
        )
    for t in siblings:
        await notify_ticket_event("ticket_closed", t)

    return {
        "blocked": True,
        "ip": source_ip,
        "closed_tickets": len(siblings),
        "closed_attacks": len(attack_ids),
    }

@router.patch("/{ticket_id}/close", response_model=TicketRead)
async def close_ticket(
    ticket_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_3),
):
    """
    Cloture definitive du ticket par l'Analyste N3.

    REGLE METIER : impossible de cloturer si l'IP source n'est pas bloquee.
    """
    from app.services.firewall import firewall
    from app.models.attack import Attack

    ticket = db.query(IncidentTicket).filter(IncidentTicket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket introuvable")

    if ticket.status not in (TicketStatus.INVESTIGATING, TicketStatus.RESOLVED):
        raise HTTPException(
            status_code=400,
            detail=f"Impossible de cloturer un ticket en statut '{ticket.status}'.",
        )

    attack = None
    source_ip = None
    if ticket.attack_id:
        attack = db.query(Attack).filter(Attack.id == ticket.attack_id).first()
        if attack:
            source_ip = attack.source_ip

    if not source_ip:
        raise HTTPException(
            status_code=400,
            detail="Aucune IP source associee. Blocage IP requis avant cloture.",
        )

    # Verifier que l'IP est bloquee
    # Verifier via iptables directement
    import subprocess
    blocked_ips = []
    try:
        # Utiliser la commande iptables pour lister les IP bloquees
        code, output = subprocess.getstatusoutput(
            "iptables -L DDOS_MONITOR -n 2>/dev/null | grep DROP | awk '{print $4}'"
        )
        if code == 0 and output:
            blocked_ips = [ip.strip() for ip in output.split('\n') if ip.strip()]
    except Exception as e:
        import logging
        logging.getLogger(__name__).warning(f"iptables list erreur : {e}")
        blocked_ips = []

    # Fallback : chercher dans les notes d'investigation
    if not blocked_ips and ticket.investigation_notes:
        if f"IP {source_ip} bloquee" in ticket.investigation_notes:
            blocked_ips.append(source_ip)

    if source_ip not in blocked_ips:
        raise HTTPException(
            status_code=400,
            detail=f"REGLE DE SECURITE : l'IP {source_ip} n'a pas ete bloquee. "
                   f"Bloquez d'abord l'IP source avant de cloturer l'incident.",
        )

    ticket.status = TicketStatus.CLOSED
    ticket.resolved_at = datetime.now(UTC)
    ticket.updated_at = datetime.now(UTC)
    note = f"\n[{datetime.now(UTC).isoformat()}] Ticket cloture par {current_user.username} (IP {source_ip} bloquee)"
    ticket.investigation_notes = (ticket.investigation_notes or "") + note
    db.commit()
    db.refresh(ticket)

    await notify_ticket_event("ticket_closed", ticket)
    
    # Envoyer le signal de fermeture de l'attaque a l'interface
    if ticket.attack_id:
        await broadcaster.publish(
            CHANNEL_ALERTS,
            {"type": "attack_closed", "data": {"id": ticket.attack_id}}
        )
        
    return ticket


@router.patch("/{ticket_id}/resolve", response_model=TicketRead)
async def resolve_ticket(
    ticket_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_2),
):
    """Marque le ticket comme RESOLVED (attaque terminee, non cloturee)."""
    ticket = db.query(IncidentTicket).filter(IncidentTicket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket introuvable")

    ticket.status = TicketStatus.RESOLVED
    ticket.resolved_at = datetime.now(UTC)
    ticket.updated_at = datetime.now(UTC)
    db.commit()
    db.refresh(ticket)

    await notify_ticket_event("ticket_resolved", ticket)
    return ticket


@router.post("/{ticket_id}/send-report", response_model=dict)
async def send_ticket_report(
    ticket_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst_2),
):
    """
    Genere un rapport PDF pour ce ticket et l'envoie par email.
    Reserve a l'Analyste N2.
    """
    from app.services.report_service import send_ticket_report_email

    ticket = db.query(IncidentTicket).filter(IncidentTicket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket introuvable")

    try:
        result = send_ticket_report_email(db, ticket)
        return {
            "sent": True,
            "recipients": result.get("recipients", []),
            "detail": f"Rapport envoye pour le ticket #{ticket.id}",
        }
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Echec envoi rapport : {exc}")
