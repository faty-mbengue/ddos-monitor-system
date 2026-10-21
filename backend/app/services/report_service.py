"""Service de generation et d'envoi des rapports d'incidents."""

import logging
import smtplib
from datetime import UTC, datetime
from email.message import EmailMessage

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.attack import Attack
from app.models.incident_ticket import IncidentTicket
from app.models.ioc import IOC
from app.services.pdf_report import generate_alert_pdf

logger = logging.getLogger(__name__)


def _alert_dict_from_ticket(ticket: IncidentTicket, attack: Attack | None, ioc=None) -> dict:
    """Prepare le dictionnaire attendu par generate_alert_pdf (enrichi avec IOC)."""
    # Priorite : IOC > attack > ticket
    source_ip = (ioc.source_ip if ioc else None) or (attack.source_ip if attack else "Inconnue")
    target_ip = (ioc.destination_ip if ioc else None) or (attack.destination_ip if attack else "Inconnue")
    attack_type = (ioc.attack_type if ioc else None) or ticket.attack_type or (attack.attack_type if attack else "DDoS")
    confidence = (ioc.confidence if ioc else None)
    if confidence is None:
        confidence = round((attack.avg_confidence or 0) / 100, 4) if attack else 0.0
    elif confidence > 1:
        confidence = confidence / 100.0

    # Features locales de l'attaque (si disponibles)
    features_summary = []
    if attack:
        # On essaie de recuperer les features locales calculees
        try:
            from app.services.ml import predictor
            from app.api.routes.model import ATTACK_PROTOCOL_MAP
            # On laisse vide pour l'instant - sera rempli par l'API si besoin
            pass
        except Exception:
            pass

    return {
        "id": f"INC-{ticket.id}",
        "ticket_id": ticket.id,
        "timestamp": ticket.created_at.strftime("%d/%m/%Y %H:%M:%S UTC") if ticket.created_at else "-",
        "severity": (ioc.severity.upper() if ioc and ioc.severity else None) or ticket.severity.upper() if ticket.severity else "MEDIUM",
        "attack_type": attack_type,
        "source_ip": source_ip,
        "target_ip": target_ip,
        "destination_port": ioc.destination_port if ioc else None,
        "protocol": ioc.protocol if ioc else (attack.attack_type if attack and attack.attack_type in ("Syn","UDP","UDPLag") else "TCP"),
        "tcp_flags": ioc.tcp_flags if ioc else None,
        "source_reputation": ioc.source_reputation if ioc else "unknown",
        "verdict": ioc.verdict if ioc else "suspicious",
        "flows_count": ioc.flows_count if ioc else (attack.flows_count if attack else 0),
        "confidence": confidence,
        "investigation_notes": ioc.investigation_notes if ioc else "",
        "created_by": ioc.created_by if ioc else "system",
        "features_summary": features_summary,
    }


def send_ticket_report_email(db: Session, ticket: IncidentTicket) -> dict:
    """Genere un PDF pour le ticket et l'envoie aux destinataires configures."""
    attack = None
    if ticket.attack_id:
        attack = db.query(Attack).filter(Attack.id == ticket.attack_id).first()

    # Charger le dernier IOC associe a cette attaque
    ioc = None
    if ticket.attack_id:
        ioc = (
            db.query(IOC)
            .filter(IOC.attack_id == ticket.attack_id)
            .order_by(IOC.id.desc())
            .first()
        )

    alert_dict = _alert_dict_from_ticket(ticket, attack, ioc)

    pdf_path = f"/tmp/rapport_ticket_{ticket.id}.pdf"
    generate_alert_pdf(alert_dict, pdf_path)
    logger.info("PDF genere : %s", pdf_path)
    recipients = getattr(settings, "ALERT_RECIPIENTS", None) or []
#    recipients = getattr(settings, "EMAIL_RECIPIENTS", None) or []
    if isinstance(recipients, str):
        recipients = [r.strip() for r in recipients.split(",") if r.strip()]
    if not recipients:
        raise RuntimeError("Aucun destinataire configure (EMAIL_RECIPIENTS)")

    msg = EmailMessage()
    msg["Subject"] = f"DDoS Monitor - Rapport incident #{ticket.id} ({alert_dict['attack_type']})"
    msg["From"] = settings.SMTP_USER
    msg["To"] = ", ".join(recipients)
    msg.set_content(
        f"Bonjour,\n\n"
        f"Veuillez trouver ci-joint le rapport d'incident #{ticket.id}.\n\n"
        f"Type d'attaque : {alert_dict['attack_type']}\n"
        f"Severite : {alert_dict['severity']}\n"
        f"Source : {alert_dict['source_ip']}\n"
        f"Cible : {alert_dict['target_ip']}\n"
        f"Confiance : {alert_dict['confidence']:.2%}\n\n"
        f"---\nDDoS Monitor - {datetime.now(UTC).strftime('%d/%m/%Y %H:%M UTC')}"
    )

    with open(pdf_path, "rb") as f:
        msg.add_attachment(
            f.read(),
            maintype="application",
            subtype="pdf",
            filename=f"Rapport_Incident_{ticket.id}.pdf",
        )

    with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT) as server:
        server.starttls()
        server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
        server.send_message(msg)

    logger.info("Rapport ticket #%d envoye a %s", ticket.id, recipients)
    return {"sent": True, "recipients": recipients}
