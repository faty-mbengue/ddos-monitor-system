"""Routes pour les metriques et features du modele."""

import math

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import require_any_analyst
from app.ml.features import FLOW_FIELD_BY_FEATURE, normalize_raw
from app.models.user import User
from app.services.ml import predictor

# Mapping type d'attaque -> (protocole IP, port destination)
ATTACK_PROTOCOL_MAP: dict[str, tuple[int | None, int | None]] = {
    "Syn": (6, None),
    "UDP": (17, None),
    "UDPLag": (17, None),
    "MSSQL": (6, 1433),
    "SSDP": (17, 1900),
    "DNS": (17, 53),
    "LDAP": (6, 389),
    "NTP": (17, 123),
    "SNMP": (17, 161),
    "NetBIOS": (17, 137),
    "TFTP": (17, 69),
}

router = APIRouter(prefix="/model", tags=["model"])


@router.get("/feature-importance")
def get_feature_importance(
    top_n: int = 10,
    _: User = Depends(require_any_analyst),
) -> dict:
    """Importance globale du modele XGBoost (entrainement)."""
    importances = predictor.get_feature_importance()
    sorted_features = sorted(
        importances.items(), key=lambda x: x[1], reverse=True
    )[:top_n]
    return {
        "model": "XGBClassifier",
        "n_features": len(importances),
        "method": "global",
        "top_features": [
            {"name": name, "importance": float(round(float(score), 4))}
            for name, score in sorted_features
        ],
    }


@router.get("/feature-importance/attack/{attack_id}")
def get_attack_feature_importance(
    attack_id: int,
    top_n: int = 8,
    db: Session = Depends(get_db),
    _: User = Depends(require_any_analyst),
) -> dict:
    """Importance locale : tient compte du VOLUME de l'attaque.

    score_local = importance_globale * (intensite / intensite_max)
    intensite   = log1p(somme des valeurs brutes sur les flux)
    """
    from datetime import timedelta

    from app.models.attack import Attack
    from app.models.flow import Flow

    attack = db.query(Attack).filter(Attack.id == attack_id).first()
    if not attack:
        return {
            "attack_id": attack_id,
            "method": "none",
            "features": [],
            "message": f"Attaque #{attack_id} non trouvee",
        }

    ts = attack.timestamp
    proto, dst_port = ATTACK_PROTOCOL_MAP.get(attack.attack_type, (None, None))
    flow_source = "exact"

    # Requete principale
    query = db.query(Flow).filter(
        Flow.timestamp >= ts - timedelta(minutes=2),
        Flow.timestamp <= ts + timedelta(minutes=2),
    )
    if proto is not None:
        query = query.filter(Flow.protocol == proto)
    if dst_port is not None:
        query = query.filter(Flow.dst_port == dst_port)

    flows = query.limit(10000).all()

    # Fallback 1 : sans le port
    if not flows and proto is not None:
        flow_source = "proto_only"
        flows = (
            db.query(Flow)
            .filter(Flow.timestamp >= ts - timedelta(minutes=2))
            .filter(Flow.timestamp <= ts + timedelta(minutes=2))
            .filter(Flow.protocol == proto)
            .limit(10000)
            .all()
        )

    # Fallback 2 : sans protocole
    if not flows:
        flow_source = "fallback"
        flows = (
            db.query(Flow)
            .filter(Flow.timestamp >= ts - timedelta(minutes=2))
            .filter(Flow.timestamp <= ts + timedelta(minutes=2))
            .limit(10000)
            .all()
        )

    global_imp = predictor.get_feature_importance()
    if not global_imp:
        return {
            "attack_id": attack_id,
            "method": "none",
            "features": [],
            "message": "Importance globale indisponible",
        }

    # Pas de flux -> importance globale
    if not flows:
        sorted_features = sorted(
            global_imp.items(), key=lambda x: x[1], reverse=True
        )[:top_n]
        return {
            "attack_id": attack_id,
            "attack_type": attack.attack_type,
            "method": "global",
            "n_features": len(global_imp),
            "features": [
                {"name": n, "importance": float(round(float(s), 4))}
                for n, s in sorted_features
            ],
        }

    # ── Importance LOCALE (normalisee par feature + volume) ────────
    # Chaque feature est normalisee par SA PROPRE echelle (FEATURE_MAX).
    # Cela evite que Flow Bytes/s (1e9) ecrase SYN Flag Count (1.0).
    #
    # score_local = importance_globale x normalize_raw(moyenne_brute) x volume_factor

    n_flows = len(flows)

    # 1. Moyenne brute par feature, puis normalisation par FEATURE_MAX
    normalized_means: dict[str, float] = {}
    for feat_name in global_imp:
        column = FLOW_FIELD_BY_FEATURE.get(feat_name)
        if not column or not hasattr(flows[0], column):
            normalized_means[feat_name] = 0.0
            continue
        try:
            total = sum(abs(float(getattr(f, column) or 0)) for f in flows)
            mean_raw = total / max(n_flows, 1)
            # Normalisation par l'echelle PROPRE de la feature
            normalized_means[feat_name] = normalize_raw(feat_name, mean_raw)
        except Exception:  # noqa: BLE001
            normalized_means[feat_name] = 0.0

    # 2. Volume relatif (base 1000 flux = 1.0, plafonne a 1.0)
    volume_factor = min(n_flows / 1000.0, 1.0)

    # 3. Score final
    local_scores = {
        name: float(global_imp.get(name, 0.0))
        * normalized_means.get(name, 0.0)
        * volume_factor
        for name in global_imp
    }

    sorted_features = sorted(
        local_scores.items(), key=lambda x: x[1], reverse=True
    )[:top_n]

    return {
        "attack_id": attack_id,
        "attack_type": attack.attack_type,
        "method": "local",
        "flow_source": flow_source,
        "n_flows_analyzed": len(flows),
        "n_features": len(local_scores),
        "features": [
            {"name": name, "importance": float(round(float(score), 4))}
            for name, score in sorted_features
        ],
    }
