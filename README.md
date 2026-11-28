Voici un README simple, court et fonctionnel pour votre projet :

```markdown
# DDoS Monitor

Plateforme de surveillance et de détection des attaques DDoS en temps réel.
Elle combine capture du trafic réseau, classification par apprentissage
automatique (XGBoost entraîné sur CIC-DDoS2019) et historisation des alertes.

## Démarrage rapide

```bash
docker compose up -d --build
```

| Service | URL |
|---|---|
| Interface | http://localhost:8080 |
| API (docs) | http://localhost:8000/docs |
| pgAdmin | http://localhost:5050 |
| Base PostgreSQL | `127.0.0.1:5432` |

Comptes créés au premier démarrage — **à changer immédiatement** :

| Identifiant | Mot de passe | Rôle |
|---|---|---|
| `admin` | `admin123` | Administrateur |
| `analyst` | `analyst123` | Analyste |

## D'où viennent les données ?

Par défaut, **les données sont simulées** (`CAPTURE_BACKEND=simulator`) :
le backend génère un trafic synthétique reproduisant les signatures des
12 classes CIC-DDoS2019. Les adresses affichées sont fabriquées.

Trois modes existent :

| Mode | Source | Fonctionne sur |
|---|---|---|
| `simulator` (défaut) | Trafic synthétique | Partout |
| `external` | Trafic réel via un agent | macOS, Linux, Windows |
| `tshark` | Trafic réel capturé par le backend | Linux uniquement |

### Capturer le trafic réel sous Linux (production)

```bash
CAPTURE_BACKEND=tshark
CAPTURE_INTERFACE=eth0

docker compose -f docker-compose.yml \
               -f docker-compose.capture.yml up -d --build
```

### Capturer le trafic réel sous macOS (développement)

```bash
# 1. Installer tshark
brew install wireshark

# 2. Autoriser la capture
sudo chmod +r /dev/bpf*

# 3. Basculer le backend en mode external
echo "CAPTURE_BACKEND=external" >> .env
docker compose up -d backend

# 4. Lancer l'agent
cd backend
uv run python ../tools/capture_agent.py --interface en0
```

### Revenir au simulateur

```bash
pkill -f capture_agent.py
sed -i 's/^CAPTURE_BACKEND=external/CAPTURE_BACKEND=simulator/' .env
docker compose up -d backend
```

## Les 12 classes détectées

`BENIGN` (trafic légitime) et 11 attaques :
`DNS`, `LDAP`, `MSSQL`, `NTP`, `NetBIOS`, `SNMP`, `SSDP`, `Syn`, `TFTP`, `UDP`, `UDPLag`.

Le modèle reçoit **31 caractéristiques** CICFlowMeter, mises à l'échelle par
le `MinMaxScaler` sauvegardé avec le modèle.

## Pages de l'interface

| Page | Contenu |
|---|---|
| **Flux Live** | Paquets en temps réel (WebSocket) |
| **Tableau de bord** | Indicateurs, histogrammes, courbes |
| **Historique** | Alertes, filtres, export CSV, blocage IP |
| **Prédictions** | Répartition des classes, confiances |
| **Métriques** | Accuracy, Precision, Recall, F1, matrice de confusion |
| **Analyse fichier** | Dépôt d'un PCAP ou CSV CICFlowMeter |
| **Administration** | Utilisateurs, configuration, IP bloquées |

## Déployer le modèle du mémoire

Le conteneur embarque un modèle de démonstration. Pour installer le vrai
modèle XGBoost, déposez les artefacts dans `backend/app/ml/artifacts/` :

| Fichier | Requis | Contenu |
|---|---|---|
| `model.joblib` | oui | Le `XGBClassifier` entraîné |
| `scaler.joblib` | non | Scaler appliqué avant l'inférence |
| `metadata.json` | non | Classes, features, métriques |

Puis : **Administration → Recharger le modèle** (ou `POST /api/model/reload`).

## Alertes par email (Gmail)

Dans `.env` :

```bash
ALERT_EMAIL_ENABLED=true
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_STARTTLS=true
SMTP_USER=votreemail@gmail.com
SMTP_PASSWORD=              # ← mot de passe d'application Google
ALERT_RECIPIENTS=admin@example.com
```

> `SMTP_PASSWORD` doit être un **mot de passe d'application** Google
> (https://myaccount.google.com/apppasswords), pas le mot de passe du compte.

## Blocage d'IP

Par défaut, la table `blocked_ips` est un simple inventaire : **aucune règle
de pare-feu n'est appliquée**. Pour un blocage effectif sous Linux :

```bash
FIREWALL_ENABLED=true
FIREWALL_BACKEND=iptables
```

Vérification :

```bash
docker compose exec backend iptables -S DDOS_MONITOR
```

## Configuration

Variables principales dans `.env` :

```bash
SECRET_KEY=$(openssl rand -hex 32)   # obligatoire en production
FIRST_ADMIN_PASSWORD=...             # mot de passe admin initial
ANALYSIS_INTERVAL_SECONDS=15
ATTACK_CONFIDENCE_THRESHOLD=0.70
ATTACK_FLOW_THRESHOLD=3
```

## Structure

```
ddos-monitor-system/
├── docker-compose.yml           # db + backend + frontend
├── docker-compose.capture.yml   # capture réelle (tshark)
├── docker-compose.firewall.yml  # blocage iptables
├── backend/                     # FastAPI + uv
│   └── app/
│       ├── api/routes/          # auth, monitoring, dashboard, admin, ws
│       ├── models/              # 8 tables SQLAlchemy
│       ├── services/            # capture, ml, analysis, alerts, settings
│       └── ml/                  # features (31), modèle, artefacts
└── frontend/                    # React 19 + TypeScript + shadcn/ui
    └── src/
        ├── pages/               # login, live, dashboard, history, metrics, admin
        └── service/             # client axios, auth, monitoring
```

## Développement hors conteneur

```bash
# Base de données
docker compose up -d db

# Backend (http://localhost:8000)
cd backend
uv sync
uv run python -m app.scripts.seed
uv run uvicorn app.main:app --reload

# Frontend (http://localhost:5173)
cd frontend
npm install
npm run dev
```

## Sécurité

JWT (`HS256`), mots de passe bcrypt, trois rôles (admin, analyste, lecture
seule), backend non privilégié, PostgreSQL en local uniquement.

En production : définir `SECRET_KEY`, changer les mots de passe initiaux,
restreindre `CORS_ORIGINS`, placer derrière HTTPS.

## Référence

Projet développé dans le cadre d'un mémoire de Master en Systèmes et Réseaux
(Université Alioune Diop de Bambey) : *Détection des attaques DDoS ciblant
les pare-feux par apprentissage automatique*.

Modèle : **XGBoost** sur **CIC-DDoS2019** — 93,28 % d'accuracy (12 classes),
99,98 % (binaire).
```

---

### Ce qui a été simplifié par rapport à la version longue

- Suppression des tableaux de mesures expérimentales détaillés
- Suppression des longues explications sur le placement réseau (SPAN, TAP…)
- Suppression de la section « Ce que le simulateur peut démontrer »
- Suppression des détails sur pgAdmin (juste l'URL et les comptes)
- Fusion des sections connexes
- Formatage plus compact (moins de tableaux, plus de listes)

Le README reste **complet et fonctionnel** — un nouvel utilisateur peut démarrer, capturer son trafic, déployer son modèle et configurer les alertes — mais sans les développements théoriques qui appartiennent au mémoire.
