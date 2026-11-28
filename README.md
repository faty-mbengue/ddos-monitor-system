```markdown
# DDoS Monitor

Plateforme de surveillance et de détection des attaques DDoS en temps réel.
Elle combine capture du trafic réseau, classification par apprentissage
automatique (XGBoost entraîné sur CIC-DDoS2019) et historisation des alertes.

```bash
docker compose up -d --build
```

| Service | URL |
|---|---|
| Interface | http://localhost:8080 |
| API (docs) | http://localhost:8000/docs |
| pgAdmin | http://localhost:5050 |
| Base PostgreSQL | `127.0.0.1:5432` |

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

## Référence

Projet développé dans le cadre d'un mémoire de Master en Systèmes et Réseaux
(Université Alioune Diop de Bambey) : *Détection des attaques DDoS ciblant
les pare-feux par apprentissage automatique*.

Modèle : **XGBoost** sur **CIC-DDoS2019** — 93,28 % d'accuracy (12 classes),
99,98 % (binaire).
```

