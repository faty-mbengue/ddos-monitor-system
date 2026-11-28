```markdown
# DDoS Monitor
# DDoS Monitor

Plateforme de surveillance, de détection et de mitigation des attaques DDoS en temps réel.  
Elle combine la capture du trafic réseau, la classification par apprentissage automatique (**XGBoost** entraîné sur le dataset **CIC-DDoS2019**), la supervision des alertes et le blocage d'adresses IP malveillantes sur pare-feu (**OPNsense** / `iptables`)[cite: 18, 68, 72].

---

## Introduction

Les attaques par déni de service distribué (DDoS) ciblent en priorité le pare-feu, premier rempart de l'infrastructure réseau[cite: 18]. Ce projet détecte ces attaques en analysant les flux réseau en temps réel et permet de neutraliser les sources malveillantes avant l'épuisement des ressources (tables d'états, CPU, bande passante)[cite: 18, 37, 41].

![Architecture du système DDoS Monitor](https://github.com/faty-mbengue/ddos-monitor-system/blob/main/images/architecture.png?raw=true)

---

## Installation

### Prérequis
- **Docker** et **Docker Compose**
- *(Optionnel)* `tshark` pour la capture réseau en direct sur l'hôte

### Démarrage rapide

```bash
git clone [https://github.com/faty-mbengue/ddos-monitor-system.git](https://github.com/faty-mbengue/ddos-monitor-system.git)
cd ddos-monitor-system
cp .env.example .env
docker compose up -d --build
```

| Service | URL |
|---|---|
| Interface | http://localhost:8080 |
| API (docs) | http://localhost:8000/docs |
| pgAdmin | http://localhost:5050 |

**Comptes par défaut** — à changer immédiatement :

| Identifiant | Mot de passe | Rôle |
|---|---|---|
| `admin` | `admin123` | Administrateur |
| `analyst` | `analyst123` | Analyste |

## Utilisation

1. Ouvrir http://localhost:8080 et se connecter.
2. Le tableau de bord affiche le trafic simulé par défaut.
3. Pour capturer le trafic réel :
   - **Linux** : `CAPTURE_BACKEND=tshark` dans `.env`, puis relancer.
   - **macOS** : lancer l'agent `tools/capture_agent.py`.
4. Consulter les pages **Historique**, **Prédictions** et **Métriques**.

### Mode simulateur (par défaut)

Les données sont synthétiques : le backend génère un trafic reproduisant les
12 classes CIC-DDoS2019. Les adresses affichées sont fabriquées.

### Capturer le trafic réel sous Linux

```bash
CAPTURE_BACKEND=tshark
CAPTURE_INTERFACE=eth0

docker compose -f docker-compose.yml \
               -f docker-compose.capture.yml up -d --build
```

### Capturer le trafic réel sous macOS

```bash
brew install wireshark
sudo chmod +r /dev/bpf*

echo "CAPTURE_BACKEND=external" >> .env
docker compose up -d backend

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

## Contribution

1. Forker le dépôt.
2. Créer une branche (`git checkout -b feature/ma-fonctionnalite`).
3. Commiter (`git commit -m "Ajout de ma fonctionnalité"`).
4. Pousser (`git push origin feature/ma-fonctionnalite`).
5. Ouvrir une Pull Request.

## Licence

Ce projet est développé dans un cadre académique (mémoire de Master).
Voir le fichier `LICENSE` pour les détails.

## Auteur

**Fatou Mbengue** — Master Systèmes et Réseaux, Université Alioune Diop de Bambey.
- GitHub : [@faty-mbengue](https://github.com/faty-mbengue)

## Référence

Projet développé dans le cadre d'un mémoire de Master en Systèmes et Réseaux :
*Détection des attaques DDoS ciblant les pare-feux par apprentissage automatique*.

Modèle : **XGBoost** sur **CIC-DDoS2019** — 93,28 % d'accuracy (12 classes),
99,98 % (binaire).
```

---
