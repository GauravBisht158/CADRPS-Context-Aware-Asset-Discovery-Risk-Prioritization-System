# CADRPS — Context-Aware Asset Discovery & Risk Prioritization System

A cybersecurity backend that **discovers network assets**, **identifies vulnerabilities & misconfigurations**, **assigns context-aware risk scores**, and **generates prioritized configuration recommendations**.

## 🎯 Key Features

| Feature | Description |
|---|---|
| **Asset Discovery** | Nmap-based scanning with automatic simulation fallback |
| **Asset Inventory** | CRUD for assets with owner, type, criticality, environment |
| **Vulnerability Detection** | Detects risky open ports & exposed services |
| **Context Enrichment** | Tag assets with business criticality & role |
| **Risk Scoring Engine** | `Risk = CVSS + Criticality + Exposure + AssetType` weights |
| **Recommendation Engine** | 20+ rules generating actionable fix suggestions |
| **Alert Prioritization** | Filters noise — surfaces only HIGH/CRITICAL issues |
| **Dashboard API** | Aggregated stats, distributions, top risky assets |

## 🛠️ Tech Stack

- **Backend**: Python 3.12 + Flask
- **Database**: SQLite (via SQLAlchemy ORM)
- **Scanner**: Nmap (python-nmap) with simulation fallback
- **Serialization**: Marshmallow

## 🚀 Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Start the server
python run.py

# 3. (Optional) Seed demo data
python seed_data.py
```

Server runs at `http://127.0.0.1:5000`

## 📡 API Endpoints

### Health
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Health check |

### Assets
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/assets` | List all assets (sorted by risk) |
| GET | `/api/assets/<id>` | Asset details + ports + findings + recommendations |
| POST | `/api/assets` | Create asset manually |
| PUT | `/api/assets/<id>` | Update asset context (type, criticality, etc.) |
| DELETE | `/api/assets/<id>` | Delete asset |
| POST | `/api/assets/<id>/recalculate` | Recalculate risk score |

### Scanning
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/scan` | Start a scan (`{"target": "192.168.1.0/24", "scan_type": "basic"}`) |
| GET | `/api/scan/jobs` | List scan history |
| GET | `/api/scan/jobs/<id>` | Scan job details |

### Findings
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/findings` | List findings (filter: `?severity=critical&status=open`) |
| GET | `/api/findings/<id>` | Finding details |
| PATCH | `/api/findings/<id>/status` | Update status (`{"status": "resolved"}`) |
| DELETE | `/api/findings/<id>` | Delete finding |

### Recommendations
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/recommendations/asset/<id>` | Recommendations for an asset |
| GET | `/api/recommendations/bulk` | All recommendations across all assets |
| GET | `/api/recommendations/rules` | List all recommendation rules |

### Dashboard
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/dashboard/summary` | Aggregated stats & distributions |
| GET | `/api/dashboard/critical-alerts` | HIGH/CRITICAL alerts with asset context |

## 🧮 Risk Scoring Formula

```
Risk Score = Base CVSS + Criticality Weight + Environment Weight + Asset Type Weight
```

| Criticality | Weight | Environment | Weight | Asset Type | Weight |
|-------------|--------|-------------|--------|------------|--------|
| Critical | +2.5 | Production | +1.5 | DB Server | +1.0 |
| High | +1.5 | Staging | +0.5 | Web Server | +0.5 |
| Medium | +0.5 | Development | +0.0 | Firewall | +0.5 |
| Low | +0.0 | Lab | +0.0 | Endpoint | +0.2 |

**Risk Levels**: LOW (0–3.9) · MEDIUM (4.0–6.9) · HIGH (7.0–8.9) · CRITICAL (9.0–10)

## 📁 Project Structure

```
Project/
├── app/
│   ├── __init__.py            # Flask app factory
│   ├── extensions.py          # DB & Marshmallow init
│   ├── models.py              # SQLAlchemy models
│   ├── schemas.py             # Marshmallow schemas
│   ├── routes/
│   │   ├── assets.py          # Asset CRUD
│   │   ├── scan.py            # Scan trigger & processing
│   │   ├── findings.py        # Findings management
│   │   ├── recommendations.py # Config recommendations
│   │   └── dashboard.py       # Aggregated dashboard
│   └── services/
│       ├── scanner.py         # Nmap wrapper + simulator
│       ├── risk_engine.py     # Risk scoring engine
│       └── recommendation_engine.py  # Config recommendation rules
├── config.py                  # App configuration
├── run.py                     # Entry point
├── seed_data.py               # Demo data seeder
└── requirements.txt           # Dependencies
```

## 📄 License

MIT
