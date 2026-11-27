# AID-HF — AI-Driven Honeynet Framework for Intrusion Detection and Deception in IoT Environments

> A containerized, gateway-layer honeynet framework that combines a hybrid AI classifier with LLM-powered deception to detect, misdirect, and analyze attackers targeting IoT infrastructure.

---

## 📽️ Demo & Walkthrough

| | |
|---|---|
| **Full Project Walkthrough (4–5 min)** | [▶ Watch](https://github.com/Meghanab1909/Capstone/blob/main/brag-raw.mp4) |
| **Project Demo (45–60 sec)** | [▶ Watch](https://github.com/Meghanab1909/Capstone/blob/main/Final%20Review-Project%20Demo.mp4) |

> Replace `#` with your actual YouTube/Drive links before submission.

---

## Architecture

```
Internet
   │
   ▼
┌─────────┐        ┌──────────────────────┐        ┌─────────────────────┐
│  nginx  │──────▶ │  Gateway (AID-HF)    │──────▶ │  Real IoT Pool      │
│  :80    │        │  RF + IF + LLM       │        │  6 nodes · :5000    │
└─────────┘        │  classifier          │──────▶ │  Honeypot Pool      │
                   └──────────────────────┘        │  3 nodes · :80      │
                                                   │  Dummy Pool         │
                                                   │  3 nodes · :5001    │
                                                   └─────────────────────┘
```

**3-tier network isolation:** `public_net` → `gateway_net` → `iot_net`  
nginx is the only container with a host-bound port. Device containers have no external exposure.

---

## Features

- **Hybrid AI Classification** — Random Forest + Isolation Forest trained on the TON-IoT dataset, augmented by llama3:8b (via Ollama) for semantic payload analysis
- **Active Traffic Steering** — benign traffic is routed to real IoT nodes; suspicious/malicious traffic is silently redirected to the honeypot pool
- **LLM-Backed Honeypots** — Beelzebub honeypots respond to attacker interaction using a local LLM, maximising engagement time
- **Edge Access Portal** — attacker-facing decoy page served by nginx at `/portal`
- **Live Dashboard** — FastAPI + Jinja2 dashboard with real-time traffic feed, AI analysis log, device status, load balancer view, and scaling topology
- **CTI Reporting** — one-click deep threat report generated per session via Ollama, saved as structured Markdown

---

## Stack

| Component | Technology |
|---|---|
| Reverse proxy / virtual layer | nginx 1.25-alpine |
| Gateway & classifier | Python 3.11, FastAPI, scikit-learn |
| LLM inference | Ollama (llama3:8b) on host |
| Honeypots | Beelzebub |
| Real IoT simulation | Custom Flask nodes |
| Containerization | Docker + Docker Compose |
| Dashboard | FastAPI, Jinja2, Chart.js, IBM Plex fonts |
| Dataset | TON-IoT (UNSW) |

---

## Project Structure

```
iot-honeynet/
├── docker/
│   ├── gateway.Dockerfile
│   ├── iot.Dockerfile
│   └── dummy.Dockerfile
├── dashboard/
│   └── templates/
│       ├── dashboard.html
│       └── index.html          # Edge Access Portal
├── nginx/
│   └── nginx.conf
├── ai_engine/
│   ├── hybrid_ai.py
│   ├── train_rf.py
│   └── if_eval.py
├── honeypot/
│   └── beelzebub/configurations/
├── logs/
│   ├── ai_analysis.log
│   └── honeypot_report.json
├── app.py                      # Gateway FastAPI app
└── docker-compose.yml
```

---

## Getting Started

### Prerequisites

- Docker & Docker Compose
- Ollama installed on the host with llama3:8b pulled
  ```bash
  ollama pull llama3
  ```
- ~7 GB RAM available

### Run

```bash
# Clone the repository
git clone https://github.com/Meghanab1909/Capstone.git
cd Capstone

# Train the RF classifier (first time only)
python3 ai_engine/train_rf.py

# Terminal tab 1 — start backend
./backend

# Terminal tab 2 — start frontend
./frontend
```

### Access

| Interface | URL |
|---|---|
| Edge Access Portal (attacker-facing) | http://localhost/portal |
| Operator Dashboard | http://localhost:8080 |
| Gateway health | http://localhost:8080/health |

---

## AI Module

The hybrid classifier processes every inbound request through three stages:

1. **Random Forest** — trained on TON-IoT flow features; outputs `benign / suspicious / malicious` with a confidence score
2. **Isolation Forest** — anomaly score for out-of-distribution detection
3. **LLM (llama3:8b)** — semantic analysis of path, payload, and user-agent; produces `attack_hypothesis`, `threat_level`, and `recommended_action`

The combined verdict determines routing. All outputs are appended to `logs/ai_analysis.log` as newline-delimited JSON.

---

## Dataset

The Random Forest classifier is trained on the **TON-IoT dataset** (UNSW Sydney), covering normal traffic and nine attack categories: scanning, DoS, DDoS, ransomware, backdoor, injection, XSS, password, and MITM.

The honeynet also generates its own labeled traffic log (`logs/traffic_labeled.csv`) from live attacker interactions, which can be used for continuous retraining.

---

## Team

| Name | Institution |
|---|---|
| Meghana Bisa | PES University |
| Mitha M K | PES University |
| Adarsha T M | PES University |

**Capstone Guide:** Dr. Gamini Joshi, PES University

---

## Publication

> Paper submitted to ADCOM CONFERENCE 2027 — *AI-Driven Honeynet Framework for Intrusion Detection and Deception in IoT Environments*

---
## License

This project was developed as a capstone research project at PES University. All rights reserved.
