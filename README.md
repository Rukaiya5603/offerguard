# OfferGuard — Fake Internship & Job Offer Scam Detector

A lightweight Flask + SQLite web application for detecting social-engineering internship and job offer scams, scoring risk (0–100, Low/Medium/High), mapping indicators to MITRE ATT&CK (`T1566`) and CWE, and visualizing scan history in a dark SOC-style dashboard.

> All sample data in this repository is synthetic.

## Features
- **Offer Text Analyser** (`POST /api/scan`) with weighted rule-based scoring.
- **Detection Rules**: upfront payment/fee demands, sensitive ID/OTP/bank requests, urgency/pressure tactics, free/lookalike sender domains, shortened/unusual URLs, and unrealistic salary/no-interview claims.
- **Scan History Dashboard** (`GET /`, `GET /api/scans`, `GET /api/scans/<id>`) backed by SQLite + Chart.js.
- **Live Demo Simulator** (`python scripts/demo_simulator.py`).
- **Container & IBM Cloud Code Engine Ready** (`Dockerfile`, `gunicorn`, `/healthz`).

## Quickstart (Local)
```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest -v
python wsgi.py
```
Open `http://127.0.0.1:8080`.

## Run Demo Simulator
```bash
python scripts/demo_simulator.py --url http://127.0.0.1:8080
```

## Docker / Docker Compose
```bash
docker compose up --build
```

## Deploy to IBM Cloud Code Engine
```bash
ibmcloud target --cf
ibmcloud ce project select --name <your-project>
ibmcloud ce application create --name offerguard \
  --build-source . \
  --port 8080 \
  --env DATABASE_PATH=/tmp/offerguard.db
```
