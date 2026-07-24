<div align="center">

# 🛡️ IP Sentinel

**Live public-IP attack display — real-time visualisation of inbound scans and hostile traffic.**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python)
![Docker](https://img.shields.io/badge/Docker-Containerised-2496ED?style=flat-square&logo=docker)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active%20Development-orange?style=flat-square)

</div>

---

## Overview

IP Sentinel is a real-time cybersecurity dashboard that visualises scans and hostile traffic hitting a public IP. Instead of forcing an operator to read raw logs, it turns noisy inbound events into a clear operational view — showing where activity originates, which ports and protocols are being targeted, when events occur, and whether source IPs carry signs of malicious reputation.

The project sits between a honeypot visualisation, a lightweight SOC-style triage screen, and a security portfolio project built around live telemetry.

---

## Features

| Feature | Description |
|---|---|
| 🔴 **Live Event Feed** | Rolling stream of inbound scan and connection events as they arrive |
| 🌍 **Geographic View** | World map plotting apparent source of events via IP geolocation |
| 🔌 **Port & Protocol Visibility** | Highlights targeted ports and protocols to expose scanning patterns |
| ⏱️ **Time-Based Analysis** | Timestamps on every event for spike detection and timeline review |
| 🧠 **IP Reputation Enrichment** | Source IPs cross-referenced against threat intelligence for prioritisation |
| 📊 **Top Attacked Ports** | Aggregated port stats to identify the most-probed services at a glance |

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                     IP Sentinel                          │
│                                                          │
│  ┌──────────────┐    ┌──────────────┐    ┌───────────┐  │
│  │  Log / Event │───▶│  Python      │───▶│ Dashboard │  │
│  │  Source      │    │  Backend     │    │ (Web UI)  │  │
│  └──────────────┘    └──────┬───────┘    └───────────┘  │
│                             │                            │
│                   ┌─────────▼─────────┐                 │
│                   │  Enrichment Layer │                 │
│                   │  - GeoIP lookup   │                 │
│                   │  - IP reputation  │                 │
│                   └───────────────────┘                 │
└─────────────────────────────────────────────────────────┘
```

**Supported event sources (configurable):**
- Firewall / UFW logs
- Web server logs (nginx / Apache)
- Honeypot logs (Cowrie / custom)
- Suricata / IDS alert output
- Lightweight custom collector

---

## Getting Started

### Prerequisites

- Docker & Docker Compose
- Python 3.10+
- A public-facing IP or exposed host to monitor

### Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/Tim-sansom/IP-Sentinel.git
cd IP-Sentinel

# 2. Copy and configure environment variables
cp .env.example .env
# Edit .env — set your log source path and any API keys

# 3. Build and launch with Docker Compose
docker compose up -d

# 4. Open the dashboard
# Navigate to http://localhost:8080 in your browser
```

### Manual Setup (without Docker)

```bash
# Install dependencies
pip install -r requirements.txt

# Run the backend collector
python collector/main.py

# Serve the frontend
python -m http.server 8080 --directory frontend/
```

---

## Configuration

Key settings are managed via `.env`:

```env
# Log source (path to firewall/IDS/honeypot log file)
LOG_SOURCE=/var/log/ufw.log

# GeoIP database path (MaxMind GeoLite2 recommended)
GEOIP_DB=./data/GeoLite2-City.mmdb

# IP reputation API key (AbuseIPDB or similar)
REPUTATION_API_KEY=your_api_key_here

# Dashboard refresh interval (seconds)
REFRESH_INTERVAL=5
```

---

## Project Structure

```
IP-Sentinel/
├── collector/          # Python backend — log ingestion and parsing
│   ├── main.py
│   ├── parser.py
│   └── enrichment.py   # GeoIP + reputation lookups
├── frontend/           # HTML/CSS/JS dashboard
│   ├── index.html
│   ├── map.js          # World map rendering
│   └── feed.js         # Live event feed
├── data/               # GeoIP database (not committed — see setup)
├── docker-compose.yml
├── requirements.txt
└── .env.example
```

---

## Roadmap

- [x] Project concept and architecture definition
- [ ] Log ingestion pipeline (Python backend)
- [ ] GeoIP enrichment integration
- [ ] IP reputation lookup (AbuseIPDB)
- [ ] Live event feed (WebSocket / polling)
- [ ] Interactive world map
- [ ] Top attacked ports panel
- [ ] Docker Compose packaging
- [ ] CI/CD pipeline (GitHub Actions)
- [ ] Alert thresholds and notification hooks

---

## Use Cases

**Homelab & research** — understand what happens when a public IP is exposed to the internet; useful for learning, demos, and self-hosted security experimentation.

**Portfolio demonstration** — combines telemetry ingestion, enrichment, and frontend visualisation in a single deployable system. Real-time attack displays are a well-established presentation pattern in security contexts.

**Lightweight operational triage** — quickly answer the questions *who is probing this host*, *what are they targeting*, and *does this look routine or suspicious* without reading raw logs.

---

## Tech Stack

- **Backend:** Python (log parsing, enrichment, API layer)
- **Frontend:** HTML / CSS / JavaScript
- **Containerisation:** Docker / Docker Compose
- **Geolocation:** MaxMind GeoLite2
- **IP Reputation:** AbuseIPDB API
- **CI/CD:** GitHub Actions

---

## Contributing

Pull requests are welcome. For significant changes, please open an issue first to discuss what you would like to change.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Commit your changes (`git commit -m 'Add your feature'`)
4. Push to the branch (`git push origin feature/your-feature`)
5. Open a Pull Request

---

## Disclaimer

IP Sentinel is intended for use on systems you own and are authorised to monitor. Do not deploy this tool against networks or IPs you do not have permission to observe. The author accepts no responsibility for misuse.

---

## License

Distributed under the MIT License. See `LICENSE` for details.

---

<div align="center">
Built by <a href="https://github.com/Tim-sansom">Tim Sansom</a> · Liverpool, England
</div>
