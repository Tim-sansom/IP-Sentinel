<div align="center">

# ️ IP Sentinel

**Live view of hostile traffic hitting your public IP.**  
*Real-time visualisation of inbound scans, geolocation, and threat intelligence.*

![Python](https://img.shields.io/badge/Python-3.11-blue?style=flat-square&logo=python)
![Next.js](https://img.shields.io/badge/Next.js-14-black?style=flat-square&logo=next.js)
![Docker](https://img.shields.io/badge/Docker-Containerised-2496ED?style=flat-square&logo=docker)
![Redis](https://img.shields.io/badge/Redis-Rate_Limiting-DC382D?style=flat-square&logo=redis)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

</div>

---

## Overview

IP Sentinel is a real-time cybersecurity dashboard that visualises scans and hostile traffic hitting a public IP. It is designed to turn noisy inbound events into a clear, operational view of where activity is coming from, which ports and protocols are being targeted, when events occur, and whether source IPs show signs of malicious reputation.

Internet-facing systems are constantly probed by scanners, bots, and opportunistic attackers. Attack-map and honeypot-style dashboards are commonly used to make this activity easier to understand by showing source geography and event flow in near real time. IP Sentinel applies that idea to a single public IP or exposed host. Instead of forcing an operator to read raw logs, it presents inbound activity as live security telemetry that can be monitored, filtered, and explored visually.

---

## Features

| Feature | Description |
|---|---|
| 🔴 **Live Event Feed** | Rolling stream of inbound scan and connection events as they arrive |
|  **Geographic View** | World map plotting apparent source of events via IP geolocation |
|  **Port & Protocol Visibility** | Highlights targeted ports and protocols to expose scanning patterns |
| ⏱️ **Time-Based Analysis** | Timestamps on every event for spike detection and timeline review |
| 🧠 **IP Reputation Enrichment** | Source IPs cross-referenced against threat intelligence for prioritisation |
| 📊 **Top Attacked Ports** | Aggregated port stats to identify the most-probed services at a glance |
| 🔐 **Multi-Tenant Auth** | JWT-based authentication with API key ingestion and audit logging |
| 🛡️ **Automated Blocklists** | One-click export of malicious IPs for Linux, macOS, or Windows Firewall |
| 📧 **Email Alerts** | Configurable SMTP alerts for malicious IPs and traffic spikes |
|  **Rate Limiting** | Redis-backed rate limiting to protect the ingestion API |

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                     IP Sentinel                          │
│                                                          │
│  ┌──────────────┐    ┌──────────────┐    ┌───────────┐  │
│  │  Log / Event │───▶│  Python      │───▶│ Dashboard │  │
│  │  Source      │    │  Backend     │    │ (Web UI)  │  │
│  └──────────────┘    └──────┬───────┘    └───────────  │
│                             │                            │
│                   ┌─────────▼─────────┐                 │
│                   │  Enrichment Layer │                 │
│                   │  - GeoIP lookup   │                 │
│                   │  - IP reputation  │                 │
│                   ───────────────────┘                 │
│                                                          │
│         ┌─────────────┐         ┌─────────────┐         │
│         │  SQLite     │         │   Redis     │         │
│         │  Database   │         │   Cache     │         │
│         └─────────────┘         └─────────────┘         │
─────────────────────────────────────────────────────────┘
```

**Supported event sources:**
- Firewall / UFW logs
- Web server logs (nginx / Apache)
- Honeypot logs (Cowrie / custom)
- Custom API ingestion endpoint

---

## Getting Started

### Prerequisites

- Docker & Docker Compose
- Python 3.11+
- A public-facing IP or exposed host to monitor

### Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/timski/IP-Sentinel.git
cd IP-Sentinel

# 2. Copy and configure environment variables
cp .env.example .env
# Edit .env — set your AbuseIPDB API key and SMTP settings

# 3. Build and launch with Docker Compose
docker compose up -d --build

# 4. Open the dashboard
# Navigate to http://localhost:3001 in your browser
```

### Manual Setup (without Docker)

```bash
# Install backend dependencies
cd backend
pip install -r requirements.txt

# Run the backend
uvicorn main:app --host 0.0.0.0 --port 8000

# In another terminal, run the frontend
cd frontend
npm install
npm run dev
```

---

## Configuration

Key settings are managed via `.env`:

```env
# Security & API Keys
SECRET_KEY=your_super_secret_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_key_here

# Email Alerts (Optional)
SMTP_HOST=smtp.yourprovider.com
SMTP_PORT=587
SMTP_USER=your_email@domain.com
SMTP_PASS=your_email_password
SMTP_FROM=IP Sentinel <your_email@domain.com>

# Infrastructure
DATABASE_PATH=/app/events.db
REDIS_URL=redis://redis:6379
```
---

### Docker Deployment

**Prerequisites:**
- Docker Engine 20.10+
- Docker Compose 2.0+
- 2GB RAM minimum
- 5GB disk space

**Environment Setup:**

1. **Copy the environment template:**
```bash
cp .env.example .env
```

2. **Configure your `.env` file:**
```bash
# Required: Secret key for JWT token generation
SECRET_KEY=your_secure_random_key_here

# Required: AbuseIPDB API key for IP reputation
ABUSEIPDB_API_KEY=your_abuseipdb_key_here

# Optional: Email alert configuration
SMTP_HOST=smtp.yourprovider.com
SMTP_PORT=587
SMTP_USER=your_email@domain.com
SMTP_PASS=your_email_password
SMTP_FROM=IP Sentinel <your_email@domain.com>

# Docker-specific paths (usually don't need to change)
DATABASE_PATH=/app/events.db
REDIS_URL=redis://redis:6379
```

**Build and Run:**

```bash
# Build and start all services (backend, frontend, Redis)
docker compose up -d --build

# View logs for all services
docker compose logs -f

# View logs for a specific service
docker compose logs -f backend
docker compose logs -f frontend

# Stop all services
docker compose down

# Stop and remove volumes (deletes database)
docker compose down -v
```

**Access the Application:**

- **Frontend Dashboard:** http://localhost:3001
- **Backend API:** http://localhost:8000
- **API Documentation:** http://localhost:8000/docs

**Docker Architecture:**

The stack consists of three containers:
- **`ip_sentinel_backend`** - FastAPI Python application (port 8000)
- **`ip_sentinel_frontend`** - Next.js React dashboard (port 3001)
- **`ip_sentinel_redis`** - Redis for rate limiting and caching (port 6379, internal only)

Data persists via Docker volumes:
- `./backend/events.db` - SQLite database (mounted to `/app/events.db`)
- `./backend` directory - Code changes hot-reload in development

**Production Deployment:**

For production deployments using PM2 (as on the live server):

```bash
# On the server, install PM2
npm install -g pm2

# Start the backend with PM2
cd /opt/ip-sentinel/backend
pm2 start start.sh --name ip-sentinel-backend

# Start the frontend with PM2  
cd /opt/ip-sentinel/frontend
pm2 start npm --name ip-sentinel-frontend -- start

# Save PM2 configuration
pm2 save

# Setup PM2 to start on boot
pm2 startup
```

**Docker Development Tips:**

- **Hot Reload:** Code changes in `./backend` and `./frontend` automatically reload in development mode
- **Database Access:** The SQLite database is stored in `./backend/events.db` on your host machine
- **Rebuilding:** If you change `requirements.txt` or `package.json`, run `docker compose up -d --build`
- **Port Conflicts:** If port 3001 or 8000 is in use, edit `docker-compose.yml` to change the host port mapping

---

**Would you like me to integrate these Docker instructions into the complete README.md file now, or keep them as a separate section to add?**
---

## Project Structure

```
IP-Sentinel/
├── backend/          # FastAPI Python application
│   ├── main.py       # Core API, auth, and enrichment
│   ├── requirements.txt
│   └── events.db     # SQLite database (mounted via Docker)
├── frontend/         # Next.js React dashboard
│   ├── src/app/      # App router pages
│   ── src/components/
├── docker-compose.yml
├── .env.example
└── README.md
```

---

## Roadmap

- [x] Project concept and architecture definition
- [x] FastAPI backend with SQLite and JWT auth
- [x] Next.js frontend dashboard
- [x] GeoIP and AbuseIPDB reputation enrichment
- [x] Docker Compose packaging (with Redis rate limiting)
- [x] Blocklist export (Linux/macOS/Windows)
- [x] Email alert system
- [ ] Advanced interactive world map visualisation
- [ ] CI/CD pipeline (GitHub Actions)
- [ ] Custom alert thresholds and webhook notifications
- [ ] Multi-IP monitoring support

---

## Use Cases

**Homelab & research** — understand what happens when a public IP is exposed to the internet; useful for learning, demos, and self-hosted security experimentation.

**Portfolio demonstration** — combines telemetry ingestion, enrichment, and frontend visualisation in a single deployable system. Real-time attack displays are a well-established presentation pattern in security contexts.

**Lightweight operational triage** — quickly answer the questions *who is probing this host*, *what are they targeting*, and *does this look routine or suspicious* without reading raw logs.

---

## Tech Stack

- **Backend:** Python 3.11, FastAPI, Uvicorn, aiosqlite, SlowAPI
- **Frontend:** Next.js 14, React, TypeScript, Tailwind CSS
- **Containerisation:** Docker / Docker Compose
- **Database:** SQLite (events), Redis (rate limiting/cache)
- **Geolocation:** ip-api.com
- **IP Reputation:** AbuseIPDB API
- **Production:** PM2 process manager

---

## Contributing

Pull requests are welcome. For significant changes, please open an issue first to discuss what you would like to change.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Commit your changes (`git commit -m 'Add your feature'`)
4. Push to the branch (`git push origin feature/your-feature`)
5. Open a Pull Request

---

## Security and Ethics

IP Sentinel is intended for defensive monitoring, research, and controlled lab environments on systems you own and are authorised to monitor. Public attack visualisations can be informative, but operators should handle telemetry carefully, avoid exposing sensitive infrastructure details, and stay within legal and organisational boundaries. Do not deploy this tool against networks or IPs you do not have permission to observe.

---

## License

Distributed under the MIT License. See `LICENSE` for details.

---

<div align="center">
Built by <a href="https://github.com/timski">Tim Sansom</a> · Liverpool, England
</div>
```
