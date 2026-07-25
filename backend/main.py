from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from typing import Optional
from datetime import datetime, timezone
import aiosqlite
import socket
import urllib.request

app = FastAPI(title="IP Sentinel Engine", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/api/health")
async def health_check():
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}

DATABASE = "/opt/ip-sentinel/events.db"

class AttackEvent(BaseModel):
    source_ip: str
    country: str = "Unknown"
    port: int
    protocol: str
    timestamp: Optional[str] = None
    reputation: str = "Suspicious"
    event_type: str = "scan"
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    isp: str = "Unknown"

async def init_db():
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute('''
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT,
                country TEXT,
                port INTEGER,
                protocol TEXT,
                timestamp TEXT,
                reputation TEXT,
                event_type TEXT,
                latitude REAL,
                longitude REAL,
                isp TEXT
            )
        ''')
        await db.commit()

@app.on_event("startup")
async def startup():
    await init_db()

@app.get("/")
def read_root():
    return {"message": "IP Sentinel Engine is running."}

@app.get("/api/events")
async def get_events(limit: int = 50):
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            "SELECT * FROM events ORDER BY timestamp DESC LIMIT ?",
            (limit,)
        )
        rows = await cursor.fetchall()
        return [dict(row) for row in rows]

@app.post("/api/ingest")
async def ingest_event(event: AttackEvent):
    if event.timestamp is None:
        event.timestamp = datetime.now(timezone.utc).isoformat()
    
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            '''INSERT INTO events 
               (source_ip, country, port, protocol, timestamp, reputation, event_type, latitude, longitude, isp)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (event.source_ip, event.country, event.port, event.protocol, 
             event.timestamp, event.reputation, event.event_type,
             event.latitude, event.longitude, event.isp)
        )
        await db.commit()
    
    return {"status": "success", "ip": event.source_ip}

@app.get("/api/blocklist")
async def get_blocklist(request: Request):
    user_agent = request.headers.get("user-agent", "").lower()
    
    if "windows" in user_agent:
        os_type = "windows"
        ext = "ps1"
    elif "mac" in user_agent or "darwin" in user_agent:
        os_type = "macos"
        ext = "sh"
    else:
        os_type = "linux"
        ext = "sh"
    
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            "SELECT DISTINCT source_ip FROM events WHERE reputation = ?",
            ("Malicious",)
        )
        rows = await cursor.fetchall()
        ips = [row[0] for row in rows]
    
    if not ips:
        return {"message": "No malicious IPs found.", "ips": []}
    
    if os_type == "windows":
        lines = ["# IP Sentinel Auto-Blocklist for Windows", "# Run as Administrator in PowerShell", ""]
        for ip in ips:
            lines.append(f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}')
        lines.append("")
        lines.append(f'Write-Host "Blocked {len(ips)} malicious IPs" -ForegroundColor Green')
        content = "\n".join(lines)
        media_type = "text/plain"
    elif os_type == "macos":
        lines = ["#!/bin/bash", "# IP Sentinel Auto-Blocklist for macOS", "# Run with: sudo bash blocklist.sh", ""]
        for ip in ips:
            lines.append(f'sudo pfctl -t badhosts -T add {ip} 2>/dev/null || echo "Add {ip} to /etc/pf.conf manually"')
        lines.append("")
        lines.append(f'echo "Blocked {len(ips)} malicious IPs"')
        content = "\n".join(lines)
        media_type = "text/x-shellscript"
    else:
        lines = ["#!/bin/bash", "# IP Sentinel Auto-Blocklist for Linux", "# Run with: sudo bash blocklist.sh", ""]
        for ip in ips:
            lines.append(f'iptables -A INPUT -s {ip} -j DROP 2>/dev/null || ufw deny from {ip} 2>/dev/null || echo "Could not block {ip}"')
        lines.append("")
        lines.append(f'echo "Blocked {len(ips)} malicious IPs"')
        content = "\n".join(lines)
        media_type = "text/x-shellscript"
    
    return PlainTextResponse(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="ip_sentinel_blocklist.{ext}"'
        }
    )

def get_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def get_wan_ip():
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=3) as r:
            return r.read().decode().strip()
    except Exception:
        return "Unavailable"

@app.get("/api/network")
async def network_info():
    return {
        "hostname": socket.gethostname(),
        "lan_ip": get_lan_ip(),
        "wan_ip": get_wan_ip()
    }
