from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
from datetime import datetime, timezone
import aiosqlite

app = FastAPI(title="IP Sentinel Engine", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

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
