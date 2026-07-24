import aiosqlite
import os

DB_PATH = "ip_sentinel.db"

async def init_db():
    async with aiosqlite.connect(DB_PATH) as db:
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

async def insert_event(event: dict):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute('''
            INSERT INTO events (source_ip, country, port, protocol, timestamp, reputation, event_type, latitude, longitude, isp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            event['source_ip'], event.get('country'), event['port'], event['protocol'],
            event['timestamp'].isoformat(), event.get('reputation'), event.get('event_type'),
            event.get('latitude'), event.get('longitude'), event.get('isp')
        ))
        await db.commit()

async def get_recent_events(limit: int = 50):
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute('SELECT * FROM events ORDER BY timestamp DESC LIMIT ?', (limit,)) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]