import asyncio
import json
import os
import re
import secrets
import socket
import smtplib
import urllib.request
import bcrypt
import io
import csv
import psutil
from datetime import datetime, timedelta, timezone
from typing import Optional, List
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

import aiosqlite
import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Request, Depends, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, JSONResponse, Response
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt
from pydantic import BaseModel, validator
import ipaddress
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from apscheduler.schedulers.asyncio import AsyncIOScheduler

# Load .env from current directory (works for both VM and Docker)
load_dotenv()

app = FastAPI(title="IP Sentinel Engine", version="4.0.0")

# --- SECURITY HEADERS ---
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response

# --- CORS LOCKDOWN ---
app.add_middleware(
    CORSMiddleware, 
    allow_origins=["https://sentinel.timsansom.co.uk"],
    allow_credentials=True, 
    allow_methods=["*"], 
    allow_headers=["*"]
)

# --- RATE LIMITING SETUP (REDIS) ---
redis_url = os.getenv("REDIS_URL", "redis://localhost:6379")
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=redis_url
)
app.state.limiter = limiter

@app.exception_handler(RateLimitExceeded)
async def rate_limit_exceeded_handler(request: Request, exc: RateLimitExceeded):
    return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded. Please try again later."})

DATABASE = os.getenv("DATABASE_PATH", "/opt/ip-sentinel/events.db")
event_queue: asyncio.Queue = asyncio.Queue(maxsize=5000)
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
SECRET_KEY = os.getenv("SECRET_KEY", "super-secret-key-change-this-in-production")
ALGORITHM = "HS256"
security = HTTPBearer(auto_error=False)

# --- EMAIL CONFIG ---
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT") or 587)
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASS = os.getenv("SMTP_PASS", "")
SMTP_FROM = os.getenv("SMTP_FROM", "IP Sentinel <noreply@ipsentinel.local>")
ALERT_COOLDOWN_MINUTES = 60

# --- PASSWORD HELPERS ---
def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))

def get_password_hash(password: str) -> str:
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')

# --- AUDIT LOGGING ---
async def log_audit_event(user_id: Optional[int], action: str, details: str, client_ip: str):
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            "INSERT INTO audit_logs (user_id, action, details, ip_address, timestamp) VALUES (?, ?, ?, ?, ?)",
            (user_id, action, details, client_ip, datetime.now(timezone.utc).isoformat())
        )
        await db.commit()
        
# --- MODELS ---
class UserCreate(BaseModel):
    username: str
    email: str
    password: str
    target_ip: Optional[str] = None

class UserLogin(BaseModel):
    username: str
    password: str

class SettingsUpdate(BaseModel):
    notify_malicious: Optional[bool] = None
    notify_spikes: Optional[bool] = None
    refresh_rate: Optional[int] = None
    spike_threshold: Optional[int] = None
    spike_window: Optional[int] = None

class WhitelistEntry(BaseModel):
    ip_address: str
    note: Optional[str] = ""

class PasswordResetRequest(BaseModel):
    username: str

class PasswordResetConfirm(BaseModel):
    username: str
    reset_token: str
    new_password: str

class LogEvent(BaseModel):
    source_ip: str
    port: int
    protocol: str
    timestamp: Optional[str] = None
    target_ip: Optional[str] = None

    @validator('source_ip')
    def validate_source_ip(cls, v):
        try:
            ipaddress.ip_address(v)
            return v
        except ValueError:
            raise ValueError('Invalid IP address format')

    @validator('port')
    def validate_port(cls, v):
        if not (1 <= v <= 65535):
            raise ValueError('Port must be between 1 and 65535')
        return v

class MonitoredIPCreate(BaseModel):
    ip_address: str
    label: str = "Unnamed"

    @validator('ip_address')
    def validate_ip(cls, v):
        try:
            ipaddress.ip_address(v)
            return v
        except ValueError:
            raise ValueError('Invalid IP address format')

COUNTRY_NORMALIZER = {
    "US": "United States", "GB": "United Kingdom", "RU": "Russia", "CN": "China", "DE": "Germany", "FR": "France",
    "NL": "Netherlands", "UA": "Ukraine", "BR": "Brazil", "IN": "India", "IR": "Iran", "KR": "South Korea",
    "JP": "Japan", "AU": "Australia", "CA": "Canada", "MX": "Mexico", "ES": "Spain", "IT": "Italy", "PL": "Poland",
    "RO": "Romania", "TR": "Turkey", "GR": "Greece", "SE": "Sweden", "NO": "Norway", "FI": "Finland", "DK": "Denmark",
    "BE": "Belgium", "CH": "Switzerland", "AT": "Austria", "CZ": "Czech Republic", "HU": "Hungary", "BG": "Bulgaria",
    "RS": "Serbia", "HR": "Croatia", "SK": "Slovakia", "SI": "Slovenia", "EE": "Estonia", "LV": "Latvia", "LT": "Lithuania",
    "BY": "Belarus", "MD": "Moldova", "GE": "Georgia", "AM": "Armenia", "AZ": "Azerbaijan", "KZ": "Kazakhstan",
    "UZ": "Uzbekistan", "TM": "Turkmenistan", "KG": "Kyrgyzstan", "TJ": "Tajikistan", "AF": "Afghanistan", "PK": "Pakistan",
    "BD": "Bangladesh", "LK": "Sri Lanka", "NP": "Nepal", "BT": "Bhutan", "MV": "Maldives", "MM": "Myanmar", "TH": "Thailand",
    "VN": "Vietnam", "LA": "Laos", "KH": "Cambodia", "MY": "Malaysia", "SG": "Singapore", "ID": "Indonesia", "PH": "Philippines",
    "BN": "Brunei", "TL": "Timor-Leste", "PG": "Papua New Guinea", "FJ": "Fiji", "TO": "Tonga", "WS": "Samoa", "VU": "Vanuatu",
    "SB": "Solomon Islands", "KI": "Kiribati", "MH": "Marshall Islands", "FM": "Micronesia", "PW": "Palau", "NR": "Nauru",
    "TV": "Tuvalu", "TW": "Taiwan", "HK": "Hong Kong", "MO": "Macau", "IL": "Israel", "PS": "Palestine", "JO": "Jordan",
    "LB": "Lebanon", "SY": "Syria", "IQ": "Iraq", "SA": "Saudi Arabia", "YE": "Yemen", "OM": "Oman", "AE": "United Arab Emirates",
    "QA": "Qatar", "BH": "Bahrain", "KW": "Kuwait", "EG": "Egypt", "LY": "Libya", "TN": "Tunisia", "DZ": "Algeria", "MA": "Morocco",
    "MR": "Mauritania", "EH": "Western Sahara", "SD": "Sudan", "SS": "South Sudan", "ER": "Eritrea", "ET": "Ethiopia", "SO": "Somalia",
    "DJ": "Djibouti", "KE": "Kenya", "UG": "Uganda", "TZ": "Tanzania", "RW": "Rwanda", "BI": "Burundi", "CD": "Democratic Republic of the Congo",
    "CG": "Congo", "CF": "Central African Republic", "CM": "Cameroon", "NG": "Nigeria", "NE": "Niger", "TD": "Chad", "BJ": "Benin", "TG": "Togo",
    "GH": "Ghana", "CI": "Ivory Coast", "LR": "Liberia", "SL": "Sierra Leone", "GN": "Guinea", "GW": "Guinea-Bissau", "SN": "Senegal", "GM": "Gambia",
    "CV": "Cabo Verde", "ML": "Mali", "BF": "Burkina Faso", "ZA": "South Africa", "NA": "Namibia", "BW": "Botswana", "ZW": "Zimbabwe", "ZM": "Zambia",
    "MZ": "Mozambique", "MW": "Malawi", "MG": "Madagascar", "MU": "Mauritius", "KM": "Comoros", "SC": "Seychelles", "SZ": "Eswatini", "LS": "Lesotho",
    "AR": "Argentina", "CL": "Chile", "PE": "Peru", "CO": "Colombia", "VE": "Venezuela", "GY": "Guyana", "SR": "Suriname", "EC": "Ecuador",
    "BO": "Bolivia", "PY": "Paraguay", "UY": "Uruguay", "GT": "Guatemala", "BZ": "Belize", "SV": "El Salvador", "HN": "Honduras", "NI": "Nicaragua",
    "CR": "Costa Rica", "PA": "Panama", "CU": "Cuba", "JM": "Jamaica", "HT": "Haiti", "DO": "Dominican Republic", "PR": "Puerto Rico", "TT": "Trinidad and Tobago",
    "BB": "Barbados", "LC": "Saint Lucia", "VC": "Saint Vincent and the Grenadines", "GD": "Grenada", "AG": "Antigua and Barbuda", "KN": "Saint Kitts and Nevis", "DM": "Dominica"
}

# --- DB INIT ---
async def init_db():
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute('''CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, 
            email TEXT UNIQUE NOT NULL, hashed_password TEXT NOT NULL, target_ip TEXT NOT NULL, 
            role TEXT DEFAULT 'user',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            reset_token TEXT, reset_token_expiry TEXT,
            notify_malicious INTEGER DEFAULT 1, notify_spikes INTEGER DEFAULT 1, refresh_rate INTEGER DEFAULT 3,
            spike_threshold INTEGER DEFAULT 10, spike_window INTEGER DEFAULT 5
        )''')
        await db.execute('''CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, action TEXT NOT NULL, 
            details TEXT, ip_address TEXT, timestamp TEXT DEFAULT CURRENT_TIMESTAMP
        )''')
        await db.execute('''CREATE TABLE IF NOT EXISTS api_keys (
            key TEXT PRIMARY KEY, user_id INTEGER NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id)
        )''')
        await db.execute('''CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, source_ip TEXT, country TEXT, port INTEGER, protocol TEXT,
            timestamp TEXT, reputation TEXT, event_type TEXT DEFAULT 'firewall_block', latitude REAL, longitude REAL, isp TEXT, target_ip TEXT DEFAULT '',
            hit_count INTEGER DEFAULT 1, last_seen TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )''')
        await db.execute('''CREATE TABLE IF NOT EXISTS reputation_cache (
            ip TEXT PRIMARY KEY, score INTEGER, last_checked TEXT
        )''')
        await db.execute('''CREATE TABLE IF NOT EXISTS ip_whitelist (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, ip_address TEXT NOT NULL, note TEXT DEFAULT '',
            FOREIGN KEY(user_id) REFERENCES users(id)
        )''')
        await db.execute('''CREATE TABLE IF NOT EXISTS daily_stats (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, date TEXT NOT NULL, 
            total_events INTEGER DEFAULT 0, unique_ips INTEGER DEFAULT 0, malicious_count INTEGER DEFAULT 0,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )''')
        await db.execute('''CREATE TABLE IF NOT EXISTS alert_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, alert_type TEXT NOT NULL, last_sent TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )''')
        await db.execute('''CREATE TABLE IF NOT EXISTS monitored_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, ip_address TEXT NOT NULL, label TEXT DEFAULT 'Unnamed',
            FOREIGN KEY(user_id) REFERENCES users(id)
        )''')
        
        try:
            await db.execute("ALTER TABLE users ADD COLUMN spike_threshold INTEGER DEFAULT 10")
            await db.execute("ALTER TABLE users ADD COLUMN spike_window INTEGER DEFAULT 5")
            await db.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'")
        except Exception:
            pass
        await db.commit()

@app.on_event("startup")
async def startup(): 
    await init_db()
    scheduler = AsyncIOScheduler()
    scheduler.add_job(cleanup_old_data, 'cron', hour=3, minute=0)
    scheduler.add_job(aggregate_daily_stats, 'cron', hour=0, minute=5)
    scheduler.start()

# --- BACKGROUND TASKS ---
async def cleanup_old_data():
    print("Running scheduled data retention cleanup...")
    cutoff_date = (datetime.utcnow() - timedelta(days=30)).isoformat()
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute("DELETE FROM events WHERE timestamp < ?", (cutoff_date,))
        await db.commit()

async def aggregate_daily_stats():
    print("Running daily stats aggregation...")
    today = datetime.utcnow().strftime("%Y-%m-%d")
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT id FROM users")
        users = await cursor.fetchall()
        for user in users:
            cursor = await db.execute("SELECT COUNT(*) as total, COUNT(DISTINCT source_ip) as unique_ips, SUM(CASE WHEN reputation = 'Malicious' THEN hit_count ELSE 0 END) as malicious FROM events WHERE user_id = ? AND timestamp LIKE ?", (user["id"], f"{today}%"))
            stats = await cursor.fetchone()
            if stats:
                await db.execute("INSERT INTO daily_stats (user_id, date, total_events, unique_ips, malicious_count) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, date) DO UPDATE SET total_events = excluded.total_events, unique_ips = excluded.unique_ips, malicious_count = excluded.malicious_count", (user["id"], today, stats["total"], stats["unique_ips"], stats["malicious"] or 0))
        await db.commit()

async def run_external_scan(user_id: int, target_ip: str):
    print(f"Starting background scan for {target_ip}...")
    common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 3306, 3389, 5432, 8080, 8443]
    async with aiosqlite.connect(DATABASE) as db:
        for port in common_ports:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(target_ip, port), timeout=2.0)
                writer.close()
                await writer.wait_closed()
                await db.execute('''INSERT INTO events (user_id, source_ip, country, port, protocol, timestamp, reputation, event_type, target_ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''', (user_id, "0.0.0.0", "Self-Scan", port, "TCP", datetime.now(timezone.utc).isoformat(), "Benign", "open_port_scan", target_ip))
            except Exception:
                pass
        await db.commit()

# --- EMAIL ALERTS ---
def send_alert_email(to_email: str, subject: str, body: str):
    if not SMTP_USER or not SMTP_PASS:
        print("SMTP not configured. Cannot send email.")
        return
    try:
        msg = MIMEMultipart()
        msg['From'] = SMTP_FROM
        msg['To'] = to_email
        msg['Subject'] = subject
        msg.attach(MIMEText(body, 'plain'))
        server = smtplib.SMTP(SMTP_HOST, SMTP_PORT)
        server.starttls()
        server.login(SMTP_USER, SMTP_PASS)
        server.send_message(msg)
        server.quit()
        print(f"Alert email sent to {to_email}")
    except Exception as e:
        print(f"Failed to send email: {e}")

async def check_and_send_alerts(user: dict, event: dict, final_reputation: str):
    user_id = user["id"]
    user_email = user["email"]
    now = datetime.utcnow()
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        if final_reputation == "Malicious" and user.get("notify_malicious"):
            cursor = await db.execute("SELECT last_sent FROM alert_history WHERE user_id = ? AND alert_type = 'malicious'", (user_id,))
            row = await cursor.fetchone()
            if not row or (now - datetime.fromisoformat(row["last_sent"])).total_seconds() > (ALERT_COOLDOWN_MINUTES * 60):
                subject = f"🚨 IP Sentinel: Malicious IP Detected ({event['source_ip']})"
                body = f"A malicious IP ({event['source_ip']}) from {event['country']} targeted your IP ({user['target_ip']}) on port {event['port']}.\n\nReputation: Malicious\nTime: {event['timestamp']}"
                send_alert_email(user_email, subject, body)
                if row:
                    await db.execute("UPDATE alert_history SET last_sent = ? WHERE user_id = ? AND alert_type = 'malicious'", (now.isoformat(), user_id))
                else:
                    await db.execute("INSERT INTO alert_history (user_id, alert_type, last_sent) VALUES (?, ?, ?)", (user_id, "malicious", now.isoformat()))
                await db.commit()
        if user.get("notify_spikes"):
            threshold = user.get("spike_threshold", 10)
            window = user.get("spike_window", 5)
            cutoff = (now - timedelta(minutes=window)).isoformat()
            cursor = await db.execute("SELECT SUM(hit_count) as total FROM events WHERE user_id = ? AND timestamp > ?", (user_id, cutoff))
            stats = await cursor.fetchone()
            recent_count = stats["total"] if stats and stats["total"] else 0
            if recent_count >= threshold:
                cursor = await db.execute("SELECT last_sent FROM alert_history WHERE user_id = ? AND alert_type = 'spike'", (user_id,))
                row = await cursor.fetchone()
                if not row or (now - datetime.fromisoformat(row["last_sent"])).total_seconds() > (ALERT_COOLDOWN_MINUTES * 60):
                    subject = f"📈 IP Sentinel: Traffic Spike Detected!"
                    body = f"Your IP ({user['target_ip']}) received {recent_count} events in the last {window} minutes.\n\nCheck your dashboard for details."
                    send_alert_email(user_email, subject, body)
                    if row:
                        await db.execute("UPDATE alert_history SET last_sent = ? WHERE user_id = ? AND alert_type = 'spike'", (now.isoformat(), user_id))
                    else:
                        await db.execute("INSERT INTO alert_history (user_id, alert_type, last_sent) VALUES (?, ?, ?)", (user_id, "spike", now.isoformat()))
                    await db.commit()

# --- AUTH HELPERS ---
def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=60*24))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    if credentials is None: raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None: raise HTTPException(status_code=401, detail="Invalid token")
    except JWTError: raise HTTPException(status_code=401, detail="Invalid token")
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = await cursor.fetchone()
    if user is None: raise HTTPException(status_code=404, detail="User not found")
    return dict(user)

async def get_current_admin(current_user: dict = Depends(get_current_user)):
    if current_user.get("role") != "superadmin":
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return current_user

async def get_user_from_api_key(api_key: str):
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT u.* FROM users u JOIN api_keys k ON u.id = k.user_id WHERE k.key = ?", (api_key,))
        user = await cursor.fetchone()
    return dict(user) if user else None

# --- ENRICHMENT ---
async def get_geo_data(ip: str):
    if ip in ["0.0.0.0", "127.0.0.1"]: return {"country": "Local", "countryCode": "LO", "latitude": 0, "longitude": 0, "isp": "Localhost"}
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(f"http://ip-api.com/json/{ip}", timeout=5.0)
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "success":
                    return {"country": data.get("country", "Unknown"), "countryCode": data.get("countryCode", ""), "latitude": data.get("lat"), "longitude": data.get("lon"), "isp": data.get("isp", "Unknown")}
    except Exception as e: print(f"GeoIP Error: {e}")
    return {"country": "Unknown", "countryCode": "", "latitude": None, "longitude": None, "isp": "Unknown"}

async def get_reputation_score(ip: str):
    if not ABUSEIPDB_KEY or ip in ["0.0.0.0", "127.0.0.1"]: return 0
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute("SELECT score, last_checked FROM reputation_cache WHERE ip = ?", (ip,))
        row = await cursor.fetchone()
        if row:
            score, last_checked = row
            if (datetime.now() - datetime.fromisoformat(last_checked)).total_seconds() < 86400: return score
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get("https://api.abuseipdb.com/api/v2/check", headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"}, params={"ipAddress": ip, "maxAgeInDays": 90})
            if response.status_code == 200:
                data = response.json().get("data", {})
                score = data.get("abuseConfidenceScore", 0)
                async with aiosqlite.connect(DATABASE) as db:
                    await db.execute("INSERT OR REPLACE INTO reputation_cache (ip, score, last_checked) VALUES (?, ?, ?)", (ip, score, datetime.now().isoformat()))
                    await db.commit()
                return score
    except Exception as e: print(f"AbuseIPDB Error: {e}")
    return 0

def score_to_reputation(score: int):
    if score >= 80: return "Malicious"
    if score >= 50: return "Suspicious"
    if score > 0: return "Unknown"
    return "Benign"

# --- ENDPOINTS ---
@app.get("/")
def read_root(): return {"message": "IP Sentinel Engine v4.0 is running."}

@app.get("/api/health")
@limiter.limit("5/minute")
async def health_check(request: Request): 
    return {"status": "ok"}

@app.post("/api/register")
async def register(user: UserCreate, request: Request):
    if len(user.password) < 8: raise HTTPException(status_code=400, detail="Password must be at least 8 characters long.")
    if len(user.password) > 72: raise HTTPException(status_code=400, detail="Password cannot exceed 72 characters.")
    client_ip = request.client.host if request.client else "unknown"
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for: client_ip = forwarded_for.split(",")[0].strip()
    target_ip = user.target_ip or client_ip
    async with aiosqlite.connect(DATABASE) as db:
        try:
            cursor = await db.execute("INSERT INTO users (username, email, hashed_password, target_ip) VALUES (?, ?, ?, ?)", (user.username, user.email, get_password_hash(user.password), target_ip))
            await db.commit()
            user_id = cursor.lastrowid
            api_key = f"sentinel_{secrets.token_hex(16)}"
            await db.execute("INSERT INTO api_keys (key, user_id) VALUES (?, ?)", (api_key, user_id))
            await db.execute("INSERT INTO monitored_ips (user_id, ip_address, label) VALUES (?, ?, ?)", (user_id, target_ip, "Primary IP"))
            await db.commit()
            return {"message": "User created successfully", "api_key": api_key, "detected_ip": target_ip}
        except Exception as e:
            raise HTTPException(status_code=400, detail="Username or email already exists")

@app.post("/api/login")
async def login(user: UserLogin, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT * FROM users WHERE username = ?", (user.username,))
        db_user = await cursor.fetchone()
    if not db_user or not verify_password(user.password, db_user["hashed_password"]):
        await log_audit_event(None, "login_failed", f"Failed login attempt for username: {user.username}", client_ip)
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    
    await log_audit_event(db_user["id"], "login_success", f"User {db_user['username']} logged in", client_ip)
    access_token = create_access_token(data={"sub": db_user["username"]})
    return {"access_token": access_token, "token_type": "bearer", "user": {"username": db_user["username"], "email": db_user["email"], "target_ip": db_user["target_ip"], "role": db_user["role"]}}

@app.get("/api/me")
async def get_me(current_user: dict = Depends(get_current_user)):
    return {"username": current_user["username"], "email": current_user["email"], "target_ip": current_user["target_ip"], "role": current_user["role"]}

@app.get("/api/api-key")
async def get_api_key(current_user: dict = Depends(get_current_user)):
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT key FROM api_keys WHERE user_id = ?", (current_user["id"],))
        row = await cursor.fetchone()
    if row:
        return {"api_key": row["key"]}
    raise HTTPException(status_code=404, detail="API key not found")

@app.post("/api/regenerate-api-key")
async def regenerate_api_key(current_user: dict = Depends(get_current_user), request: Request = None):
    new_key = f"sentinel_{secrets.token_hex(16)}"
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute("UPDATE api_keys SET key = ? WHERE user_id = ?", (new_key, current_user["id"]))
        await db.commit()
    client_ip = request.client.host if request and request.client else "unknown"
    await log_audit_event(current_user["id"], "api_key_regenerated", "API key was rotated", client_ip)
    return {"message": "API key regenerated successfully", "api_key": new_key}

@app.get("/api/audit-logs")
async def get_audit_logs(current_user: dict = Depends(get_current_user)):
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        if current_user.get("role") == "superadmin":
            cursor = await db.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 100")
        else:
            cursor = await db.execute("SELECT * FROM audit_logs WHERE user_id = ? ORDER BY timestamp DESC LIMIT 50", (current_user["id"],))
        return [dict(row) for row in await cursor.fetchall()]

@app.post("/api/scan-me")
async def trigger_scan(request: Request, background_tasks: BackgroundTasks, current_user: dict = Depends(get_current_user)):
    body = await request.json()
    target_ip = body.get("target_ip", current_user["target_ip"])
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute("SELECT id FROM monitored_ips WHERE user_id = ? AND ip_address = ?", (current_user["id"], target_ip))
        if not await cursor.fetchone():
            raise HTTPException(status_code=400, detail="IP not in your monitored list")
    background_tasks.add_task(run_external_scan, current_user["id"], target_ip)
    return {"message": "Scan started. Results will appear in the dashboard shortly."}

@app.post("/api/simulate-traffic")
async def simulate_traffic(background_tasks: BackgroundTasks, current_user: dict = Depends(get_current_user)):
    target_ip = current_user["target_ip"]
    now = datetime.now(timezone.utc).isoformat()
    test_events = [
        {"source_ip": "185.220.101.1", "country": "Germany", "port": 22, "protocol": "TCP", "reputation": "Malicious"},
        {"source_ip": "104.21.56.107", "country": "United States", "port": 8080, "protocol": "TCP", "reputation": "Suspicious"},
        {"source_ip": "8.8.8.8", "country": "United States", "port": 53, "protocol": "UDP", "reputation": "Benign"},
        {"source_ip": "1.1.1.1", "country": "Australia", "port": 443, "protocol": "TCP", "reputation": "Unknown"},
        {"source_ip": "127.0.0.1", "country": "Local", "port": 3000, "protocol": "TCP", "reputation": "Benign"}
    ]
    async with aiosqlite.connect(DATABASE) as db:
        for event in test_events:
            await db.execute('''
                INSERT INTO events (user_id, source_ip, country, port, protocol, timestamp, reputation, event_type, target_ip, hit_count, last_seen) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            ''', (current_user["id"], event["source_ip"], event["country"], event["port"], event["protocol"], now, event["reputation"], "simulation", target_ip, now))
        await db.commit()
    return {"message": "Simulation complete! Check your dashboard."}

@app.get("/api/settings")
async def get_settings(current_user: dict = Depends(get_current_user)):
    return {
        "notify_malicious": bool(current_user.get("notify_malicious", 1)), 
        "notify_spikes": bool(current_user.get("notify_spikes", 1)), 
        "refresh_rate": current_user.get("refresh_rate", 3),
        "spike_threshold": current_user.get("spike_threshold", 10),
        "spike_window": current_user.get("spike_window", 5)
    }

@app.post("/api/settings")
async def update_settings(settings: SettingsUpdate, current_user: dict = Depends(get_current_user), request: Request = None):
    updates, values = [], []
    if settings.notify_malicious is not None: updates.append("notify_malicious = ?"); values.append(int(settings.notify_malicious))
    if settings.notify_spikes is not None: updates.append("notify_spikes = ?"); values.append(int(settings.notify_spikes))
    if settings.refresh_rate is not None: updates.append("refresh_rate = ?"); values.append(int(settings.refresh_rate))
    if settings.spike_threshold is not None: updates.append("spike_threshold = ?"); values.append(int(settings.spike_threshold))
    if settings.spike_window is not None: updates.append("spike_window = ?"); values.append(int(settings.spike_window))
    if updates:
        values.append(current_user["id"])
        async with aiosqlite.connect(DATABASE) as db:
            await db.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", values)
            await db.commit()
    client_ip = request.client.host if request and request.client else "unknown"
    await log_audit_event(current_user["id"], "settings_updated", "Dashboard settings modified", client_ip)
    return {"message": "Settings updated"}

@app.get("/api/whitelist")
async def get_whitelist(current_user: dict = Depends(get_current_user)):
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT * FROM ip_whitelist WHERE user_id = ?", (current_user["id"],))
        return [{"id": row["id"], "ip_address": row["ip_address"], "note": row["note"]} for row in await cursor.fetchall()]

@app.post("/api/whitelist")
async def add_to_whitelist(entry: WhitelistEntry, current_user: dict = Depends(get_current_user)):
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute("INSERT INTO ip_whitelist (user_id, ip_address, note) VALUES (?, ?, ?)", (current_user["id"], entry.ip_address, entry.note))
        await db.commit()
    return {"message": "IP added to whitelist"}

@app.delete("/api/whitelist/{ip_address}")
async def remove_from_whitelist(ip_address: str, current_user: dict = Depends(get_current_user)):
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute("DELETE FROM ip_whitelist WHERE user_id = ? AND ip_address = ?", (current_user["id"], ip_address))
        await db.commit()
    return {"message": "IP removed from whitelist"}

@app.get("/api/monitored-ips")
async def get_monitored_ips(current_user: dict = Depends(get_current_user)):
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT * FROM monitored_ips WHERE user_id = ?", (current_user["id"],))
        return [dict(row) for row in await cursor.fetchall()]

@app.post("/api/monitored-ips")
async def add_monitored_ip(ip_data: MonitoredIPCreate, current_user: dict = Depends(get_current_user)):
    async with aiosqlite.connect(DATABASE) as db:
        try:
            await db.execute("INSERT INTO monitored_ips (user_id, ip_address, label) VALUES (?, ?, ?)", (current_user["id"], ip_data.ip_address, ip_data.label))
            await db.commit()
            return {"message": "IP added"}
        except Exception:
            raise HTTPException(status_code=400, detail="IP already monitored or invalid")

@app.delete("/api/monitored-ips/{ip_address}")
async def remove_monitored_ip(ip_address: str, current_user: dict = Depends(get_current_user)):
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute("DELETE FROM monitored_ips WHERE user_id = ? AND ip_address = ?", (current_user["id"], ip_address))
        await db.commit()
    return {"message": "IP removed"}

@app.post("/api/ingest_log")
@limiter.limit("60/minute")
async def ingest_log(request: Request, event: LogEvent, x_api_key: str = Header(...)):
    user = await get_user_from_api_key(x_api_key)
    if not user: raise HTTPException(status_code=401, detail="Invalid API key")
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute("SELECT ip_address FROM monitored_ips WHERE user_id = ?", (user["id"],))
        monitored = [row[0] for row in await cursor.fetchall()]
    active_target = event.target_ip or user["target_ip"]
    if monitored and active_target not in monitored:
        return {"status": "rejected", "reason": "Target IP not monitored by this user"}
    if event.timestamp is None: event.timestamp = datetime.now(timezone.utc).isoformat()
    geo = await get_geo_data(event.source_ip)
    country_code = geo.get("countryCode", "")
    country_name = COUNTRY_NORMALIZER.get(country_code.upper(), geo.get("country", "Unknown"))
    score = await get_reputation_score(event.source_ip)
    final_reputation = score_to_reputation(score)
    event_data = {"source_ip": event.source_ip, "country": country_name, "port": event.port, "timestamp": event.timestamp}
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute("SELECT id, hit_count FROM events WHERE user_id = ? AND source_ip = ? AND port = ? ORDER BY timestamp DESC LIMIT 1", (user["id"], event.source_ip, event.port))
        existing_event = await cursor.fetchone()
        if existing_event:
            await db.execute("UPDATE events SET hit_count = hit_count + 1, last_seen = ? WHERE id = ?", (event.timestamp, existing_event["id"]))
        else:
            await db.execute('''INSERT INTO events (user_id, source_ip, country, port, protocol, timestamp, reputation, event_type, latitude, longitude, isp, target_ip, hit_count, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)''', (user["id"], event.source_ip, country_name, event.port, event.protocol, event.timestamp, final_reputation, "firewall_block", geo.get("latitude"), geo.get("longitude"), geo.get("isp"), active_target, event.timestamp))
        await db.commit()
    await check_and_send_alerts(user, event_data, final_reputation)
    return {"status": "accepted"}

@app.get("/api/events")
async def get_events(limit: int = 100, target_ip: Optional[str] = None, current_user: dict = Depends(get_current_user)):
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        if target_ip:
            cursor = await db.execute("SELECT * FROM events WHERE user_id = ? AND target_ip = ? ORDER BY timestamp DESC LIMIT ?", (current_user["id"], target_ip, limit))
        else:
            cursor = await db.execute("SELECT * FROM events WHERE user_id = ? ORDER BY timestamp DESC LIMIT ?", (current_user["id"], limit))
        return [dict(row) for row in await cursor.fetchall()]

@app.get("/api/export-events")
async def export_events(format: str = "csv", current_user: dict = Depends(get_current_user)):
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT timestamp, source_ip, country, port, protocol, reputation, event_type, target_ip, hit_count FROM events WHERE user_id = ? ORDER BY timestamp DESC", (current_user["id"],))
        rows = await cursor.fetchall()
        events = [dict(row) for row in rows]
    if format.lower() == "json":
        content = json.dumps(events, indent=2)
        media_type = "application/json"
        filename = "ip_sentinel_events.json"
    else:
        output = io.StringIO()
        if events:
            writer = csv.DictWriter(output, fieldnames=events[0].keys())
            writer.writeheader()
            writer.writerows(events)
        content = output.getvalue()
        media_type = "text/csv"
        filename = "ip_sentinel_events.csv"
    return Response(content=content, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="{filename}"'})

@app.get("/api/blocklist")
async def get_blocklist(request: Request, current_user: dict = Depends(get_current_user)):
    user_agent = request.headers.get("user-agent", "").lower()
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute("SELECT DISTINCT source_ip FROM events WHERE reputation = ? AND user_id = ?", ("Malicious", current_user["id"]))
        rows = await cursor.fetchall()
        ips = [row[0] for row in rows]
    if not ips: return {"message": "No malicious IPs found.", "ips": []}
    gen_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if "windows" in user_agent:
        content = f"# IP Sentinel Auto-Blocklist for Windows\n# Generated: {gen_time}\n# Total IPs to block: {len(ips)}\nWrite-Host 'Blocking {len(ips)} IPs...'\n" + "\n".join([f'New-NetFirewallRule -DisplayName "IP Sentinel Block {ip}" -Direction Inbound -Action Block -RemoteAddress "{ip}"' for ip in ips])
        media_type, filename = "text/plain", "ip_sentinel_blocklist.ps1"
    elif "mac" in user_agent or "darwin" in user_agent:
        content = f"#!/bin/bash\n# IP Sentinel Auto-Blocklist for macOS\n# Generated: {gen_time}\necho 'Blocking {len(ips)} IPs...'\n" + "\n".join([f'sudo pfctl -t ip_sentinel_blocklist -T add {ip} 2>/dev/null' for ip in ips]) + "\necho 'block in from <ip_sentinel_blocklist> to any' | sudo pfctl -f -\necho 'Done!'"
        media_type, filename = "text/x-shellscript", "ip_sentinel_blocklist.sh"
    else:
        content = f"#!/bin/bash\n# IP Sentinel Auto-Blocklist for Linux\n# Generated: {gen_time}\necho 'Blocking {len(ips)} IPs...'\n" + "\n".join([f'sudo iptables -A INPUT -s {ip} -j DROP 2>/dev/null || sudo ufw deny from {ip} 2>/dev/null' for ip in ips]) + "\necho 'Done!'"
        media_type, filename = "text/x-shellscript", "ip_sentinel_blocklist.sh"
    return PlainTextResponse(content=content, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="{filename}"'})

# --- ADMIN ENDPOINTS ---
@app.get("/api/admin/global-events")
async def get_global_events(limit: int = 100, current_user: dict = Depends(get_current_admin)):
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,))
        return [dict(row) for row in await cursor.fetchall()]
    
@app.get("/api/admin/system-health")
async def get_system_health(current_user: dict = Depends(get_current_admin)):
    cpu_percent = psutil.cpu_percent(interval=1)
    ram = psutil.virtual_memory()
    return {
        "cpu_usage": cpu_percent,
        "ram_usage": ram.percent,
        "ram_total_gb": round(ram.total / (1024**3), 2),
        "ram_used_gb": round(ram.used / (1024**3), 2)
    }

@app.get("/api/admin/metrics")
async def get_global_metrics(current_user: dict = Depends(get_current_admin)):
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute("SELECT COUNT(*) FROM users")
        total_users = (await cursor.fetchone())[0]
        cursor = await db.execute("SELECT COUNT(*) FROM events")
        total_events = (await cursor.fetchone())[0]
        cursor = await db.execute("SELECT COUNT(*) FROM api_keys")
        total_keys = (await cursor.fetchone())[0]
    return {
        "total_users": total_users,
        "total_events": total_events,
        "total_api_keys": total_keys
    }

def get_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception: return "127.0.0.1"

def get_wan_ip():
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=3) as r: return r.read().decode().strip()
    except Exception: return "Unavailable"

@app.get("/api/network")
async def network_info(): return {"hostname": socket.gethostname(), "lan_ip": get_lan_ip(), "wan_ip": get_wan_ip()}
