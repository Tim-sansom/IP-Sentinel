from pydantic import BaseModel
from datetime import datetime
from typing import Optional

class AttackEvent(BaseModel):
    source_ip: str
    country: Optional[str] = "Unknown"
    port: int
    protocol: str  # TCP, UDP, etc.
    timestamp: datetime = datetime.utcnow()
    reputation: Optional[str] = "Unknown"  # e.g., "Clean", "Suspicious", "Malicious"
    event_type: Optional[str] = "scan"     # e.g., "scan", "brute_force", "exploit"

class EnrichedEvent(AttackEvent):
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    isp: Optional[str] = None