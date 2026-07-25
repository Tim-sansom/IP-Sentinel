from pydantic import BaseModel, computed_field
from datetime import datetime
from typing import Optional
from country_flags import get_flag_emoji

class AttackEvent(BaseModel):
    source_ip: str
    country: Optional[str] = "Unknown"
    port: int
    protocol: str
    timestamp: datetime = datetime.utcnow()
    reputation: Optional[str] = "Unknown"
    event_type: Optional[str] = "scan"

    @computed_field
    @property
    def country_flag(self) -> str:
        return get_flag_emoji(self.country)

class EnrichedEvent(AttackEvent):
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    isp: Optional[str] = None
