import httpx
from functools import lru_cache

# Free API for IP Geolocation (No API key required for non-commercial use)
GEO_API_URL = "http://ip-api.com/json/"

# Simple mock reputation checker (In a real scenario, integrate AbuseIPDB or VirusTotal)
def check_reputation(ip: str) -> str:
    # For the home lab, we'll flag private IPs and assume public IPs are "Suspicious" if they are scanning
    if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172."):
        return "Internal"
    return "Suspicious" 

@lru_cache(maxsize=512)
def get_geo_data(ip: str):
    try:
        response = httpx.get(f"{GEO_API_URL}{ip}", timeout=5.0)
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                return {
                    "country": data.get("country", "Unknown"),
                    "latitude": data.get("lat"),
                    "longitude": data.get("lon"),
                    "isp": data.get("isp", "Unknown")
                }
    except Exception as e:
        print(f"Geolocation error for {ip}: {e}")
    
    return {"country": "Unknown", "latitude": None, "longitude": None, "isp": "Unknown"}

def enrich_event(event_data: dict) -> dict:
    ip = event_data.get("source_ip")
    geo = get_geo_data(ip)
    
    event_data.update(geo)
    event_data["reputation"] = check_reputation(ip)
    
    return event_data