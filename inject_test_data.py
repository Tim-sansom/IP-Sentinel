#!/usr/bin/env python3
import requests
import random
from datetime import datetime, timezone

BASE_URL = "https://sentinel.timsansom.co.uk/api/ingest"
# Or if you prefer direct: BASE_URL = "http://87.115.252.242:8000/api/ingest"

COUNTRIES = [
    {"country": "Russia", "lat": 61.5240, "lon": 105.3188, "isp": "Rostelecom"},
    {"country": "China", "lat": 35.8617, "lon": 104.1954, "isp": "China Telecom"},
    {"country": "USA", "lat": 37.0902, "lon": -95.7129, "isp": "Comcast"},
    {"country": "Brazil", "lat": -14.2350, "lon": -51.9253, "isp": "Vivo"},
    {"country": "Germany", "lat": 51.1657, "lon": 10.4515, "isp": "Deutsche Telekom"},
    {"country": "Netherlands", "lat": 52.1326, "lon": 5.2913, "isp": "KPN"},
    {"country": "Iran", "lat": 32.4279, "lon": 53.6880, "isp": "Iran Telecom"},
    {"country": "Ukraine", "lat": 48.3794, "lon": 31.1656, "isp": "Kyivstar"},
    {"country": "India", "lat": 20.5937, "lon": 78.9629, "isp": "Jio"},
    {"country": "UK", "lat": 55.3781, "lon": -3.4360, "isp": "BT Group"},
    {"country": "Japan", "lat": 36.2048, "lon": 138.2529, "isp": "NTT"},
    {"country": "France", "lat": 46.2276, "lon": 2.2137, "isp": "Orange"},
    {"country": "South Korea", "lat": 35.9078, "lon": 127.7669, "isp": "KT Corp"},
    {"country": "Canada", "lat": 56.1304, "lon": -106.3468, "isp": "Rogers"},
    {"country": "Australia", "lat": -25.2744, "lon": 133.7751, "isp": "Telstra"},
]

PORTS = [22, 23, 25, 53, 80, 110, 143, 443, 445, 3389, 8080, 8443, 3306, 5432, 5900, 21, 69, 135, 139, 993]
PROTOCOLS = ["TCP", "UDP", "ICMP"]

def random_ip():
    return f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

def make_event(threat_level, index):
    c = random.choice(COUNTRIES)
    port = random.choice(PORTS)
    protocol = random.choice(PROTOCOLS)
    
    if threat_level == "red":
        reputation = "Malicious"
        event_type = random.choice(["brute_force", "exploit", "malware"])
    elif threat_level == "yellow":
        reputation = "Suspicious"
        event_type = random.choice(["scan", "recon", "probe"])
    else:
        reputation = "Benign"
        event_type = random.choice(["ping", "traceroute", "info"])
    
    return {
        "source_ip": random_ip(),
        "country": c["country"],
        "port": port,
        "protocol": protocol,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "reputation": reputation,
        "event_type": event_type,
        "latitude": c["lat"] + random.uniform(-5, 5),
        "longitude": c["lon"] + random.uniform(-5, 5),
        "isp": c["isp"],
    }

def send_event(event):
    try:
        r = requests.post(BASE_URL, json=event, timeout=5)
        print(f"  {event['reputation']:12} | {event['country']:15} | {event['source_ip']:15} | Port {event['port']:5} | {r.status_code}")
        return r.status_code == 200
    except Exception as e:
        print(f"  FAILED: {e}")
        return False

def main():
    print(f"Injecting test data to {BASE_URL}\n")
    
    total = 0
    for color, count in [("red", 10), ("yellow", 10), ("green", 10)]:
        print(f"Sending {count} {color.upper()} events...")
        for i in range(count):
            evt = make_event(color, i)
            if send_event(evt):
                total += 1
        print()
    
    print(f"Done. {total}/30 events injected successfully.")
    print("Refresh your dashboard to see them.")

if __name__ == "__main__":
    main()
