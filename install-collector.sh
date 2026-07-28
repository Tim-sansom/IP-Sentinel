#!/bin/bash
echo "========================================"
echo "IP Sentinel Collector Installer"
echo "========================================"
echo ""

read -p "Enter your IP Sentinel Backend URL (e.g., https://sentinel.timsansom.co.uk): " BACKEND_URL
read -p "Enter your IP Sentinel API Key: " API_KEY

if [ -z "$BACKEND_URL" ] || [ -z "$API_KEY" ]; then
    echo "Error: URL and API Key are required."
    exit 1
fi

mkdir -p /opt/ip-sentinel-collector
cd /opt/ip-sentinel-collector || exit 1

cat > collector.py << 'PYEOF'
import re, time, httpx, subprocess
from datetime import datetime, timezone

BACKEND_URL = "__BACKEND_URL__"
API_KEY = "__API_KEY__"
LOG_FILE = "/var/log/ufw.log"
UFW_REGEX = re.compile(r'SRC=(\S+).*DPT=(\d+).*PROTO=(\w+)')
seen_events = set()

def send_event(source_ip, port, protocol):
    event_id = f"{source_ip}-{port}-{int(time.time())//60}"
    if event_id in seen_events: return
    seen_events.add(event_id)
    try:
        with httpx.Client() as client:
            client.post(f"{BACKEND_URL}/api/ingest_log", json={
                "source_ip": source_ip, "port": int(port), "protocol": protocol,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }, headers={"X-API-Key": API_KEY, "Content-Type": "application/json"}, timeout=5.0)
    except Exception as e: print(f"Failed to send event: {e}")

def tail_log():
    print(f"Starting collector. Tailing {LOG_FILE}...")
    process = subprocess.Popen(['tail', '-F', LOG_FILE], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for line in process.stdout:
        match = UFW_REGEX.search(line)
        if match: send_event(match.group(1), match.group(2), match.group(3))

if __name__ == "__main__":
    subprocess.check_call(["pip3", "install", "httpx", "-q"])
    tail_log()
PYEOF

sed -i "s|__BACKEND_URL__|$BACKEND_URL|g" collector.py
sed -i "s|__API_KEY__|$API_KEY|g" collector.py

cat > /etc/systemd/system/ip-sentinel-collector.service << 'SVCEOF'
[Unit]
Description=IP Sentinel Log Collector
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/ip-sentinel-collector/collector.py
Restart=always
RestartSec=10
User=root

[Install]
WantedBy=multi-user.target
SVCEOF

systemctl daemon-reload
systemctl enable ip-sentinel-collector
systemctl start ip-sentinel-collector

echo ""
echo "========================================"
echo "Installation Complete!"
echo "View logs with: journalctl -u ip-sentinel-collector -f"
echo "========================================"
