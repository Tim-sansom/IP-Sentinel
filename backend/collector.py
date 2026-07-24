import asyncio
import httpx
import json
import functools
from datetime import datetime

# Ports to listen on. We use high ports to avoid conflicting with real services like SSH (22) or Nginx (80)
LISTEN_PORTS = [2222, 8080, 3389, 4443]
BACKEND_URL = "http://127.0.0.1:8000/api/ingest"

async def enrich_and_send(client_ip, port):
    """Looks up the IP and sends the event to the FastAPI backend."""
    country = "Unknown"
    lat = None
    lon = None
    isp = "Unknown"
    reputation = "Suspicious"

    # 1. Try to get geolocation data from a free API
    try:
        async with httpx.AsyncClient() as client:
            # ip-api.com is free for non-commercial use and doesn't require an API key
            response = await client.get(f"http://ip-api.com/json/{client_ip}", timeout=5.0)
            if response.status_code == 200:
                data = response.json()
                if data.get('status') == 'success':
                    country = data.get('country', 'Unknown')
                    lat = data.get('lat')
                    lon = data.get('lon')
                    isp = data.get('isp', 'Unknown')
    except Exception as e:
        print(f"[-] Enrichment failed for {client_ip}: {e}")

    # 2. Build the payload
    payload = {
        "source_ip": client_ip,
        "country": country,
        "port": port,
        "protocol": "TCP",
        "timestamp": datetime.utcnow().isoformat(),
        "reputation": reputation,
        "event_type": "scan",
        "latitude": lat,
        "longitude": lon,
        "isp": isp
    }

    # 3. Send to our FastAPI backend
    try:
        async with httpx.AsyncClient() as client:
            await client.post(BACKEND_URL, json=payload, timeout=5.0)
            print(f"[+] Ingested event: {client_ip} -> Port {port} ({country})")
    except Exception as e:
        print(f"[-] Failed to send to backend: {e}")

async def handle_client(reader, writer, port):
    """Handles an incoming connection."""
    addr = writer.get_extra_info('peername')
    client_ip = addr[0]
    
    print(f"[*] Connection from {client_ip} on port {port}")
    
    # We don't need to actually read data, just catching the TCP handshake is enough for a scan detector
    writer.close()
    await writer.wait_closed()

    # Fire and forget the enrichment and ingestion
    asyncio.create_task(enrich_and_send(client_ip, port))

async def start_server(port):
    """Starts a server on a specific port."""
    # Fix: Use functools.partial to bind the 'port' argument to the callback
    callback = functools.partial(handle_client, port=port)
    server = await asyncio.start_server(callback, '0.0.0.0', port, reuse_port=True)
    print(f"[*] Listening on 0.0.0.0:{port}")
    async with server:
        await server.serve_forever()

async def main():
    print("[*] Starting IP Sentinel Internal Collector...")
    # Start a server for each port concurrently
    await asyncio.gather(*(start_server(port) for port in LISTEN_PORTS))

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[*] Collector stopped.")
