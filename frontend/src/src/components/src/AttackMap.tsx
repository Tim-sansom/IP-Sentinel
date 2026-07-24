// src/components/AttackMap.tsx
'use client';

import { MapContainer, TileLayer, CircleMarker, Popup } from 'react-leaflet';
import 'leaflet/dist/leaflet.css';

interface Event {
  id: number;
  source_ip: string;
  country: string;
  port: number;
  protocol: string;
  timestamp: string;
  reputation: string;
  latitude: number | null;
  longitude: number | null;
}

interface AttackMapProps {
  events: Event[];
}

export default function AttackMap({ events }: AttackMapProps) {
  // Filter events that actually have coordinates
  const mappedEvents = events.filter((e) => e.latitude && e.longitude);

  return (
    <MapContainer 
      center={[20, 0]} 
      zoom={2} 
      scrollWheelZoom={true} 
      className="h-full w-full rounded-lg z-0"
      style={{ background: '#0f172a' }}
    >
      {/* Dark-themed map tiles */}
      <TileLayer
        attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
        url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png"
      />
      
      {mappedEvents.map((event) => (
        <CircleMarker
          key={event.id}
          center={[event.latitude!, event.longitude!]}
          radius={6}
          pathOptions={{ 
            color: event.reputation === 'Malicious' ? '#ef4444' : '#f59e0b',
            fillColor: event.reputation === 'Malicious' ? '#ef4444' : '#f59e0b',
            fillOpacity: 0.8 
          }}
        >
          <Popup className="font-sans">
            <div className="text-slate-800">
              <strong>{event.source_ip}</strong><br />
              Country: {event.country}<br />
              Target: Port {event.port} ({event.protocol})<br />
              Reputation: {event.reputation}
            </div>
          </Popup>
        </CircleMarker>
      ))}
    </MapContainer>
  );
}