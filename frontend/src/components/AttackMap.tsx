'use client';

import { MapContainer, TileLayer, CircleMarker, Popup, useMap } from 'react-leaflet';
import 'leaflet/dist/leaflet.css';
import { useCallback } from 'react';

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

function getReputationColor(reputation: string): { color: string; fillColor: string } {
  switch (reputation) {
    case 'Malicious':
      return { color: '#ef4444', fillColor: '#ef4444' };
    case 'Suspicious':
      return { color: '#f59e0b', fillColor: '#f59e0b' };
    case 'Benign':
      return { color: '#22c55e', fillColor: '#22c55e' };
    default:
      return { color: '#94a3b8', fillColor: '#94a3b8' };
  }
}

// Component that handles zoom on marker click
function ZoomOnClickMarker({ event }: { event: Event }) {
  const map = useMap();
  const { color, fillColor } = getReputationColor(event.reputation);

  const handleClick = useCallback(() => {
    if (event.latitude != null && event.longitude != null) {
      map.flyTo([event.latitude, event.longitude], 15, {
        duration: 1.5,
        easeLinearity: 0.25,
      });
    }
  }, [map, event.latitude, event.longitude]);

  return (
    <CircleMarker
      key={event.id}
      center={[event.latitude!, event.longitude!]}
      radius={event.reputation === 'Malicious' ? 10 : 7}
      pathOptions={{ color, fillColor, fillOpacity: 0.85, weight: 2 }}
      eventHandlers={{ click: handleClick }}
    >
      <Popup>
        <div className="text-slate-800 text-sm">
          <strong className="text-lg">{event.source_ip}</strong>
          <div className="mt-1 space-y-0.5">
            <div>Country: {event.country}</div>
            <div>Target: Port {event.port} ({event.protocol})</div>
            <div>
              Reputation:{' '}
              <span className="font-semibold" style={{ color }}>
                {event.reputation}
              </span>
            </div>
            <div className="text-xs text-slate-500">
              {new Date(event.timestamp).toLocaleString()}
            </div>
          </div>
        </div>
      </Popup>
    </CircleMarker>
  );
}

export default function AttackMap({ events }: AttackMapProps) {
  const mappedEvents = events.filter((e) => e.latitude != null && e.longitude != null);

  return (
    <div className="relative h-full w-full rounded-lg z-0">
      <MapContainer
        center={[20, 0]}
        zoom={3}
        minZoom={2}
        maxZoom={19}
        scrollWheelZoom={true}
        maxBounds={[[-90, -180], [90, 180]]}
        maxBoundsViscosity={1.0}
        className="h-full w-full rounded-lg"
        style={{ background: '#f0f0f0' }}
      >
        <TileLayer
          attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors &copy; <a href="https://carto.com/attributions">CARTO</a>'
          url="https://{s}.basemaps.cartocdn.com/rastertiles/voyager/{z}/{x}/{y}{r}.png"
        />

        {mappedEvents.map((event) => (
          <ZoomOnClickMarker key={event.id} event={event} />
        ))}
      </MapContainer>

      <div className="absolute top-4 right-4 z-[1000] bg-slate-900/80 backdrop-blur-sm border border-slate-700 text-slate-300 text-xs px-3 py-2 rounded-lg shadow-lg pointer-events-none select-none">
        Scroll to zoom • Click a dot to zoom in & see details
      </div>
    </div>
  );
}
