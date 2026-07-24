'use client';

import { MapContainer, TileLayer, CircleMarker, Popup, useMap } from 'react-leaflet';
import { useEffect } from 'react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';

// Fix for default marker icons in production builds
delete (L.Icon.Default.prototype as any)._getIconUrl;
L.Icon.Default.mergeOptions({
  iconRetinaUrl: 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/images/marker-icon-2x.png',
  iconUrl: 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/images/marker-icon.png',
  shadowUrl: 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/images/marker-shadow.png',
});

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

function MapEventHandler() {
  const map = useMap();
  
  useEffect(() => {
    // Handle tile loading errors
    map.on('tileerror', (e: any) => {
      console.warn('Tile load error:', e);
    });
  }, [map]);

  return null;
}

export default function AttackMap({ events }: AttackMapProps) {
  const mappedEvents = events.filter((e) => e.latitude && e.longitude);

  return (
    <div className="relative h-full w-full rounded-lg z-0">
      <MapContainer
        {...{
          center: [20, 0],
          zoom: 3,
          minZoom: 2,
          maxZoom: 19,
          zoomDelta: 2,
          wheelPxPerZoomLevel: 60,
          scrollWheelZoom: true,
          maxBounds: [[-90, -180], [90, 180]],
          maxBoundsViscosity: 1.0,
          className: "h-full w-full rounded-lg z-0",
          style: { background: '#f0f0f0', zIndex: 1 }
        } as any}
      >
        <MapEventHandler />
        <TileLayer
  attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
  url="https://en.tile.openstreetmap.org/{z}/{x}/{y}.png"
  noWrap={true}
/>
        
        {mappedEvents.map((event) => (
          <CircleMarker
            key={event.id}
            center={[event.latitude!, event.longitude!]}
            radius={8}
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

      <div className="absolute top-4 right-4 z-[1000] bg-slate-900/80 backdrop-blur-sm border border-slate-700 text-slate-300 text-xs px-3 py-2 rounded-lg shadow-lg pointer-events-none select-none">
        ️ Scroll to zoom • Click a dot for details
      </div>
    </div>
  );
}
