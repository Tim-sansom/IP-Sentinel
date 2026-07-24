'use client';

import { useEffect, useState } from 'react';
import dynamic from 'next/dynamic';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, Legend, BarChart, Bar, XAxis, YAxis, CartesianGrid } from 'recharts';

const AttackMap = dynamic(() => import('@/components/AttackMap'), { ssr: false });

const API_URL = 'http://10.0.30.80:8000/api/events';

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

const COLORS = ['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6'];

export default function Dashboard() {
  const [events, setEvents] = useState<Event[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchEvents = async () => {
      try {
        const response = await fetch(API_URL);
        const data = await response.json();
        setEvents(data);
      } catch (error) {
        console.error('Failed to fetch events:', error);
      } finally {
        setLoading(false);
      }
    };

    fetchEvents();
    const interval = setInterval(fetchEvents, 10000);
    return () => clearInterval(interval);
  }, []);

  const portCounts = events.reduce((acc: Record<string, number>, curr) => {
    acc[curr.port] = (acc[curr.port] || 0) + 1;
    return acc;
  }, {});
  const topPorts = Object.entries(portCounts)
    .map(([port, count]) => ({ name: `Port ${port}`, value: count }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 5);

  const protocolCounts = events.reduce((acc: Record<string, number>, curr) => {
    acc[curr.protocol] = (acc[curr.protocol] || 0) + 1;
    return acc;
  }, {});
  const protocolData = Object.entries(protocolCounts).map(([name, value]) => ({ name, value }));

  if (loading) {
    return (
      <div className="flex items-center justify-center h-screen bg-slate-950 text-slate-200">
        <div className="text-xl animate-pulse">Loading IP Sentinel Telemetry...</div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-200 p-6 font-sans">
      <header className="mb-6 flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold text-blue-500 tracking-tight">IP Sentinel</h1>
          <p className="text-slate-400 text-sm">Live view of hostile traffic hitting your public IP</p>
        </div>
        <div className="flex items-center gap-2">
          <span className="relative flex h-3 w-3">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75"></span>
            <span className="relative inline-flex rounded-full h-3 w-3 bg-green-500"></span>
          </span>
          <span className="text-green-400 text-sm font-medium">Live Connection</span>
        </div>
      </header>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-lg">
          <h3 className="text-slate-400 text-sm font-medium mb-1">Total Events</h3>
          <p className="text-3xl font-bold text-white">{events.length}</p>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-lg">
          <h3 className="text-slate-400 text-sm font-medium mb-1">Top Targeted Port</h3>
          <p className="text-3xl font-bold text-blue-400">
            {topPorts.length > 0 ? topPorts[0].name : 'N/A'}
          </p>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-lg">
          <h3 className="text-slate-400 text-sm font-medium mb-1">Unique Source IPs</h3>
          <p className="text-3xl font-bold text-purple-400">
            {new Set(events.map(e => e.source_ip)).size}
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-lg h-[400px]">
          <h3 className="text-slate-300 font-semibold mb-3">Global Attack Source Map</h3>
          <AttackMap events={events} />
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-lg flex flex-col gap-4">
          <div className="flex-1">
            <h3 className="text-slate-300 font-semibold mb-2 text-sm">Protocol Split</h3>
            <ResponsiveContainer width="100%" height={150}>
              <PieChart>
                <Pie data={protocolData} cx="50%" cy="50%" innerRadius={40} outerRadius={60} fill="#8884d8" dataKey="value">
                  {protocolData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#1e293b', border: 'none', borderRadius: '8px' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex-1">
            <h3 className="text-slate-300 font-semibold mb-2 text-sm">Top Attacked Ports</h3>
            <ResponsiveContainer width="100%" height={150}>
              <BarChart data={topPorts}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: '#1e293b', border: 'none', borderRadius: '8px' }} />
                <Bar dataKey="value" fill="#3b82f6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl shadow-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800">
          <h3 className="text-slate-300 font-semibold">Recent Hostile Events</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs text-slate-400 uppercase bg-slate-950">
              <tr>
                <th className="px-6 py-3">Timestamp</th>
                <th className="px-6 py-3">Source IP</th>
                <th className="px-6 py-3">Country</th>
                <th className="px-6 py-3">Target</th>
                <th className="px-6 py-3">Reputation</th>
              </tr>
            </thead>
            <tbody>
              {events.slice().reverse().slice(0, 10).map((event) => (
                <tr key={event.id} className="border-b border-slate-800 hover:bg-slate-800/50 transition-colors">
                  <td className="px-6 py-3 text-slate-400">
                    {new Date(event.timestamp).toLocaleString()}
                  </td>
                  <td className="px-6 py-3 font-mono text-blue-400">{event.source_ip}</td>
                  <td className="px-6 py-3">{event.country}</td>
                  <td className="px-6 py-3">
                    <span className="bg-slate-800 text-slate-300 px-2 py-1 rounded text-xs">
                      {event.port} / {event.protocol}
                    </span>
                  </td>
                  <td className="px-6 py-3">
                    <span className={`px-2 py-1 rounded text-xs font-medium ${
                      event.reputation === 'Malicious' ? 'bg-red-900/50 text-red-400' : 
                      event.reputation === 'Suspicious' ? 'bg-yellow-900/50 text-yellow-400' : 
                      'bg-slate-800 text-slate-400'
                    }`}>
                      {event.reputation}
                    </span>
                  </td>
                </tr>
              ))}
              {events.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-6 py-8 text-center text-slate-500">
                    No events recorded yet. Send some test data to the /api/ingest endpoint!
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}