'use client';

import { useEffect, useState } from 'react';
import dynamic from 'next/dynamic';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, BarChart, Bar, XAxis, YAxis, CartesianGrid } from 'recharts';

const AttackMap = dynamic(() => import('@/components/AttackMap'), { 
  ssr: false,
  loading: () => <div className="h-full w-full bg-slate-900 rounded-lg flex items-center justify-center text-slate-500">Loading Map...</div>
});

// Production URLs - using Cloudflare Tunnel
const API_URL = 'https://api.sentinel.timsansom.co.uk/api/events';
const SYSTEM_INFO_URL = 'https://api.sentinel.timsansom.co.uk/api/system-info';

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

interface SystemInfo {
  local_ip: string;
  public_ip: string;
  hostname: string;
}

const COLORS = ['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6'];

export default function Dashboard() {
  const [events, setEvents] = useState<Event[]>([]);
  const [systemInfo, setSystemInfo] = useState<SystemInfo | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchData = async () => {
      try {
        // Fetch Events
        const eventsRes = await fetch(API_URL);
        if (eventsRes.ok) setEvents(await eventsRes.json());

        // Fetch System Info
        const sysRes = await fetch(SYSTEM_INFO_URL);
        if (sysRes.ok) setSystemInfo(await sysRes.json());
      } catch (error) {
        console.error('Failed to fetch data:', error);
      } finally {
        setLoading(false);
      }
    };

    fetchData();
    
    // Poll every 10 seconds
    const interval = setInterval(fetchData, 10000);
    return () => clearInterval(interval);
  }, []);

  // --- ANALYTICS LOGIC ---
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

  // Group scans by IP for the table
  const groupedScans = events.reduce((acc: Record<string, Event[]>, curr) => {
    if (!acc[curr.source_ip]) acc[curr.source_ip] = [];
    acc[curr.source_ip].push(curr);
    return acc;
  }, {});

  const scanList = Object.values(groupedScans)
    .map((group) => {
      const sorted = group.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
      return {
        ip: group[0].source_ip,
        country: group[0].country,
        reputation: group[0].reputation,
        ports: [...new Set(group.map(e => e.port))],
        count: group.length,
        latestTime: sorted[0].timestamp
      };
    })
    .sort((a, b) => new Date(b.latestTime).getTime() - new Date(a.latestTime).getTime());

  if (loading) {
    return (
      <div className="flex items-center justify-center h-screen bg-slate-950 text-slate-200">
        <div className="text-xl animate-pulse">Initializing IP Sentinel...</div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-200 p-6 font-sans">
      {/* HEADER WITH IP BADGES */}
      <header className="mb-6 flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold text-blue-500 tracking-tight">IP Sentinel</h1>
          <p className="text-slate-400 text-sm mt-1">Live view of hostile traffic hitting your public IP</p>
          
          {/* NEW: System Identity Badges */}
          {systemInfo && (
            <div className="flex flex-wrap gap-3 mt-3">
              <div className="bg-slate-900/80 border border-slate-700 rounded px-3 py-1.5 text-xs font-mono text-slate-300 flex items-center gap-2 shadow-sm">
                <span className="text-slate-500 font-bold">LOCAL:</span>
                {systemInfo.local_ip}
              </div>
              <div className="bg-slate-900/80 border border-slate-700 rounded px-3 py-1.5 text-xs font-mono text-green-400 flex items-center gap-2 shadow-sm">
                <span className="text-slate-500 font-bold">PUBLIC:</span>
                {systemInfo.public_ip}
              </div>
            </div>
          )}
        </div>
        
        <div className="flex items-center gap-2 self-start md:self-auto">
          <span className="relative flex h-3 w-3">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75"></span>
            <span className="relative inline-flex rounded-full h-3 w-3 bg-green-500"></span>
          </span>
          <span className="text-green-400 text-sm font-medium">Live Connection</span>
        </div>
      </header>

      {/* TOP METRICS */}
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

      {/* MAP & CHARTS ROW */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-lg h-[500px] relative overflow-hidden">
          <h3 className="text-slate-300 font-semibold mb-3">Global Attack Source Map</h3>
          {/* Key={Date.now()} forces remount to bypass tile caching issues */}
          <AttackMap key={Date.now()} events={events} />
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

      {/* SMART TABLE */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl shadow-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800">
          <h3 className="text-slate-300 font-semibold">Active Threats & Scans (Grouped by IP)</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs text-slate-400 uppercase bg-slate-950">
              <tr>
                <th className="px-6 py-3">Last Seen</th>
                <th className="px-6 py-3">Source IP</th>
                <th className="px-6 py-3">Country</th>
                <th className="px-6 py-3">Ports Targeted</th>
                <th className="px-6 py-3">Hit Count</th>
                <th className="px-6 py-3">Reputation</th>
              </tr>
            </thead>
            <tbody>
              {scanList.map((scan) => (
                <tr key={scan.ip} className="border-b border-slate-800 hover:bg-slate-800/50 transition-colors">
                  <td className="px-6 py-3 text-slate-400">
                    {new Date(scan.latestTime).toLocaleString()}
                  </td>
                  <td className="px-6 py-3 font-mono text-blue-400">{scan.ip}</td>
                  <td className="px-6 py-3">{scan.country}</td>
                  <td className="px-6 py-3">
                    <div className="flex flex-wrap gap-1">
                      {scan.ports.map(p => (
                        <span key={p} className="bg-slate-800 text-slate-300 px-2 py-1 rounded text-xs">
                          {p}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-6 py-3">
                    <span className={`px-2 py-1 rounded text-xs font-bold ${
                      scan.count > 5 ? 'bg-red-900/50 text-red-400' : 'bg-slate-800 text-slate-300'
                    }`}>
                      {scan.count} {scan.count > 1 ? 'Hits' : 'Hit'}
                    </span>
                  </td>
                  <td className="px-6 py-3">
                    <span className={`px-2 py-1 rounded text-xs font-medium ${
                      scan.reputation === 'Malicious' ? 'bg-red-900/50 text-red-400' : 
                      scan.reputation === 'Suspicious' ? 'bg-yellow-900/50 text-yellow-400' : 
                      'bg-slate-800 text-slate-400'
                    }`}>
                      {scan.reputation}
                    </span>
                  </td>
                </tr>
              ))}
              {scanList.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-6 py-8 text-center text-slate-500">
                    No active threats detected.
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