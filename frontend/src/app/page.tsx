'use client';

import { useEffect, useState } from 'react';
import dynamic from 'next/dynamic';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, BarChart, Bar, XAxis, YAxis, CartesianGrid } from 'recharts';
import NetworkStatus from './components/NetworkStatus';

const AttackMap = dynamic(() => import('@/components/AttackMap'), { 
  ssr: false,
  loading: () => (
    <div className="h-full w-full flex items-center justify-center text-slate-400 bg-slate-800/50 rounded-lg border border-slate-700">
      <div className="flex flex-col items-center gap-3">
        <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin"></div>
        <span className="text-sm font-medium">Loading attack map...</span>
      </div>
    </div>
  )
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

const COLORS = ['#ef4444', '#f59e0b', '#22c55e'];

export default function Dashboard() {
  const [events, setEvents] = useState<Event[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const res = await fetch('/api/events');
        if (res.ok) {
          const data = await res.json();
          setEvents(Array.isArray(data) ? data : (data.events || []));
        }
      } catch (error) {
        console.error('Failed to fetch events:', error);
      } finally {
        setLoading(false);
      }
    };

    fetchData();
    const interval = setInterval(fetchData, 5000);
    return () => clearInterval(interval);
  }, []);

  // --- ANALYTICS ---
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

  // Group by IP for table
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
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6">
      {/* HEADER */}
      <header className="mb-8 flex w-full items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold text-blue-400 mb-2">IP Sentinel</h1>
          <p className="text-slate-400">Live view of hostile traffic hitting your public IP</p>
        </div>
        <NetworkStatus />
      </header>

      {/* STATS CARDS */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
          <h3 className="text-slate-400 text-sm font-medium mb-2">Total Events</h3>
          <p className="text-3xl font-bold text-white">{events.length}</p>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
          <h3 className="text-slate-400 text-sm font-medium mb-2">Unique Source IPs</h3>
          <p className="text-3xl font-bold text-purple-400">
            {new Set(events.map(e => e.source_ip)).size}
          </p>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
          <h3 className="text-slate-400 text-sm font-medium mb-2">Top Targeted Port</h3>
          <p className="text-3xl font-bold text-orange-400">
            {topPorts.length > 0 ? topPorts[0].name : 'N/A'}
          </p>
        </div>
      </div>

      {/* MAP & CHARTS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
        <div className="lg:col-span-2 h-[500px] bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <h2 className="text-lg font-semibold p-4 border-b border-slate-800">Global Attack Source Map</h2>
          <div className="h-[calc(100%-3.5rem)]">
            <AttackMap events={events} />
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col gap-4">
          <div className="flex-1">
            <h3 className="text-slate-300 font-semibold mb-2 text-sm">Protocol Split</h3>
            {protocolData.length > 0 ? (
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
            ) : (
              <div className="h-[150px] flex items-center justify-center text-slate-500 text-sm">No data yet</div>
            )}
          </div>
          <div className="flex-1">
            <h3 className="text-slate-300 font-semibold mb-2 text-sm">Top Attacked Ports</h3>
            {topPorts.length > 0 ? (
              <ResponsiveContainer width="100%" height={150}>
                <BarChart data={topPorts}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: '#1e293b', border: 'none', borderRadius: '8px' }} />
                  <Bar dataKey="value" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-[150px] flex items-center justify-center text-slate-500 text-sm">No data yet</div>
            )}
          </div>
        </div>
      </div>

      {/* EVENT TABLE */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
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
                      scan.reputation === 'Benign' ? 'bg-green-900/50 text-green-400' : 'bg-slate-800 text-slate-400'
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
