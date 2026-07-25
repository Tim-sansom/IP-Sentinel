'use client';

import { getCountryCode } from '@/lib/countryCodes';
import { useEffect, useState, useRef } from 'react';
import dynamic from 'next/dynamic';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, BarChart, Bar, XAxis, YAxis, CartesianGrid, LineChart, Line } from 'recharts';
import NetworkStatus from './components/NetworkStatus';
import ThemeToggle from '@/components/ThemeToggle';
import { toast } from 'sonner';

const AttackMap = dynamic(() => import('@/components/AttackMap'), { 
  ssr: false,
  loading: () => (
    <div className="h-full w-full flex items-center justify-center text-gray-500 bg-gray-100/50 rounded-lg border border-gray-300 dark:text-slate-400 dark:bg-slate-800/50 dark:border-slate-700">
      <div className="flex flex-col items-center gap-3">
        <div className="w-8 h-8 border-2 border-blue-600 border-t-transparent rounded-full animate-spin dark:border-blue-500"></div>
        <span className="text-sm font-medium">Loading attack map...</span>
      </div>
    </div>
  )
});

interface Event {
  id: number;
  source_ip: string;
  country: string;
  country_flag: string;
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
  const [searchQuery, setSearchQuery] = useState('');
  const [reputationFilter, setReputationFilter] = useState('All');
  const [downloading, setDownloading] = useState(false);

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

  // --- LIVE TOAST NOTIFICATIONS ---
  const prevEventsRef = useRef<Event[]>([]);

  useEffect(() => {
    if (prevEventsRef.current.length === 0) {
      prevEventsRef.current = events;
      return;
    }

    const newEvents = events.filter(e => 
      !prevEventsRef.current.some(prev => prev.id === e.id)
    );

    newEvents.forEach(event => {
      if (event.reputation === 'Malicious') {
        toast.error('🚨 Malicious attack detected', {
          description: event.country + ' (' + event.source_ip + ') → Port ' + event.port,
          duration: 6000,
        });
      } else if (event.reputation === 'Suspicious') {
        toast.warning('⚠️ Suspicious activity', {
          description: event.country + ' (' + event.source_ip + ') → Port ' + event.port,
          duration: 5000,
        });
      }
    });

    prevEventsRef.current = events;
  }, [events]);

  // --- BLOCKLIST DOWNLOAD ---
  const maliciousIPs = new Set(events.filter(e => e.reputation === 'Malicious').map(e => e.source_ip));
  const maliciousCount = maliciousIPs.size;

  const handleDownloadBlocklist = async () => {
    setDownloading(true);
    try {
      const res = await fetch('/api/blocklist');
      const contentType = res.headers.get('content-type') || '';

      if (contentType.includes('application/json')) {
        const data = await res.json();
        toast.info(data.message || 'No malicious IPs found.');
        return;
      }

      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;

      const disposition = res.headers.get('content-disposition');
      let filename = 'ip_sentinel_blocklist.sh';
      if (disposition) {
        const match = disposition.match(/filename="(.+)"/);
        if (match) filename = match[1];
      }

      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);

      toast.success(`⛔ Blocklist downloaded (${maliciousCount} IPs)`);
    } catch (error) {
      toast.error('Failed to download blocklist.');
      console.error(error);
    } finally {
      setDownloading(false);
    }
  };

  // --- ANALYTICS ---
  const portCounts = events.reduce((acc: Record<string, number>, curr) => {
    acc[curr.port] = (acc[curr.port] || 0) + 1;
    return acc;
  }, {});

  const topPorts = Object.entries(portCounts)
    .map(([port, count]) => ({ name: 'Port ' + port, value: count }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 5);

  const protocolCounts = events.reduce((acc: Record<string, number>, curr) => {
    acc[curr.protocol] = (acc[curr.protocol] || 0) + 1;
    return acc;
  }, {});

  const protocolData = Object.entries(protocolCounts).map(([name, value]) => ({ name, value }));

  // --- TIME SERIES ---
  const timeSeries = (() => {
    const hours: Record<string, number> = {};
    const now = new Date();

    for (let i = 23; i >= 0; i--) {
      const d = new Date(now.getTime() - i * 60 * 60 * 1000);
      const key = d.getHours() + ':00';
      hours[key] = 0;
    }

    events.forEach(e => {
      const d = new Date(e.timestamp);
      const key = d.getHours() + ':00';
      if (hours[key] !== undefined) hours[key]++;
    });

    return Object.entries(hours).map(([time, count]) => ({ time, count }));
  })();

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
        country_flag: group[0].country_flag || '🏳️',
        reputation: group[0].reputation,
        ports: [...new Set(group.map(e => e.port))],
        count: group.length,
        latestTime: sorted[0].timestamp
      };
    })
    .sort((a, b) => new Date(b.latestTime).getTime() - new Date(a.latestTime).getTime());

  // --- FILTER LOGIC ---
  const filteredScanList = scanList.filter(scan => {
    const matchesSearch = !searchQuery || 
      scan.ip.toLowerCase().includes(searchQuery.toLowerCase()) ||
      scan.country.toLowerCase().includes(searchQuery.toLowerCase()) ||
      scan.ports.some(p => String(p).includes(searchQuery));

    const matchesReputation = reputationFilter === 'All' || scan.reputation === reputationFilter;

    return matchesSearch && matchesReputation;
  });

  if (loading) {
    return (
      <div className="flex items-center justify-center h-screen bg-gray-50 text-gray-900 dark:bg-slate-950 dark:text-slate-200">
        <div className="text-xl animate-pulse">Initializing IP Sentinel...</div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gray-50 text-gray-900 dark:bg-slate-950 dark:text-slate-100 p-6">
      {/* HEADER */}
      <header className="mb-8 flex w-full items-center justify-between flex-wrap gap-4">
        <div>
          <h1 className="text-3xl font-bold text-blue-600 dark:text-blue-400 mb-2">IP Sentinel</h1>
          <p className="text-gray-500 dark:text-slate-400">Live view of hostile traffic hitting your public IP</p>
        </div>
        <div className="flex items-center gap-3 flex-wrap">
          {/* BLOCKLIST BUTTON */}
          <button
            onClick={handleDownloadBlocklist}
            disabled={downloading}
            className="relative inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-red-600 hover:bg-red-700 disabled:opacity-60 disabled:cursor-not-allowed rounded-lg shadow transition-colors"
          >
            {downloading ? (
              <>
                <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                Generating...
              </>
            ) : (
              <>
                <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
                </svg>
                ⛔ Download Blocklist
                {maliciousCount > 0 && (
                  <span className="ml-1 bg-red-800 text-white text-[10px] font-bold px-1.5 py-0.5 rounded-full">
                    {maliciousCount}
                  </span>
                )}
              </>
            )}
          </button>
          <NetworkStatus />
          <ThemeToggle />
        </div>
      </header>

      {/* STATS CARDS */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-6">
        <div className="bg-white border border-gray-200 rounded-xl p-6 dark:bg-slate-900 dark:border-slate-800">
          <h3 className="text-gray-500 text-sm font-medium mb-2 dark:text-slate-400">Total Events</h3>
          <p className="text-3xl font-bold text-gray-900 dark:text-white">{events.length}</p>
        </div>
        <div className="bg-white border border-gray-200 rounded-xl p-6 dark:bg-slate-900 dark:border-slate-800">
          <h3 className="text-gray-500 text-sm font-medium mb-2 dark:text-slate-400">Unique Source IPs</h3>
          <p className="text-3xl font-bold text-purple-600 dark:text-purple-400">
            {new Set(events.map(e => e.source_ip)).size}
          </p>
        </div>
        <div className="bg-white border border-gray-200 rounded-xl p-6 dark:bg-slate-900 dark:border-slate-800">
          <h3 className="text-gray-500 text-sm font-medium mb-2 dark:text-slate-400">Top Targeted Port</h3>
          <p className="text-3xl font-bold text-orange-600 dark:text-orange-400">
            {topPorts.length > 0 ? topPorts[0].name : 'N/A'}
          </p>
        </div>
      </div>

      {/* TIME SERIES CHART */}
      <div className="bg-white border border-gray-200 rounded-xl p-4 mb-6 dark:bg-slate-900 dark:border-slate-800">
        <h3 className="text-gray-700 font-semibold mb-3 text-sm dark:text-slate-300">Attack Volume (Last 24 Hours)</h3>
        {timeSeries.some(d => d.count > 0) ? (
          <ResponsiveContainer width="100%" height={180}>
            <LineChart data={timeSeries}>
              <CartesianGrid strokeDasharray="3 3" stroke="#e5e7eb" />
              <XAxis dataKey="time" stroke="#6b7280" fontSize={10} />
              <YAxis stroke="#6b7280" fontSize={10} allowDecimals={false} />
              <Tooltip contentStyle={{ backgroundColor: '#1e293b', border: 'none', borderRadius: '8px' }} />
              <Line type="monotone" dataKey="count" stroke="#ef4444" strokeWidth={2} dot={{ fill: '#ef4444', r: 3 }} activeDot={{ r: 6 }} />
            </LineChart>
          </ResponsiveContainer>
        ) : (
          <div className="h-[180px] flex items-center justify-center text-gray-400 text-sm dark:text-slate-500">No data yet</div>
        )}
      </div>

      {/* MAP & CHARTS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
        <div className="lg:col-span-2 h-[500px] bg-white border border-gray-200 rounded-xl overflow-hidden dark:bg-slate-900 dark:border-slate-800">
          <h2 className="text-lg font-semibold p-4 border-b border-gray-200 text-gray-900 dark:text-slate-100 dark:border-slate-800">Global Attack Source Map</h2>
          <div className="h-[calc(100%-3.5rem)]">
            <AttackMap events={events} />
          </div>
        </div>

        <div className="bg-white border border-gray-200 rounded-xl p-4 flex flex-col gap-4 dark:bg-slate-900 dark:border-slate-800">
          <div className="flex-1">
            <h3 className="text-gray-700 font-semibold mb-2 text-sm dark:text-slate-300">Protocol Split</h3>
            {protocolData.length > 0 ? (
              <ResponsiveContainer width="100%" height={150}>
                <PieChart>
                  <Pie data={protocolData} cx="50%" cy="50%" innerRadius={40} outerRadius={60} fill="#8884d8" dataKey="value">
                    {protocolData.map((entry, index) => (
                      <Cell key={'cell-' + index} fill={COLORS[index % COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: '#1e293b', border: 'none', borderRadius: '8px' }} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-[150px] flex items-center justify-center text-gray-400 text-sm dark:text-slate-500">No data yet</div>
            )}
          </div>
          <div className="flex-1">
            <h3 className="text-gray-700 font-semibold mb-2 text-sm dark:text-slate-300">Top Attacked Ports</h3>
            {topPorts.length > 0 ? (
              <ResponsiveContainer width="100%" height={150}>
                <BarChart data={topPorts}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e5e7eb" />
                  <XAxis dataKey="name" stroke="#6b7280" fontSize={10} />
                  <YAxis stroke="#6b7280" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: '#1e293b', border: 'none', borderRadius: '8px' }} />
                  <Bar dataKey="value" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-[150px] flex items-center justify-center text-gray-400 text-sm dark:text-slate-500">No data yet</div>
            )}
          </div>
        </div>
      </div>

      {/* EVENT TABLE */}
      <div className="bg-white border border-gray-200 rounded-xl overflow-hidden dark:bg-slate-900 dark:border-slate-800">
        <div className="p-4 border-b border-gray-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <h3 className="text-gray-700 font-semibold dark:text-slate-300">Active Threats & Scans (Grouped by IP)</h3>
          <div className="flex items-center gap-2">
            {/* SEARCH */}
            <div className="relative">
              <svg className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-400 dark:text-slate-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
              </svg>
              <input
                type="text"
                placeholder="Search IP, country, port..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-9 pr-3 py-1.5 text-sm rounded-lg bg-gray-100 border border-gray-300 text-gray-900 placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent dark:bg-slate-800 dark:border-slate-700 dark:text-slate-100 dark:placeholder-slate-500"
              />
            </div>
            {/* REPUTATION FILTER */}
            <select
              value={reputationFilter}
              onChange={(e) => setReputationFilter(e.target.value)}
              className="px-3 py-1.5 text-sm rounded-lg bg-gray-100 border border-gray-300 text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-500 dark:bg-slate-800 dark:border-slate-700 dark:text-slate-100"
            >
              <option value="All">All Reputations</option>
              <option value="Malicious">Malicious</option>
              <option value="Suspicious">Suspicious</option>
              <option value="Benign">Benign</option>
              <option value="Unknown">Unknown</option>
            </select>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs text-gray-500 uppercase bg-gray-100 dark:text-slate-400 dark:bg-slate-950">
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
              {filteredScanList.map((scan) => (
                <tr key={scan.ip} className="border-b border-gray-200 hover:bg-gray-100 transition-colors dark:border-slate-800 dark:hover:bg-slate-800/50">
                  <td className="px-6 py-3 text-gray-500 dark:text-slate-400">
                    {new Date(scan.latestTime).toLocaleString()}
                  </td>
                  <td className="px-6 py-3 font-mono text-blue-600 dark:text-blue-400">{scan.ip}</td>
                  <td className="px-6 py-3">
                    <span className="inline-flex items-center gap-2">
                      {(() => {
                        const code = getCountryCode(scan.country);
                        return code ? (
                          <img 
                            src={'https://flagcdn.com/w40/' + code.toLowerCase() + '.png'}
                            alt={scan.country}
                            className="w-5 h-auto rounded-sm shadow-sm"
                          />
                        ) : (
                          <span>🏳️</span>
                        );
                      })()}
                      <span>{scan.country}</span>
                    </span>
                  </td>
                  <td className="px-6 py-3">
                    <div className="flex flex-wrap gap-1">
                      {scan.ports.map(p => (
                        <span key={p} className="bg-gray-100 text-gray-700 px-2 py-1 rounded text-xs dark:bg-slate-800 dark:text-slate-300">
                          {p}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-6 py-3">
                    <span className={'px-2 py-1 rounded text-xs font-bold ' + (
                      scan.count > 5 ? 'bg-red-100 text-red-600 dark:bg-red-900/50 dark:text-red-400' : 'bg-gray-100 text-gray-700 dark:bg-slate-800 dark:text-slate-300'
                    )}>
                      {scan.count} {scan.count > 1 ? 'Hits' : 'Hit'}
                    </span>
                  </td>
                  <td className="px-6 py-3">
                    <span className={'px-2 py-1 rounded text-xs font-medium ' + (
                      scan.reputation === 'Malicious' ? 'bg-red-100 text-red-600 dark:bg-red-900/50 dark:text-red-400' : 
                      scan.reputation === 'Suspicious' ? 'bg-yellow-100 text-yellow-600 dark:bg-yellow-900/50 dark:text-yellow-400' : 
                      scan.reputation === 'Benign' ? 'bg-green-100 text-green-600 dark:bg-green-900/50 dark:text-green-400' : 'bg-gray-100 text-gray-500 dark:bg-slate-800 dark:text-slate-400'
                    )}>
                      {scan.reputation}
                    </span>
                  </td>
                </tr>
              ))}
              {filteredScanList.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-6 py-8 text-center text-gray-400 dark:text-slate-500">
                    {searchQuery || reputationFilter !== 'All' ? 'No matches found.' : 'No active threats detected.'}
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
