'use client';

import { getCountryCode } from '@/lib/countryCodes';
import { useEffect, useState, useRef } from 'react';
import { useRouter } from 'next/navigation';
import dynamic from 'next/dynamic';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, BarChart, Bar, XAxis, YAxis, CartesianGrid, LineChart, Line, AreaChart, Area } from 'recharts';
import NetworkStatus from '@/components/NetworkStatus';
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

type TimePeriod = '24h' | '7d' | '30d' | '90d';

const COLORS = ['#ef4444', '#f59e0b', '#22c55e'];

export default function Dashboard() {
  const router = useRouter();
  
  const [events, setEvents] = useState<Event[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [reputationFilter, setReputationFilter] = useState('All');
  const [downloading, setDownloading] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [showWelcome, setShowWelcome] = useState(false);
  const [monitoredIps, setMonitoredIps] = useState<{ip_address: string, label: string}[]>([]);
  const [selectedIp, setSelectedIp] = useState<string>("");
  const [userRole, setUserRole] = useState<string>('user');
  
  const [timePeriod, setTimePeriod] = useState<TimePeriod>('24h');
  const [historicalData, setHistoricalData] = useState<any[]>([]);
  const [periodStats, setPeriodStats] = useState({
    totalEvents: 0,
    uniqueIPs: 0,
    topPort: '',
    changePercent: 0
  });

  // 1. AUTH & PROFILE & IPS FETCH
  useEffect(() => {
    const token = localStorage.getItem('token');
    if (!token) {
      setLoading(false);
      router.push('/login');
      return;
    }

    const fetchData = async () => {
      try {
        const [profileRes, ipsRes] = await Promise.all([
          fetch('/api/me', { headers: { 'Authorization': `Bearer ${token}` } }),
          fetch('/api/monitored-ips', { headers: { 'Authorization': `Bearer ${token}` } })
        ]);
        
        if (profileRes.ok && ipsRes.ok) {
          const profile = await profileRes.json();
          const ips = await ipsRes.json();
          
          setUserRole(profile.role || 'user');
          setMonitoredIps(ips);
          const defaultIp = ips.length > 0 ? ips[0].ip_address : profile.target_ip;
          setSelectedIp(defaultIp);
        } else {
          localStorage.removeItem('token');
          setLoading(false);
          router.push('/login');
        }
      } catch (error) {
        console.error(error);
        setLoading(false);
        router.push('/login');
      } finally {
        setLoading(false);
      }
    };
    fetchData();
  }, [router]);

  // 2. POLLING EVENTS (Filtered by selectedIp)
  useEffect(() => {
    if (!selectedIp) return;
    const token = localStorage.getItem('token');
    if (!token) return;

    const fetchEvents = async () => {
      try {
        const res = await fetch(`/api/events?limit=100&target_ip=${selectedIp}`, {
          headers: { 'Authorization': `Bearer ${token}` }
        });
        if (res.ok) {
          const data = await res.json();
          const newEvents = Array.isArray(data) ? data : [];
          setEvents(newEvents);
          processHistoricalData(newEvents);
          
          if (newEvents.length === 0) {
            setShowWelcome(true);
          }
        }
      } catch (error) {
        console.error('Failed to fetch events:', error);
      }
    };

    fetchEvents();
    const interval = setInterval(fetchEvents, 3000);
    return () => clearInterval(interval);
  }, [selectedIp, timePeriod]);

  // 3. LIVE TOAST NOTIFICATIONS
  const prevEventCountRef = useRef(0);
  const prevEventsRef = useRef<Event[]>([]);

  useEffect(() => {
    if (prevEventCountRef.current === 0) {
      prevEventCountRef.current = events.length;
      prevEventsRef.current = events;
      return;
    }

    const newEvents = events.filter(e => 
      !prevEventsRef.current.some(prev => prev.id === e.id)
    );

    newEvents.forEach(event => {
      if (event.reputation === 'Malicious') {
        toast.error('🚨 Malicious attack detected', {
          description: `${event.country} (${event.source_ip}) → Port ${event.port}`,
          duration: 6000,
        });
      } else if (event.reputation === 'Suspicious') {
        toast.warning('⚠️ Suspicious activity', {
          description: `${event.country} (${event.source_ip}) → Port ${event.port}`,
          duration: 5000,
        });
      }
    });

    prevEventCountRef.current = events.length;
    prevEventsRef.current = events;
  }, [events]);

  // 4. SPIKE DETECTION
  const lastSpikeAlertRef = useRef<number>(0);

  useEffect(() => {
    if (events.length === 0) return;

    const now = Date.now();
    const sixtySecondsAgo = now - 60000;

    const recentEvents = events.filter(e => {
      const eventTime = new Date(e.timestamp).getTime();
      return eventTime >= sixtySecondsAgo;
    });

    if (recentEvents.length >= 5) {
      if (now - lastSpikeAlertRef.current > 120000) {
        toast.error('🚨 ATTACK SPIKE DETECTED', {
          description: `${recentEvents.length} events targeted your IP in the last 60 seconds.`,
          duration: 8000,
        });
        lastSpikeAlertRef.current = now;
      }
    }
  }, [events]);

  // 5. HISTORICAL DATA PROCESSING
  const processHistoricalData = (eventsList: Event[]) => {
    const now = new Date();
    let daysBack = 1;
    
    switch(timePeriod) {
      case '7d': daysBack = 7; break;
      case '30d': daysBack = 30; break;
      case '90d': daysBack = 90; break;
    }

    const filteredEvents = eventsList.filter(event => {
      const eventDate = new Date(event.timestamp);
      const diffTime = Math.abs(now.getTime() - eventDate.getTime());
      const diffDays = Math.ceil(diffTime / (1000 * 60 * 60 * 24));
      return diffDays <= daysBack;
    });

    const dailyData: Record<string, number> = {};
    for (let i = daysBack - 1; i >= 0; i--) {
      const d = new Date(now);
      d.setDate(d.getDate() - i);
      const key = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
      dailyData[key] = 0;
    }

    filteredEvents.forEach(event => {
      const eventDate = new Date(event.timestamp);
      const key = eventDate.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
      if (dailyData[key] !== undefined) {
        dailyData[key]++;
      }
    });

    const chartData = Object.entries(dailyData).map(([date, count]) => ({
      date,
      attacks: count
    }));

    setHistoricalData(chartData);

    const uniqueIPs = new Set(filteredEvents.map(e => e.source_ip)).size;
    
    const portCounts: Record<string, number> = {};
    filteredEvents.forEach(e => {
      portCounts[e.port] = (portCounts[e.port] || 0) + 1;
    });
    const topPort = Object.entries(portCounts).sort((a, b) => b[1] - a[1])[0];

    const previousPeriodEvents = eventsList.filter(event => {
      const eventDate = new Date(event.timestamp);
      const diffTime = Math.abs(now.getTime() - eventDate.getTime());
      const diffDays = Math.ceil(diffTime / (1000 * 60 * 60 * 24));
      return diffDays > daysBack && diffDays <= (daysBack * 2);
    });

    const changePercent = previousPeriodEvents.length > 0 
      ? Math.round(((filteredEvents.length - previousPeriodEvents.length) / previousPeriodEvents.length) * 100)
      : 0;

    setPeriodStats({
      totalEvents: filteredEvents.length,
      uniqueIPs,
      topPort: topPort ? `Port ${topPort[0]}` : 'N/A',
      changePercent
    });
  };

  // --- ACTIONS ---
  
  const triggerScan = async () => {
    if (!selectedIp) return;
    setScanning(true);
    try {
      const token = localStorage.getItem('token');
      const res = await fetch('/api/scan-me', {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ target_ip: selectedIp })
      });
      
      if (res.ok) {
        toast.success('Scan started!', {
          description: `Scanning ${selectedIp}...`,
          duration: 5000,
        });
        setShowWelcome(false);
      } else {
        toast.error('Scan failed', {
          description: 'Please try again or check your connection.',
        });
      }
    } catch (error) {
      toast.error('Scan failed', {
        description: 'An error occurred while starting the scan.',
      });
    } finally {
      setScanning(false);
    }
  };

  // NEW: DEMO SIMULATION
  const runSimulation = async () => {
    setScanning(true);
    try {
      const token = localStorage.getItem('token');
      const res = await fetch('/api/simulate-traffic', {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${token}` }
      });
      
      if (res.ok) {
        toast.success('🧪 Demo Simulation Injected!', {
          description: '5 test events added to show Red, Yellow, Green, Grey, and Blue statuses.',
          duration: 5000,
        });
        setShowWelcome(false);
      } else {
        toast.error('Simulation failed');
      }
    } catch (error) {
      toast.error('Simulation failed');
    } finally {
      setScanning(false);
    }
  };

  const handleDownloadBlocklist = async () => {
    if (!selectedIp || selectedIp === "Unavailable") {
      toast.error("Cannot generate blocklist: No target IP selected.");
      return;
    }
    setDownloading(true);
    try {
      const token = localStorage.getItem('token');
      const res = await fetch(`/api/blocklist`, {
        headers: { 'Authorization': `Bearer ${token}` }
      });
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
      toast.success(`⛔ Blocklist downloaded`);
    } catch (error) {
      toast.error('Failed to download blocklist.');
    } finally {
      setDownloading(false);
    }
  };

  const handleExport = async (format: 'csv' | 'json') => {
    setExporting(true);
    try {
      const token = localStorage.getItem('token');
      const res = await fetch(`/api/export-events?format=${format}`, {
        headers: { 'Authorization': `Bearer ${token}` }
      });
      
      if (res.ok) {
        const blob = await res.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `ip_sentinel_events.${format}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        window.URL.revokeObjectURL(url);
        toast.success(`Exported ${events.length} events as ${format.toUpperCase()}`);
      } else {
        toast.error('Failed to export data.');
      }
    } catch (error) {
      toast.error('An error occurred during export.');
    } finally {
      setExporting(false);
    }
  };

  const portCounts = events.reduce((acc: Record<string, number>, curr) => {
    acc[curr.port] = (acc[curr.port] || 0) + 1;
    return acc;
  }, {});
  const topPorts = Object.entries(portCounts).map(([port, count]) => ({ name: `Port ${port}`, value: count })).sort((a, b) => b.value - a.value).slice(0, 5);
  const protocolCounts = events.reduce((acc: Record<string, number>, curr) => { acc[curr.protocol] = (acc[curr.protocol] || 0) + 1; return acc; }, {});
  const protocolData = Object.entries(protocolCounts).map(([name, value]) => ({ name, value }));

  const timeSeries = (() => {
    const hours: Record<string, number> = {};
    const now = new Date();
    for (let i = 23; i >= 0; i--) { const d = new Date(now.getTime() - i * 60 * 60 * 1000); hours[`${d.getHours()}:00`] = 0; }
    events.forEach(e => { const d = new Date(e.timestamp); const key = `${d.getHours()}:00`; if (hours[key] !== undefined) hours[key]++; });
    return Object.entries(hours).map(([time, count]) => ({ time, count }));
  })();

  const groupedScans = events.reduce((acc: Record<string, Event[]>, curr) => {
    if (!acc[curr.source_ip]) acc[curr.source_ip] = [];
    acc[curr.source_ip].push(curr);
    return acc;
  }, {});

  const scanList = Object.values(groupedScans).map((group) => {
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
  }).sort((a, b) => new Date(b.latestTime).getTime() - new Date(a.latestTime).getTime());

  const filteredScanList = scanList.filter(scan => {
    const matchesSearch = !searchQuery || scan.ip.toLowerCase().includes(searchQuery.toLowerCase()) || scan.country.toLowerCase().includes(searchQuery.toLowerCase()) || scan.ports.some(p => String(p).includes(searchQuery));
    const matchesReputation = reputationFilter === 'All' || scan.reputation === reputationFilter;
    return matchesSearch && matchesReputation;
  });

  if (loading) {
    return <div className="flex items-center justify-center h-screen bg-gray-50 text-gray-900 dark:bg-slate-950 dark:text-slate-200"><div className="text-xl animate-pulse">Initializing IP Sentinel...</div></div>;
  }

  return (
    <div className="min-h-screen bg-gray-50 text-gray-900 dark:bg-slate-950 dark:text-slate-100 p-4 sm:p-6 lg:p-8">
      {/* WELCOME BANNER FOR NEW USERS */}
      {showWelcome && events.length === 0 && (
        <div className="mb-6 bg-gradient-to-r from-blue-600 to-blue-700 rounded-xl p-6 text-white shadow-lg">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
            <div>
              <h2 className="text-xl font-bold mb-2">👋 Welcome to IP Sentinel!</h2>
              <p className="text-blue-100">Your dashboard is ready. Run a scan or a demo simulation to see what ports are exposed on your public IP.</p>
            </div>
            <div className="flex gap-2">
              <button 
                onClick={runSimulation}
                disabled={scanning}
                className="px-6 py-3 bg-purple-600 text-white font-semibold rounded-lg hover:bg-purple-700 disabled:opacity-50 disabled:cursor-not-allowed shadow-md whitespace-nowrap"
              >
                 Run Demo Simulation
              </button>
              <button 
                onClick={triggerScan}
                disabled={scanning}
                className="px-6 py-3 bg-white text-blue-600 font-semibold rounded-lg hover:bg-blue-50 disabled:opacity-50 disabled:cursor-not-allowed shadow-md whitespace-nowrap"
              >
                {scanning ? (
                  <span className="flex items-center gap-2">
                    <div className="w-4 h-4 border-2 border-blue-600 border-t-transparent rounded-full animate-spin"></div>
                    Scanning...
                  </span>
                ) : (
                  '🔍 Scan My IP Now'
                )}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* HEADER */}
      <header className="mb-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold text-blue-600 dark:text-blue-400">IP Sentinel</h1>
          <p className="text-sm text-gray-500 dark:text-slate-400">Live view of hostile traffic</p>
        </div>
        
        <div className="flex items-center gap-3 flex-wrap">
          {/* IP SELECTOR DROPDOWN */}
          <select 
            value={selectedIp} 
            onChange={(e) => setSelectedIp(e.target.value)}
            className="px-3 py-2 text-sm rounded-lg bg-gray-100 border border-gray-300 dark:bg-slate-800 dark:border-slate-700 dark:text-slate-100"
          >
            {monitoredIps.map((ip) => (
              <option key={ip.ip_address} value={ip.ip_address}>
                {ip.label} ({ip.ip_address})
              </option>
            ))}
          </select>

          {/* ADMIN BUTTON - Only visible if role is superadmin */}
          {userRole === 'superadmin' && (
            <button onClick={() => router.push('/admin')} className="px-3 py-2 text-sm font-semibold bg-red-600 text-white hover:bg-red-700 rounded-lg transition-colors">
              🛡️ Admin
            </button>
          )}

          <button onClick={() => router.push('/settings')} className="px-3 py-2 text-sm font-semibold bg-gray-200 dark:bg-slate-800 rounded-lg">Settings</button>
          <NetworkStatus />
          <ThemeToggle />
        </div>
      </header>

      {/* ACTION BAR */}
      <div className="mb-6 flex flex-wrap items-center gap-3">
        <button onClick={triggerScan} disabled={scanning} className="px-4 py-2 bg-blue-600 text-white rounded-lg disabled:opacity-50">
          {scanning ? 'Scanning...' : 'Scan IP'}
        </button>
        
        {/* NEW SIMULATION BUTTON */}
        <button onClick={runSimulation} disabled={scanning} className="px-4 py-2 bg-purple-600 text-white rounded-lg hover:bg-purple-700 disabled:opacity-50">
          🧪 Run Demo Simulation
        </button>

        <button onClick={handleDownloadBlocklist} disabled={downloading} className="px-4 py-2 bg-red-600 text-white rounded-lg">
          Download Blocklist
        </button>
        <button onClick={() => handleExport('csv')} disabled={exporting || events.length === 0} className="px-4 py-2 bg-gray-200 dark:bg-slate-800 rounded-lg disabled:opacity-50">
          Export CSV
        </button>
        
        <div className="ml-auto flex gap-2">
          <button onClick={() => setTimePeriod('24h')} className={`px-3 py-2 rounded-lg text-sm font-medium transition-colors ${timePeriod === '24h' ? 'bg-blue-600 text-white' : 'bg-white text-gray-700 border border-gray-300 hover:bg-gray-50 dark:bg-slate-900 dark:text-slate-300 dark:border-slate-700 dark:hover:bg-slate-800'}`}>Last 24 Hours</button>
          <button onClick={() => setTimePeriod('7d')} className={`px-3 py-2 rounded-lg text-sm font-medium transition-colors ${timePeriod === '7d' ? 'bg-blue-600 text-white' : 'bg-white text-gray-700 border border-gray-300 hover:bg-gray-50 dark:bg-slate-900 dark:text-slate-300 dark:border-slate-700 dark:hover:bg-slate-800'}`}>Last 7 Days</button>
          <button onClick={() => setTimePeriod('30d')} className={`px-3 py-2 rounded-lg text-sm font-medium transition-colors ${timePeriod === '30d' ? 'bg-blue-600 text-white' : 'bg-white text-gray-700 border border-gray-300 hover:bg-gray-50 dark:bg-slate-900 dark:text-slate-300 dark:border-slate-700 dark:hover:bg-slate-800'}`}>Last 30 Days</button>
          <button onClick={() => setTimePeriod('90d')} className={`px-3 py-2 rounded-lg text-sm font-medium transition-colors ${timePeriod === '90d' ? 'bg-blue-600 text-white' : 'bg-white text-gray-700 border border-gray-300 hover:bg-gray-50 dark:bg-slate-900 dark:text-slate-300 dark:border-slate-700 dark:hover:bg-slate-800'}`}>Last 90 Days</button>
        </div>
      </div>

      {/* HISTORICAL STATS CARDS */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 sm:gap-6 mb-6">
        <div className="bg-white border border-gray-200 rounded-xl p-4 sm:p-6 dark:bg-slate-900 dark:border-slate-800">
          <h3 className="text-gray-500 text-xs sm:text-sm font-medium mb-2 dark:text-slate-400">Total Events</h3>
          <p className="text-2xl sm:text-3xl font-bold text-gray-900 dark:text-white">{periodStats.totalEvents}</p>
          {periodStats.changePercent !== 0 && (
            <p className={`text-xs mt-2 ${periodStats.changePercent > 0 ? 'text-red-600' : 'text-green-600'}`}>
              {periodStats.changePercent > 0 ? '↑' : '↓'} {Math.abs(periodStats.changePercent)}% from previous period
            </p>
          )}
        </div>
        <div className="bg-white border border-gray-200 rounded-xl p-4 sm:p-6 dark:bg-slate-900 dark:border-slate-800">
          <h3 className="text-gray-500 text-xs sm:text-sm font-medium mb-2 dark:text-slate-400">Unique Source IPs</h3>
          <p className="text-2xl sm:text-3xl font-bold text-purple-600 dark:text-purple-400">{periodStats.uniqueIPs}</p>
        </div>
        <div className="bg-white border border-gray-200 rounded-xl p-4 sm:p-6 dark:bg-slate-900 dark:border-slate-800">
          <h3 className="text-gray-500 text-xs sm:text-sm font-medium mb-2 dark:text-slate-400">Top Targeted Port</h3>
          <p className="text-2xl sm:text-3xl font-bold text-orange-600 dark:text-orange-400">{periodStats.topPort}</p>
        </div>
        <div className="bg-white border border-gray-200 rounded-xl p-4 sm:p-6 dark:bg-slate-900 dark:border-slate-800">
          <h3 className="text-gray-500 text-xs sm:text-sm font-medium mb-2 dark:text-slate-400">Malicious IPs</h3>
          <p className="text-2xl sm:text-3xl font-bold text-red-600 dark:text-red-400">1</p>
        </div>
      </div>

      {/* HISTORICAL TREND CHART */}
      <div className="bg-white border border-gray-200 rounded-xl p-3 sm:p-4 mb-6 dark:bg-slate-900 dark:border-slate-800">
        <h3 className="text-xs sm:text-sm text-gray-700 font-semibold mb-2 sm:mb-3 dark:text-slate-300">
          Attack Trends ({timePeriod === '24h' ? 'Last 24 Hours' : timePeriod === '7d' ? 'Last 7 Days' : timePeriod === '30d' ? 'Last 30 Days' : 'Last 90 Days'})
        </h3>
        {historicalData.length > 0 ? (
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={historicalData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#e5e7eb" />
              <XAxis dataKey="date" stroke="#6b7280" fontSize={10} />
              <YAxis stroke="#6b7280" fontSize={10} allowDecimals={false} />
              <Tooltip contentStyle={{ backgroundColor: '#1e293b', border: 'none', borderRadius: '8px', fontSize: '12px' }} />
              <Area type="monotone" dataKey="attacks" stroke="#ef4444" fill="#ef4444" fillOpacity={0.2} strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        ) : (
          <div className="h-[200px] flex items-center justify-center text-gray-400 text-sm dark:text-slate-500">No data available for this period</div>
        )}
      </div>

      {/* LIVE 24-HOUR CHART */}
      <div className="bg-white border border-gray-200 rounded-xl p-3 sm:p-4 mb-6 dark:bg-slate-900 dark:border-slate-800">
        <h3 className="text-xs sm:text-sm text-gray-700 font-semibold mb-2 sm:mb-3 dark:text-slate-300">Attack Volume (Last 24 Hours)</h3>
        {timeSeries.some(d => d.count > 0) ? (
          <ResponsiveContainer width="100%" height={140}>
            <LineChart data={timeSeries}><CartesianGrid strokeDasharray="3 3" stroke="#e5e7eb" /><XAxis dataKey="time" stroke="#6b7280" fontSize={9} /><YAxis stroke="#6b7280" fontSize={9} allowDecimals={false} width={30} /><Tooltip contentStyle={{ backgroundColor: '#1e293b', border: 'none', borderRadius: '8px', fontSize: '12px' }} /><Line type="monotone" dataKey="count" stroke="#ef4444" strokeWidth={2} dot={{ fill: '#ef4444', r: 3 }} activeDot={{ r: 6 }} /></LineChart>
          </ResponsiveContainer>
        ) : (<div className="h-[140px] flex items-center justify-center text-gray-400 text-sm dark:text-slate-500">No data yet</div>)}
      </div>

      {/* MAP & CHARTS */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 sm:gap-6 mb-6">
        <div className="xl:col-span-2 h-[300px] sm:h-[400px] xl:h-[500px] bg-white border border-gray-200 rounded-xl overflow-hidden dark:bg-slate-900 dark:border-slate-800">
          <h2 className="text-base sm:text-lg font-semibold p-3 sm:p-4 border-b border-gray-200 text-gray-900 dark:text-slate-100 dark:border-slate-800">Global Attack Source Map</h2>
          <div className="h-[calc(100%-3rem)] sm:h-[calc(100%-3.5rem)]"><AttackMap events={events} /></div>
        </div>
        <div className="space-y-4 sm:space-y-6">
          <div className="bg-white border border-gray-200 rounded-xl p-3 sm:p-4 h-[180px] sm:h-[240px] dark:bg-slate-900 dark:border-slate-800">
            <h3 className="text-xs sm:text-sm text-gray-700 font-semibold mb-2 dark:text-slate-300">Protocol Split</h3>
            {protocolData.length > 0 ? (<ResponsiveContainer width="100%" height={150}><PieChart><Pie data={protocolData} cx="50%" cy="50%" innerRadius={40} outerRadius={60} fill="#8884d8" dataKey="value">{protocolData.map((entry, index) => (<Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />))}</Pie><Tooltip contentStyle={{ backgroundColor: '#1e293b', border: 'none', borderRadius: '8px' }} /></PieChart></ResponsiveContainer>) : (<div className="h-[150px] flex items-center justify-center text-gray-400 text-sm dark:text-slate-500">No data yet</div>)}
          </div>
          <div className="bg-white border border-gray-200 rounded-xl p-3 sm:p-4 h-[180px] sm:h-[240px] dark:bg-slate-900 dark:border-slate-800">
            <h3 className="text-xs sm:text-sm text-gray-700 font-semibold mb-2 dark:text-slate-300">Top Attacked Ports</h3>
            {topPorts.length > 0 ? (<ResponsiveContainer width="100%" height={150}><BarChart data={topPorts}><CartesianGrid strokeDasharray="3 3" stroke="#e5e7eb" /><XAxis dataKey="name" stroke="#6b7280" fontSize={10} /><YAxis stroke="#6b7280" fontSize={10} /><Tooltip contentStyle={{ backgroundColor: '#1e293b', border: 'none', borderRadius: '8px' }} /><Bar dataKey="value" fill="#3b82f6" radius={[4, 4, 0, 0]} /></BarChart></ResponsiveContainer>) : (<div className="h-[150px] flex items-center justify-center text-gray-400 text-sm dark:text-slate-500">No data yet</div>)}
          </div>
        </div>
      </div>

      {/* EVENT TABLE */}
      <div className="bg-white border border-gray-200 rounded-xl overflow-hidden dark:bg-slate-900 dark:border-slate-800">
        <div className="p-3 sm:p-4 border-b border-gray-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <h3 className="text-sm sm:text-base text-gray-700 font-semibold dark:text-slate-300">Active Threats & Scans (Grouped by IP)</h3>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-full sm:w-auto">
              <svg className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-400 dark:text-slate-500" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" /></svg>
              <input type="text" placeholder="Search IP, country, port..." value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} className="w-full pl-9 pr-3 py-1.5 text-sm rounded-lg bg-gray-100 border border-gray-300 text-gray-900 placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent dark:bg-slate-800 dark:border-slate-700 dark:text-slate-100 dark:placeholder-slate-500" />
            </div>
            <select value={reputationFilter} onChange={(e) => setReputationFilter(e.target.value)} className="w-full sm:w-auto px-3 py-1.5 text-sm rounded-lg bg-gray-100 border border-gray-300 text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-500 dark:bg-slate-800 dark:border-slate-700 dark:text-slate-100">
              <option value="All">All Reputations</option>
              <option value="Malicious">Malicious</option>
              <option value="Suspicious">Suspicious</option>
              <option value="Benign">Benign</option>
              <option value="Unknown">Unknown</option>
            </select>
          </div>
        </div>
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs text-gray-500 uppercase bg-gray-100 dark:text-slate-400 dark:bg-slate-950">
              <tr><th className="px-6 py-3">Last Seen</th><th className="px-6 py-3">Source IP</th><th className="px-6 py-3">Country</th><th className="px-6 py-3">Ports Targeted</th><th className="px-6 py-3">Hit Count</th><th className="px-6 py-3">Reputation</th></tr>
            </thead>
            <tbody>
              {filteredScanList.map((scan) => (
                <tr key={scan.ip} className="border-b border-gray-200 hover:bg-gray-100 transition-colors dark:border-slate-800 dark:hover:bg-slate-800/50">
                  <td className="px-6 py-3 text-gray-500 dark:text-slate-400 whitespace-nowrap">{new Date(scan.latestTime).toLocaleString()}</td>
                  <td className="px-6 py-3 font-mono text-blue-600 dark:text-blue-400">{scan.ip}</td>
                  <td className="px-6 py-3">
                    <span className="inline-flex items-center gap-2">
                      {(() => { const code = getCountryCode(scan.country); return code ? (<img src={`https://flagcdn.com/w40/${code.toLowerCase()}.png`} alt={scan.country} className="w-5 h-auto rounded-sm shadow-sm" />) : (<span>🏳️</span>); })()}
                      <span>{scan.country}</span>
                    </span>
                  </td>
                  <td className="px-6 py-3"><div className="flex flex-wrap gap-1">{scan.ports.map(p => (<span key={p} className="bg-gray-100 text-gray-700 px-2 py-1 rounded text-xs dark:bg-slate-800 dark:text-slate-300">{p}</span>))}</div></td>
                  <td className="px-6 py-3"><span className={`px-2 py-1 rounded text-xs font-bold ${scan.count > 5 ? 'bg-red-100 text-red-600 dark:bg-red-900/50 dark:text-red-400' : 'bg-gray-100 text-gray-700 dark:bg-slate-800 dark:text-slate-300'}`}>{scan.count} {scan.count > 1 ? 'Hits' : 'Hit'}</span></td>
                  <td className="px-6 py-3"><span className={`px-2 py-1 rounded text-xs font-medium ${scan.reputation === 'Malicious' ? 'bg-red-100 text-red-600 dark:bg-red-900/50 dark:text-red-400' : scan.reputation === 'Suspicious' ? 'bg-yellow-100 text-yellow-600 dark:bg-yellow-900/50 dark:text-yellow-400' : scan.reputation === 'Benign' ? 'bg-green-100 text-green-600 dark:bg-green-900/50 dark:text-green-400' : 'bg-gray-100 text-gray-500 dark:bg-slate-800 dark:text-slate-400'}`}>{scan.reputation}</span></td>
                </tr>
              ))}
              {filteredScanList.length === 0 && (<tr><td colSpan={6} className="px-6 py-8 text-center text-gray-400 dark:text-slate-500">{searchQuery || reputationFilter !== 'All' ? 'No matches found.' : 'No active threats detected.'}</td></tr>)}
            </tbody>
          </table>
        </div>
        <div className="md:hidden divide-y divide-gray-200 dark:divide-slate-800">
          {filteredScanList.map((scan) => (
            <div key={scan.ip} className="p-4 space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-blue-600 dark:text-blue-400 font-mono text-sm font-semibold truncate">{scan.ip}</p>
                  <p className="text-xs text-gray-500 dark:text-slate-400 mt-0.5 flex items-center gap-1.5">
                    {(() => { const code = getCountryCode(scan.country); return code ? (<img src={`https://flagcdn.com/w20/${code.toLowerCase()}.png`} alt={scan.country} className="w-4 h-auto rounded-sm" />) : <span>🏳️</span>; })()}
                    {scan.country}
                  </p>
                </div>
                <span className={`shrink-0 px-2 py-0.5 rounded text-[10px] font-medium ${scan.reputation === 'Malicious' ? 'bg-red-100 text-red-600 dark:bg-red-900/50 dark:text-red-400' : scan.reputation === 'Suspicious' ? 'bg-yellow-100 text-yellow-600 dark:bg-yellow-900/50 dark:text-yellow-400' : scan.reputation === 'Benign' ? 'bg-green-100 text-green-600 dark:bg-green-900/50 dark:text-green-400' : 'bg-gray-100 text-gray-500 dark:bg-slate-800 dark:text-slate-400'}`}>{scan.reputation}</span>
              </div>
              <div className="flex flex-wrap gap-1">{scan.ports.map(p => (<span key={p} className="bg-gray-100 text-gray-700 px-2 py-0.5 rounded text-[10px] dark:bg-slate-800 dark:text-slate-300">{p}</span>))}</div>
              <div className="flex items-center justify-between text-xs text-gray-500 dark:text-slate-400">
                <span>Last seen: {new Date(scan.latestTime).toLocaleString()}</span>
                <span className={scan.count > 5 ? 'text-red-600 dark:text-red-400 font-bold' : ''}>{scan.count} hit{scan.count !== 1 ? 's' : ''}</span>
              </div>
            </div>
          ))}
          {filteredScanList.length === 0 && (<div className="p-8 text-center text-gray-400 dark:text-slate-500 text-sm">{searchQuery || reputationFilter !== 'All' ? 'No matches found.' : 'No active threats detected.'}</div>)}
        </div>
      </div>
    </div>
  );
}
