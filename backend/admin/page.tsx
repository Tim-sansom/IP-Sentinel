'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { toast } from 'sonner';
import { getCountryCode } from '@/lib/countryCodes';

export default function AdminDashboard() {
  const router = useRouter();
  const [loading, setLoading] = useState(true);
  const [isAdmin, setIsAdmin] = useState(false);
  
  // Metrics State
  const [metrics, setMetrics] = useState({ total_users: 0, total_events: 0, total_api_keys: 0 });
  const [health, setHealth] = useState({ cpu_usage: 0, ram_usage: 0, ram_total_gb: 0, ram_used_gb: 0 });
  const [globalEvents, setGlobalEvents] = useState<any[]>([]);

  useEffect(() => {
    const token = localStorage.getItem('token');
    if (!token) { router.push('/login'); return; }

    const checkAdmin = async () => {
      try {
        const res = await fetch('/api/me', { headers: { 'Authorization': `Bearer ${token}` } });
        if (res.ok) {
          const data = await res.json();
          if (data.role === 'superadmin') {
            setIsAdmin(true);
            fetchData(token);
          } else {
            toast.error('Access Denied: Admin privileges required');
            router.push('/');
          }
        } else {
          router.push('/login');
        }
      } catch (error) {
        router.push('/login');
      }
    };

    const fetchData = async (authToken: string) => {
      try {
        const [metricsRes, healthRes, eventsRes] = await Promise.all([
          fetch('/api/admin/metrics', { headers: { 'Authorization': `Bearer ${authToken}` } }),
          fetch('/api/admin/system-health', { headers: { 'Authorization': `Bearer ${authToken}` } }),
          fetch('/api/admin/global-events?limit=50', { headers: { 'Authorization': `Bearer ${authToken}` } })
        ]);

        if (metricsRes.ok) setMetrics(await metricsRes.json());
        if (healthRes.ok) setHealth(await healthRes.json());
        if (eventsRes.ok) setGlobalEvents(await eventsRes.json());
      } catch (error) {
        console.error('Failed to fetch admin data:', error);
      } finally {
        setLoading(false);
      }
    };

    checkAdmin();
  }, [router]);

  if (loading) return <div className="flex items-center justify-center h-screen bg-gray-50 dark:bg-slate-950 text-white">Loading Admin Panel...</div>;
  if (!isAdmin) return null;

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-slate-950 text-gray-900 dark:text-slate-100 p-4 sm:p-6 lg:p-8">
      <header className="mb-8 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold text-red-600 dark:text-red-500">️ Admin Command Center</h1>
          <p className="text-sm text-gray-500 dark:text-slate-400">Global platform metrics and server health</p>
        </div>
        <button onClick={() => router.push('/')} className="px-4 py-2 bg-gray-200 dark:bg-slate-800 rounded-lg hover:bg-gray-300 dark:hover:bg-slate-700">Back to Dashboard</button>
      </header>

      {/* GLOBAL METRICS CARDS */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
        <div className="bg-white dark:bg-slate-900 p-6 rounded-xl border border-gray-200 dark:border-slate-800 shadow-sm">
          <h3 className="text-gray-500 text-sm font-medium mb-2">Total Active Users</h3>
          <p className="text-4xl font-bold text-blue-600 dark:text-blue-400">{metrics.total_users}</p>
        </div>
        <div className="bg-white dark:bg-slate-900 p-6 rounded-xl border border-gray-200 dark:border-slate-800 shadow-sm">
          <h3 className="text-gray-500 text-sm font-medium mb-2">Global Events Tracked</h3>
          <p className="text-4xl font-bold text-purple-600 dark:text-purple-400">{metrics.total_events}</p>
        </div>
        <div className="bg-white dark:bg-slate-900 p-6 rounded-xl border border-gray-200 dark:border-slate-800 shadow-sm">
          <h3 className="text-gray-500 text-sm font-medium mb-2">API Keys Issued</h3>
          <p className="text-4xl font-bold text-green-600 dark:text-green-400">{metrics.total_api_keys}</p>
        </div>
      </div>

      {/* SERVER HEALTH */}
      <div className="bg-white dark:bg-slate-900 p-6 rounded-xl border border-gray-200 dark:border-slate-800 mb-8">
        <h2 className="text-xl font-semibold mb-6">Server Health (IP-Sentinel)</h2>
        <div className="space-y-6">
          <div>
            <div className="flex justify-between mb-2">
              <span className="text-sm font-medium">CPU Usage</span>
              <span className="text-sm font-bold">{health.cpu_usage}%</span>
            </div>
            <div className="w-full bg-gray-200 dark:bg-slate-700 rounded-full h-2.5">
              <div className="bg-blue-600 h-2.5 rounded-full transition-all duration-500" style={{ width: `${health.cpu_usage}%` }}></div>
            </div>
          </div>
          <div>
            <div className="flex justify-between mb-2">
              <span className="text-sm font-medium">RAM Usage ({health.ram_used_gb}GB / {health.ram_total_gb}GB)</span>
              <span className="text-sm font-bold">{health.ram_usage}%</span>
            </div>
            <div className="w-full bg-gray-200 dark:bg-slate-700 rounded-full h-2.5">
              <div className={`h-2.5 rounded-full transition-all duration-500 ${health.ram_usage > 80 ? 'bg-red-600' : 'bg-green-600'}`} style={{ width: `${health.ram_usage}%` }}></div>
            </div>
          </div>
        </div>
      </div>

      {/* GLOBAL ATTACK FEED */}
      <div className="bg-white dark:bg-slate-900 rounded-xl border border-gray-200 dark:border-slate-800 overflow-hidden">
        <div className="p-4 border-b border-gray-200 dark:border-slate-800">
          <h2 className="text-lg font-semibold">Global Attack Feed (Live)</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs text-gray-500 uppercase bg-gray-100 dark:text-slate-800">
              <tr>
                <th className="px-6 py-3">Time</th>
                <th className="px-6 py-3">Target IP</th>
                <th className="px-6 py-3">Source IP</th>
                <th className="px-6 py-3">Country</th>
                <th className="px-6 py-3">Port</th>
                <th className="px-6 py-3">Reputation</th>
              </tr>
            </thead>
            <tbody>
              {globalEvents.map((event) => (
                <tr key={event.id} className="border-b border-gray-200 dark:border-slate-800 hover:bg-gray-50 dark:hover:bg-slate-800/50">
                  <td className="px-6 py-3 text-gray-500 whitespace-nowrap">{new Date(event.timestamp).toLocaleTimeString()}</td>
                  <td className="px-6 py-3 font-mono text-xs">{event.target_ip}</td>
                  <td className="px-6 py-3 font-mono text-blue-600 dark:text-blue-400">{event.source_ip}</td>
                  <td className="px-6 py-3">
                    {(() => { const code = getCountryCode(event.country); return code ? <img src={`https://flagcdn.com/w20/${code.toLowerCase()}.png`} alt={event.country} className="inline-block mr-2" /> : '🏳️'; })()}
                    {event.country}
                  </td>
                  <td className="px-6 py-3">{event.port}</td>
                  <td className="px-6 py-3">
                    <span className={`px-2 py-1 rounded text-xs font-medium ${event.reputation === 'Malicious' ? 'bg-red-100 text-red-600 dark:bg-red-900/50 dark:text-red-400' : event.reputation === 'Suspicious' ? 'bg-yellow-100 text-yellow-600 dark:bg-yellow-900/50 dark:text-yellow-400' : 'bg-green-100 text-green-600 dark:bg-green-900/50 dark:text-green-400'}`}>
                      {event.reputation}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
