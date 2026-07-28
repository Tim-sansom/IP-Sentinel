'use client';

import { useState, useEffect } from 'react';
import { useRouter } from 'next/navigation';
import { toast } from 'sonner';

export default function SettingsPage() {
  const router = useRouter();
  
  // Settings State
  const [notifyMalicious, setNotifyMalicious] = useState(true);
  const [notifySpikes, setNotifySpikes] = useState(true);
  const [refreshRate, setRefreshRate] = useState(3);
  const [spikeThreshold, setSpikeThreshold] = useState(10);
  const [spikeWindow, setSpikeWindow] = useState(5);
  const [savingSettings, setSavingSettings] = useState(false);
  
  // API Key State
  const [apiKey, setApiKey] = useState('');
  const [regenerating, setRegenerating] = useState(false);
  
  // Audit Log State
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const token = localStorage.getItem('token');
    if (!token) {
      router.push('/login');
      return;
    }

    const fetchData = async () => {
      try {
        // Fetch Settings
        const settingsRes = await fetch('/api/settings', {
          headers: { 'Authorization': `Bearer ${token}` }
        });
        if (settingsRes.ok) {
          const settings = await settingsRes.json();
          setNotifyMalicious(settings.notify_malicious);
          setNotifySpikes(settings.notify_spikes);
          setRefreshRate(settings.refresh_rate);
          setSpikeThreshold(settings.spike_threshold);
          setSpikeWindow(settings.spike_window);
        }

        // Fetch Audit Logs
        const auditRes = await fetch('/api/audit-logs', {
          headers: { 'Authorization': `Bearer ${token}` }
        });
        if (auditRes.ok) {
          const auditData = await auditRes.json();
          setAuditLogs(auditData);
        }

        // Fetch API Key
        const keyRes = await fetch('/api/api-key', {
          headers: { 'Authorization': `Bearer ${token}` }
        });
        if (keyRes.ok) {
          const keyData = await keyRes.json();
          setApiKey(keyData.api_key);
        }
      } catch (error) {
        console.error('Failed to load settings:', error);
        toast.error('Failed to load settings');
      } finally {
        setLoading(false);
      }
    };

    fetchData();
  }, [router]);

  const handleSaveSettings = async () => {
    setSavingSettings(true);
    const token = localStorage.getItem('token');
    try {
      const res = await fetch('/api/settings', {
        method: 'POST',
        headers: { 
          'Authorization': `Bearer ${token}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          notify_malicious: notifyMalicious,
          notify_spikes: notifySpikes,
          refresh_rate: refreshRate,
          spike_threshold: spikeThreshold,
          spike_window: spikeWindow
        })
      });

      if (res.ok) {
        toast.success('Settings saved successfully!');
      } else {
        toast.error('Failed to save settings.');
      }
    } catch (error) {
      toast.error('An error occurred while saving.');
    } finally {
      setSavingSettings(false);
    }
  };

  const handleRegenerateKey = async () => {
    if (!confirm("⚠️ WARNING: Regenerating your API key will immediately invalidate the old one. Any scripts or agents using the old key will stop working. Are you sure?")) {
      return;
    }
    
    setRegenerating(true);
    const token = localStorage.getItem('token');
    try {
      const res = await fetch('/api/regenerate-api-key', {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setApiKey(data.api_key);
        toast.success('API Key regenerated successfully!');
      } else {
        toast.error('Failed to regenerate API key.');
      }
    } catch (error) {
      toast.error('An error occurred while regenerating the key.');
    } finally {
      setRegenerating(false);
    }
  };

  const copyToClipboard = () => {
    if (!apiKey) return;
    navigator.clipboard.writeText(apiKey);
    toast.success('API Key copied to clipboard!');
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-screen bg-gray-50 text-gray-900 dark:bg-slate-950 dark:text-slate-200">
        <div className="text-xl animate-pulse">Loading Settings...</div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gray-50 text-gray-900 dark:bg-slate-950 dark:text-slate-100 p-4 sm:p-6 lg:p-8">
      {/* HEADER */}
      <header className="mb-6 flex items-center justify-between">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold text-blue-600 dark:text-blue-400">Settings</h1>
          <p className="text-sm text-gray-500 dark:text-slate-400">Manage your alerts, dashboard, and API access</p>
        </div>
        <button 
          onClick={() => router.push('/')} 
          className="px-4 py-2 text-sm font-semibold bg-gray-200 dark:bg-slate-800 rounded-lg hover:bg-gray-300 dark:hover:bg-slate-700 transition-colors"
        >
          ← Back to Dashboard
        </button>
      </header>

      <div className="max-w-4xl mx-auto space-y-6">
        
        {/* NOTIFICATION SETTINGS */}
        <div className="bg-white border border-gray-200 rounded-xl p-6 dark:bg-slate-900 dark:border-slate-800">
          <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">Email Notifications</h3>
          <div className="space-y-4">
            <label className="flex items-center justify-between cursor-pointer">
              <div>
                <span className="text-sm font-medium text-gray-700 dark:text-slate-300">Alert on Malicious IPs</span>
                <p className="text-xs text-gray-500 dark:text-slate-400">Receive an email when a known malicious IP hits your target.</p>
              </div>
              <input 
                type="checkbox" 
                checked={notifyMalicious} 
                onChange={(e) => setNotifyMalicious(e.target.checked)}
                className="w-5 h-5 text-blue-600 rounded focus:ring-blue-500 dark:bg-slate-800 dark:border-slate-700"
              />
            </label>
            <hr className="border-gray-200 dark:border-slate-800" />
            <label className="flex items-center justify-between cursor-pointer">
              <div>
                <span className="text-sm font-medium text-gray-700 dark:text-slate-300">Alert on Traffic Spikes</span>
                <p className="text-xs text-gray-500 dark:text-slate-400">Receive an email when event volume exceeds your threshold.</p>
              </div>
              <input 
                type="checkbox" 
                checked={notifySpikes} 
                onChange={(e) => setNotifySpikes(e.target.checked)}
                className="w-5 h-5 text-blue-600 rounded focus:ring-blue-500 dark:bg-slate-800 dark:border-slate-700"
              />
            </label>
          </div>
        </div>

        {/* DASHBOARD SETTINGS */}
        <div className="bg-white border border-gray-200 rounded-xl p-6 dark:bg-slate-900 dark:border-slate-800">
          <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">Dashboard Configuration</h3>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-6">
            <div>
              <label className="block text-sm font-medium text-gray-700 dark:text-slate-300 mb-2">Refresh Rate (seconds)</label>
              <input 
                type="number" 
                min="1" 
                max="60" 
                value={refreshRate} 
                onChange={(e) => setRefreshRate(parseInt(e.target.value) || 1)}
                className="w-full px-3 py-2 rounded-lg bg-gray-100 border border-gray-300 text-gray-900 dark:bg-slate-800 dark:border-slate-700 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-gray-700 dark:text-slate-300 mb-2">Spike Threshold (events)</label>
              <input 
                type="number" 
                min="1" 
                value={spikeThreshold} 
                onChange={(e) => setSpikeThreshold(parseInt(e.target.value) || 1)}
                className="w-full px-3 py-2 rounded-lg bg-gray-100 border border-gray-300 text-gray-900 dark:bg-slate-800 dark:border-slate-700 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-gray-700 dark:text-slate-300 mb-2">Spike Window (minutes)</label>
              <input 
                type="number" 
                min="1" 
                value={spikeWindow} 
                onChange={(e) => setSpikeWindow(parseInt(e.target.value) || 1)}
                className="w-full px-3 py-2 rounded-lg bg-gray-100 border border-gray-300 text-gray-900 dark:bg-slate-800 dark:border-slate-700 dark:text-slate-100"
              />
            </div>
          </div>
        </div>

        {/* API ACCESS */}
        <div className="bg-white border border-gray-200 rounded-xl p-6 dark:bg-slate-900 dark:border-slate-800">
          <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-2">API Access</h3>
          <p className="text-sm text-gray-500 dark:text-slate-400 mb-4">
            Use this API key to ingest logs from external firewalls, honeypots, or custom scripts. 
            Keep it secret! If it is compromised, regenerate it immediately.
          </p>
          
          <div className="flex flex-col sm:flex-row gap-3 items-start sm:items-center mb-4">
            {/* PERMANENTLY MASKED INPUT */}
            <div className="flex-1 w-full">
              <input 
                type="password" 
                value={apiKey} 
                readOnly 
                placeholder="Loading API key..."
                className="w-full px-4 py-2 rounded-lg bg-gray-100 border border-gray-300 text-gray-900 font-mono text-sm dark:bg-slate-800 dark:border-slate-700 dark:text-slate-100"
              />
            </div>
            
            <button 
              onClick={copyToClipboard}
              disabled={!apiKey}
              className="px-4 py-2 text-sm font-medium bg-gray-200 text-gray-800 rounded-lg hover:bg-gray-300 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700 whitespace-nowrap disabled:opacity-50 transition-colors"
            >
              Copy
            </button>
          </div>

          <button 
            onClick={handleRegenerateKey}
            disabled={regenerating || !apiKey}
            className="px-4 py-2 text-sm font-medium bg-red-600 text-white rounded-lg hover:bg-red-700 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2 transition-colors"
          >
            {regenerating ? (
              <>
                <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                Regenerating...
              </>
            ) : (
              "🔄 Regenerate API Key"
            )}
          </button>
        </div>

        {/* AUDIT LOG */}
        <div className="bg-white border border-gray-200 rounded-xl p-6 dark:bg-slate-900 dark:border-slate-800">
          <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">Recent Activity</h3>
          <p className="text-sm text-gray-500 dark:text-slate-400 mb-4">
            A record of security events and configuration changes for your account.
          </p>
          
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left text-gray-500 dark:text-slate-400">
              <thead className="text-xs text-gray-700 uppercase bg-gray-50 dark:bg-slate-800 dark:text-slate-300">
                <tr>
                  <th className="px-4 py-3">Time</th>
                  <th className="px-4 py-3">Action</th>
                  <th className="px-4 py-3">Details</th>
                  <th className="px-4 py-3">Source IP</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.length > 0 ? (
                  auditLogs.map((log) => (
                    <tr key={log.id} className="border-b border-gray-200 dark:border-slate-800">
                      <td className="px-4 py-3 whitespace-nowrap text-xs">{new Date(log.timestamp).toLocaleString()}</td>
                      <td className="px-4 py-3">
                        <span className={`px-2 py-1 rounded text-xs font-medium ${
                          log.action.includes('failed') ? 'bg-red-100 text-red-600 dark:bg-red-900/50 dark:text-red-400' :
                          log.action.includes('regenerated') ? 'bg-orange-100 text-orange-600 dark:bg-orange-900/50 dark:text-orange-400' :
                          'bg-blue-100 text-blue-600 dark:bg-blue-900/50 dark:text-blue-400'
                        }`}>
                          {log.action.replace('_', ' ')}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-xs">{log.details}</td>
                      <td className="px-4 py-3 font-mono text-xs">{log.ip_address}</td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4} className="px-4 py-8 text-center text-gray-400 dark:text-slate-500">No recent activity recorded.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* SAVE BUTTON */}
        <div className="flex justify-end pt-4 pb-12">
          <button 
            onClick={handleSaveSettings}
            disabled={savingSettings}
            className="px-6 py-3 bg-blue-600 text-white font-semibold rounded-lg hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2 transition-colors shadow-md"
          >
            {savingSettings ? (
              <>
                <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                Saving...
              </>
            ) : (
              "💾 Save Changes"
            )}
          </button>
        </div>

      </div>
    </div>
  );
}
