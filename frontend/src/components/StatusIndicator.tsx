'use client';

import { useState, useEffect } from 'react';

export default function StatusIndicator() {
  const [isOnline, setIsOnline] = useState<boolean | null>(null);

  useEffect(() => {
    const checkStatus = async () => {
      try {
        // Adjust this endpoint to match your actual health check route
        const res = await fetch('/api/health'); 
        setIsOnline(res.ok);
      } catch {
        setIsOnline(false);
      }
    };

    checkStatus();
    const interval = setInterval(checkStatus, 10000); // Check every 10s
    return () => clearInterval(interval);
  }, []);

  if (isOnline === null) return null; // Don't show while initial loading

  return (
    <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-900 border border-slate-800">
      <div 
        className={`w-2.5 h-2.5 rounded-full ${
          isOnline ? 'bg-green-500 shadow-[0_0_8px_rgba(34,197,94,0.6)]' : 'bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.6)]'
        }`} 
      />
      <span className={`text-xs font-medium ${isOnline ? 'text-green-400' : 'text-red-400'}`}>
        {isOnline ? 'ONLINE' : 'OFFLINE'}
      </span>
    </div>
  );
}
