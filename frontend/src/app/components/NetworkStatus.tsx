"use client";

import { useState, useEffect } from "react";

export default function NetworkStatus() {
  const [status, setStatus] = useState<"ONLINE" | "OFFLINE">("OFFLINE");
  const [wanIp, setWanIp] = useState<string>("—");

  useEffect(() => {
    const checkBackend = async () => {
      try {
        const res = await fetch("/api/health", {
          signal: AbortSignal.timeout(3000),
        });
        setStatus(res.ok ? "ONLINE" : "OFFLINE");
      } catch {
        setStatus("OFFLINE");
      }
    };

    const getWanIp = async () => {
      try {
        const res = await fetch("https://api.ipify.org?format=json");
        const data = await res.json();
        setWanIp(data.ip);
      } catch {
        setWanIp("Unavailable");
      }
    };

    checkBackend();
    getWanIp();

    const interval = setInterval(checkBackend, 5000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="flex items-center gap-4 text-sm">
      <span className="text-slate-400">
        LAN IP: <span className="text-slate-200">Unavailable</span>
      </span>
      <span className="text-slate-400">
        WAN IP: <span className="text-slate-200">{wanIp}</span>
      </span>
      <span className="flex items-center gap-2">
        <span
          className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ${
            status === "ONLINE"
              ? "bg-green-500/10 text-green-400"
              : "bg-red-500/10 text-red-400"
          }`}
        >
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              status === "ONLINE" ? "bg-green-400" : "bg-red-400"
            }`}
          />
          {status}
        </span>
      </span>
    </div>
  );
}
