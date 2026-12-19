import React, { useEffect, useState } from "react";
import {
  Cpu,
  HardDrive,
  Network,
  RefreshCw,
  Search,
  Server,
} from "lucide-react";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { StatusBadge } from "../components/StatusBadge";

export const ProcessesNetworkPage: React.FC = () => {
  const { token, simContext } = useAuth();
  const [ifaces, setIfaces] = useState<any>(null);
  const [procData, setProcData] = useState<any>(null);
  const [protocol, setProtocol] = useState("ALL");
  const [stateFilter, setStateFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [riskOnly, setRiskOnly] = useState(false);
  const [loading, setLoading] = useState(true);

  const load = async (forceRefresh = false) => {
    if (!token) return;
    setLoading(true);
    try {
      const qs = new URLSearchParams({
        protocol,
        state: stateFilter,
        search,
        risk_only: String(riskOnly),
        refresh: String(forceRefresh),
      });
      const [iRes, pRes] = await Promise.all([
        apiRequest("/api/network/interfaces", { token, simContext }),
        apiRequest(`/api/network/processes?${qs.toString()}`, { token, simContext }),
      ]);
      setIfaces(iRes);
      setProcData(pRes);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, protocol, stateFilter, riskOnly]);

  const summary = procData?.summary || {};

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-slate-50 flex items-center gap-2">
            <Cpu className="w-6 h-6 text-cyan-400" />
            Live Host Processes, Sockets & Network Interfaces
          </h2>
          <p className="text-xs text-slate-400">
            Real-time OS inspection of active TCP/UDP sockets, listening ports, PIDs, and local IPv4/IPv6 network adapters
          </p>
        </div>
        <button
          onClick={() => load(true)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          Rescan OS Sockets
        </button>
      </div>

      {/* Host System Summary + Interfaces */}
      <div className="grid lg:grid-cols-3 gap-4">
        <div className="soc-panel p-4 space-y-2.5 text-xs">
          <h3 className="text-sm font-semibold text-slate-50 flex items-center gap-2">
            <Server className="w-4 h-4 text-emerald-400" />
            Host Identity
          </h3>
          <div className="space-y-1.5 font-mono text-[11px]">
            <div className="flex justify-between"><span className="text-slate-500">Hostname:</span><span className="text-slate-50">{ifaces?.hostname}</span></div>
            <div className="flex justify-between"><span className="text-slate-500">FQDN:</span><span className="text-slate-300 truncate max-w-[180px]">{ifaces?.fqdn}</span></div>
            <div className="flex justify-between"><span className="text-slate-500">Primary IP:</span><span className="text-cyan-300 font-bold">{ifaces?.primary_ip}</span></div>
            <div className="flex justify-between"><span className="text-slate-500">OS / Arch:</span><span className="text-slate-300">{ifaces?.os} ({ifaces?.architecture})</span></div>
            <div className="flex justify-between"><span className="text-slate-500">Python / PID:</span><span className="text-slate-300">{ifaces?.python_version} (PID {ifaces?.pid})</span></div>
          </div>
        </div>

        <div className="lg:col-span-2 soc-panel p-4">
          <h3 className="text-sm font-semibold text-slate-50 flex items-center gap-2 mb-3">
            <Network className="w-4 h-4 text-cyan-400" />
            Active Network Interfaces (IPv4 / IPv6)
          </h3>
          <div className="grid sm:grid-cols-2 gap-2.5">
            {(ifaces?.interfaces || []).map((nic: any) => (
              <div
                key={nic.address}
                className={`rounded-lg border p-3 text-xs font-mono ${
                  nic.is_primary
                    ? "border-cyan-500/50 bg-cyan-500/5"
                    : "border-slate-800 bg-slate-950/70"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-50 font-semibold truncate">{nic.address}</span>
                  <StatusBadge value={nic.status} />
                </div>
                <div className="flex items-center justify-between mt-1.5 text-[11px] text-slate-400">
                  <span>{nic.version} • {nic.scope}</span>
                  {nic.is_primary && (
                    <span className="text-cyan-400 font-bold text-[10px]">PRIMARY</span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Socket KPIs */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        {[
          { label: "Total Sockets", val: summary.total_sockets ?? 0, color: "text-slate-50" },
          { label: "Listening Ports", val: summary.listening ?? 0, color: "text-cyan-400" },
          { label: "Established", val: summary.established ?? 0, color: "text-emerald-400" },
          { label: "Active PIDs", val: summary.unique_processes ?? 0, color: "text-indigo-400" },
          { label: "Exposed High-Risk", val: summary.exposed_high_risk ?? 0, color: "text-rose-400" },
        ].map((s) => (
          <div key={s.label} className="soc-panel p-3 text-center">
            <p className="text-[11px] text-slate-400">{s.label}</p>
            <p className={`text-2xl font-bold font-mono mt-1 ${s.color}`}>{s.val}</p>
          </div>
        ))}
      </div>

      {/* Filter Bar */}
      <div className="soc-panel p-3.5 flex flex-wrap items-center gap-3 text-xs">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && load(false)}
            placeholder="Search process (python, node, chrome), PID, port, IP... (Enter)"
            className="w-full pl-8 pr-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono focus:outline-none focus:border-cyan-500"
          />
        </div>
        <select value={protocol} onChange={(e) => setProtocol(e.target.value)} className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200 font-mono">
          <option value="ALL">Proto: ALL</option>
          <option value="TCP">TCP</option>
          <option value="UDP">UDP</option>
        </select>
        <select value={stateFilter} onChange={(e) => setStateFilter(e.target.value)} className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200 font-mono">
          {["ALL", "LISTENING", "ESTABLISHED", "TIME_WAIT", "CLOSE_WAIT", "STATELESS"].map((s) => (
            <option key={s} value={s}>{s === "ALL" ? "State: ALL" : s}</option>
          ))}
        </select>
        <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
          <input type="checkbox" checked={riskOnly} onChange={(e) => setRiskOnly(e.target.checked)} className="rounded bg-slate-950 border-slate-700 text-rose-500" />
          High-Risk Only
        </label>
        <span className="font-mono text-slate-400">{procData?.count ?? 0} sockets</span>
      </div>

      {/* Live Socket Table */}
      <div className="soc-panel overflow-x-auto">
        <table className="w-full text-left text-[11px] font-mono">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400 bg-slate-950/60">
              <th className="py-2.5 px-3">Process</th>
              <th className="py-2.5 px-3">PID</th>
              <th className="py-2.5 px-3">Proto</th>
              <th className="py-2.5 px-3">Local Address</th>
              <th className="py-2.5 px-3">Remote Address</th>
              <th className="py-2.5 px-3">Service</th>
              <th className="py-2.5 px-3">State</th>
              <th className="py-2.5 px-3">Exposure</th>
              <th className="py-2.5 px-3">Risk</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {(procData?.sockets || []).map((row: any, i: number) => (
              <tr key={`${row.pid}-${row.local_port}-${i}`} className="hover:bg-slate-800/40">
                <td className="py-2 px-3 text-slate-50 font-semibold flex items-center gap-1.5">
                  <HardDrive className="w-3 h-3 text-cyan-400 shrink-0" />
                  {row.process_name}
                </td>
                <td className="py-2 px-3 text-slate-400">{row.pid}</td>
                <td className="py-2 px-3 text-cyan-300">{row.protocol}</td>
                <td className="py-2 px-3 text-slate-200 whitespace-nowrap">
                  {row.local_ip}:<span className="text-amber-300">{row.local_port}</span>
                </td>
                <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                  {row.remote_ip}:{row.remote_port}
                </td>
                <td className="py-2 px-3 text-slate-300">{row.service}</td>
                <td className="py-2 px-3"><StatusBadge value={row.state} /></td>
                <td className="py-2 px-3"><StatusBadge value={row.exposure} /></td>
                <td className="py-2 px-3"><StatusBadge value={row.risk} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
