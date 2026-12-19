import React, { useEffect, useState } from "react";
import {
  Ban,
  Download,
  Eye,
  Radio,
  RefreshCw,
  Search,
  X,
} from "lucide-react";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { StatusBadge } from "../components/StatusBadge";

function formatBytes(b: number): string {
  if (b >= 1_048_576) return `${(b / 1_048_576).toFixed(2)} MB`;
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${b} B`;
}

export const TrafficFlowsPage: React.FC = () => {
  const { token, simContext } = useAuth();
  const [flows, setFlows] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [protocol, setProtocol] = useState("ALL");
  const [action, setAction] = useState("ALL");
  const [risk, setRisk] = useState("ALL");
  const [selected, setSelected] = useState<any>(null);
  const [toast, setToast] = useState<string | null>(null);

  const loadFlows = async () => {
    if (!token) return;
    setLoading(true);
    try {
      const qs = new URLSearchParams({
        protocol,
        action,
        risk_level: risk,
        search,
        limit: "120",
      });
      const res = await apiRequest(`/api/network/flows?${qs.toString()}`, {
        token,
        simContext,
      });
      setFlows(res.flows || []);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadFlows();
    const id = setInterval(loadFlows, 8000);
    return () => clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, protocol, action, risk]);

  const handleBlockIp = async (ip: string) => {
    if (!token) return;
    try {
      await apiRequest("/api/network/threats", {
        method: "POST",
        token,
        simContext,
        body: {
          ip_address: ip,
          classification: "SCANNER",
          risk_score: 90,
          is_blocked: true,
          notes: "Blocked directly from L3-L7 Flow Inspector",
        },
      });
      setToast(`IP ${ip} added to Threat Watchlist and BLOCKED.`);
    } catch (e: any) {
      setToast(e?.message || `Could not block ${ip} (may already exist).`);
    }
  };

  const handleExportCsv = async () => {
    if (!token) return;
    const res = await fetch("/api/network/export-flows", {
      headers: { Authorization: `Bearer ${token}` },
    });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "ztna_network_flows.csv";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-slate-50 flex items-center gap-2">
            <Radio className="w-6 h-6 text-cyan-400" />
            Live Traffic & L3–L7 Flow Inspector
          </h2>
          <p className="text-xs text-slate-400">
            Real-time packet flows, TLS versions, JA3 fingerprints, process attribution & enforcement actions
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
          >
            <Download className="w-3.5 h-3.5" /> Export CSV
          </button>
          <button
            onClick={loadFlows}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {toast && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/30 px-4 py-2 text-xs text-emerald-200 flex justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast(null)}>×</button>
        </div>
      )}

      {/* Filter Toolbar */}
      <div className="soc-panel p-3.5 flex flex-wrap items-center gap-3 text-xs">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && loadFlows()}
            placeholder="Filter by IP, process, rule, JA3, user... (Enter)"
            className="w-full pl-8 pr-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono text-xs focus:outline-none focus:border-cyan-500"
          />
        </div>
        <select value={protocol} onChange={(e) => setProtocol(e.target.value)} className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200 font-mono">
          {["ALL", "HTTPS", "TCP", "UDP", "DNS", "SSH", "RDP", "MYSQL", "K8S-API", "gRPC"].map((p) => (
            <option key={p} value={p}>{p === "ALL" ? "Proto: ALL" : p}</option>
          ))}
        </select>
        <select value={action} onChange={(e) => setAction(e.target.value)} className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200 font-mono">
          {["ALL", "ALLOW", "INSPECT", "BLOCK", "DROP"].map((a) => (
            <option key={a} value={a}>{a === "ALL" ? "Action: ALL" : a}</option>
          ))}
        </select>
        <select value={risk} onChange={(e) => setRisk(e.target.value)} className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-200 font-mono">
          {["ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL"].map((r) => (
            <option key={r} value={r}>{r === "ALL" ? "Risk: ALL" : r}</option>
          ))}
        </select>
        <span className="font-mono text-slate-400">{flows.length} flows</span>
      </div>

      {/* Table + Drawer */}
      <div className="grid xl:grid-cols-4 gap-5 items-start">
        <div className={`${selected ? "xl:col-span-3" : "xl:col-span-4"} soc-panel overflow-x-auto`}>
          <table className="w-full text-left text-[11px] font-mono">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 bg-slate-950/60">
                <th className="py-2.5 px-3">Time</th>
                <th className="py-2.5 px-3">Source → Destination</th>
                <th className="py-2.5 px-3">Proto / TLS</th>
                <th className="py-2.5 px-3">Process (PID)</th>
                <th className="py-2.5 px-3">Volume</th>
                <th className="py-2.5 px-3">Zone</th>
                <th className="py-2.5 px-3">Risk</th>
                <th className="py-2.5 px-3">Action</th>
                <th className="py-2.5 px-3 text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {flows.map((f) => (
                <tr
                  key={f.id}
                  onClick={() => setSelected(f)}
                  className={`hover:bg-slate-800/40 cursor-pointer transition ${
                    selected?.id === f.id ? "bg-cyan-500/10" : ""
                  }`}
                >
                  <td className="py-2 px-3 text-slate-500 whitespace-nowrap">
                    {f.timestamp.slice(11, 19)}
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <span className="text-cyan-300">{f.src_ip}</span>
                    <span className="text-slate-600">:{f.src_port}</span>
                    <span className="text-slate-500 mx-1.5">→</span>
                    <span className="text-slate-200">{f.dst_ip}</span>
                    <span className="text-amber-300">:{f.dst_port}</span>
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <span className="text-slate-50">{f.protocol}</span>
                    <span className="text-slate-500 ml-1.5 text-[10px]">{f.tls_version}</span>
                  </td>
                  <td className="py-2 px-3 text-slate-300 whitespace-nowrap">
                    {f.process_name} <span className="text-slate-500">({f.pid})</span>
                  </td>
                  <td className="py-2 px-3 text-slate-300 whitespace-nowrap">
                    {formatBytes(f.bytes_total)}
                  </td>
                  <td className="py-2 px-3"><StatusBadge value={f.zone} /></td>
                  <td className="py-2 px-3"><StatusBadge value={f.risk_level} /></td>
                  <td className="py-2 px-3"><StatusBadge value={f.action} /></td>
                  <td className="py-2 px-3 text-right">
                    <button className="p-1 rounded hover:bg-slate-700 text-cyan-400">
                      <Eye className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
              {flows.length === 0 && (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-slate-500">
                    No matching network flows found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Packet Inspector Panel */}
        {selected && (
          <div className="soc-panel p-4 space-y-3 text-xs sticky top-16">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <span className="font-semibold text-slate-50">Flow #{selected.id} Inspector</span>
              <button onClick={() => setSelected(null)} className="text-slate-400 hover:text-slate-50">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <StatusBadge value={selected.action} />
              <StatusBadge value={selected.risk_level} />
              <StatusBadge value={selected.zone} />
            </div>
            <div className="space-y-1.5 font-mono text-[11px]">
              <div className="flex justify-between"><span className="text-slate-500">Source:</span><span className="text-cyan-300">{selected.src_ip}:{selected.src_port}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Dest:</span><span className="text-slate-50">{selected.dst_ip}:{selected.dst_port}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Country:</span><span className="text-slate-200">{selected.country}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Protocol:</span><span className="text-slate-200">{selected.protocol} ({selected.tls_version})</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Process:</span><span className="text-slate-200">{selected.process_name} (PID {selected.pid})</span></div>
              <div className="flex justify-between"><span className="text-slate-500">User:</span><span className="text-slate-200">{selected.username}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Bytes Tx/Rx:</span><span className="text-slate-200">{formatBytes(selected.bytes_sent)} / {formatBytes(selected.bytes_recv)}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Packets:</span><span className="text-slate-200">{selected.packets}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Latency:</span><span className="text-emerald-300">{selected.latency_ms} ms</span></div>
              <div className="flex justify-between"><span className="text-slate-500">JA3 Hash:</span><span className="text-amber-300">{selected.ja3_fingerprint}</span></div>
            </div>
            <div className="rounded bg-slate-950 border border-slate-800 p-2.5 text-[11px] space-y-1">
              <p className="text-slate-500">Rule Matched</p>
              <p className="font-mono text-cyan-300 break-all">{selected.rule_matched}</p>
              <p className="text-slate-400 pt-1">{selected.notes}</p>
            </div>
            {selected.src_ip !== "127.0.0.1" && (
              <button
                onClick={() => handleBlockIp(selected.src_ip)}
                className="w-full flex items-center justify-center gap-1.5 py-2 rounded-lg bg-rose-500/15 hover:bg-rose-500/30 border border-rose-500/40 text-rose-300 font-medium transition"
              >
                <Ban className="w-3.5 h-3.5" /> Block Source IP ({selected.src_ip})
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
