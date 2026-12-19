import React, { useEffect, useState } from "react";
import {
  Activity,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Waypoints,
} from "lucide-react";
import { ApiError, apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { StatusBadge } from "../components/StatusBadge";

// Coordinates on 920x460 SVG canvas for a clean left-to-right Zero Trust data-flow layout
const POSITIONS: Record<string, [number, number]> = {
  "endpoint-mesh": [95, 225],
  "edge-gw": [265, 225],
  "pep-proxy": [455, 225],
  "pdp-engine": [455, 78],
  "trust-engine": [660, 78],
  "iam-core": [660, 175],
  "app-cluster": [660, 275],
  "k8s-vault": [835, 225],
  "db-primary": [835, 335],
  "siem-collector": [455, 385],
};

export const TopologyPage: React.FC = () => {
  const { token, simContext } = useAuth();
  const [topo, setTopo] = useState<{ nodes: any[]; edges: any[] }>({ nodes: [], edges: [] });
  const [selectedId, setSelectedId] = useState<string>("pep-proxy");
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    if (!token) return;
    setLoading(true);
    try {
      const res = await apiRequest("/api/network/topology", { token, simContext });
      setTopo(res);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);

  const handleToggleIsolate = async (nodeId: string) => {
    if (!token) return;
    setMsg(null);
    try {
      const updated = await apiRequest(`/api/network/topology/${nodeId}/isolate`, {
        method: "POST",
        token,
        simContext,
      });
      setMsg(`Node "${updated.hostname}" is now ${updated.status}.`);
      load();
    } catch (e: any) {
      setMsg(e instanceof ApiError ? e.message : "Action blocked.");
    }
  };

  const selected = topo.nodes.find((n) => n.node_id === selectedId) || topo.nodes[0];

  const statusColor = (st: string) =>
    st === "ISOLATED" ? "#0a0a0a" : st === "DEGRADED" ? "#737373" : "#a3a3a3";

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-slate-50 flex items-center gap-2">
            <Waypoints className="w-6 h-6 text-cyan-400" />
            Zero Trust Micro-Segmentation Topology
          </h2>
          <p className="text-xs text-slate-400">
            Interactive architecture map of mTLS links, PEP/PDP control plane, workloads, and real-time node quarantine
          </p>
        </div>
        <button
          onClick={load}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh Mesh
        </button>
      </div>

      {msg && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-950/30 px-4 py-2 text-xs text-cyan-200 flex justify-between">
          <span>{msg}</span>
          <button onClick={() => setMsg(null)}>×</button>
        </div>
      )}

      <div className="grid xl:grid-cols-4 gap-5 items-start">
        <div className="xl:col-span-3 soc-panel p-4 overflow-x-auto">
          <div className="flex items-center gap-4 text-[11px] text-slate-400 mb-3">
            <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full bg-emerald-400" /> Healthy</span>
            <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full bg-amber-400" /> Degraded</span>
            <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full bg-rose-500" /> Isolated / Blocked</span>
            <span className="text-slate-500 ml-auto font-mono">Click any node to inspect or quarantine</span>
          </div>

          <svg viewBox="0 0 920 460" className="w-full min-w-[740px] h-[440px] rounded-lg border border-slate-800 bg-slate-950/90">
            {/* Security Zone Backdrops */}
            <rect x="20" y="130" width="150" height="190" rx="12" fill="#f5f5f5" fillOpacity="0.6" stroke="#e5e5e5" strokeDasharray="4 4" />
            <text x="32" y="150" fill="#737373" fontSize="10" fontFamily="monospace">TRUSTED ENDPOINTS</text>

            <rect x="190" y="130" width="335" height="190" rx="12" fill="#d4d4d4" fillOpacity="0.18" stroke="#737373" strokeOpacity="0.4" strokeDasharray="4 4" />
            <text x="202" y="150" fill="#404040" fontSize="10" fontFamily="monospace">DMZ / ENFORCEMENT PLANE</text>

            <rect x="375" y="25" width="365" height="100" rx="12" fill="#d4d4d4" fillOpacity="0.25" stroke="#525252" strokeOpacity="0.4" strokeDasharray="4 4" />
            <text x="387" y="42" fill="#525252" fontSize="10" fontFamily="monospace">CONTROL PLANE (PDP & TRUST)</text>

            <rect x="765" y="155" width="135" height="235" rx="12" fill="#e5e5e5" fillOpacity="0.16" stroke="#0a0a0a" strokeOpacity="0.4" strokeDasharray="4 4" />
            <text x="777" y="175" fill="#262626" fontSize="10" fontFamily="monospace">RESTRICTED/DATA</text>

            {/* Edges */}
            {topo.edges.map((e, idx) => {
              const s = POSITIONS[e.source];
              const d = POSITIONS[e.target];
              if (!s || !d) return null;
              const mx = (s[0] + d[0]) / 2;
              const my = (s[1] + d[1]) / 2;
              const col = e.status === "BLOCKED" ? "#0a0a0a" : e.status === "DEGRADED" ? "#737373" : "#404040";
              return (
                <g key={idx}>
                  <line
                    x1={s[0]}
                    y1={s[1]}
                    x2={d[0]}
                    y2={d[1]}
                    stroke={col}
                    strokeWidth={e.status === "BLOCKED" ? 2 : 1.7}
                    strokeOpacity={0.75}
                    strokeDasharray="6 8"
                    className={e.status === "BLOCKED" ? "" : "animate-dash-flow"}
                  />
                  <rect x={mx - 36} y={my - 10} width="72" height="18" rx="4" fill="#ffffff" fillOpacity="0.9" stroke="#e5e5e5" />
                  <text x={mx} y={my + 3} textAnchor="middle" fill={col} fontSize="8.5" fontFamily="monospace">
                    {e.latency_ms}ms
                  </text>
                </g>
              );
            })}

            {/* Nodes */}
            {topo.nodes.map((n) => {
              const pos = POSITIONS[n.node_id] || [100, 100];
              const col = statusColor(n.status);
              const isSel = selected?.node_id === n.node_id;
              return (
                <g
                  key={n.node_id}
                  onClick={() => setSelectedId(n.node_id)}
                  className="cursor-pointer"
                >
                  {isSel && (
                    <rect
                      x={pos[0] - 60}
                      y={pos[1] - 32}
                      width="120"
                      height="64"
                      rx="11"
                      fill="none"
                      stroke="#404040"
                      strokeWidth="2"
                      strokeOpacity="0.8"
                    />
                  )}
                  <rect
                    x={pos[0] - 54}
                    y={pos[1] - 26}
                    width="108"
                    height="52"
                    rx="9"
                    fill="#f5f5f5"
                    stroke={col}
                    strokeWidth="1.6"
                  />
                  <circle cx={pos[0] - 42} cy={pos[1] - 11} r="4" fill={col} />
                  <text x={pos[0] - 33} y={pos[1] - 8} fill="#0a0a0a" fontSize="9.5" fontWeight="bold" fontFamily="monospace">
                    {n.node_type}
                  </text>
                  <text x={pos[0]} y={pos[1] + 6} textAnchor="middle" fill="#404040" fontSize="9" fontFamily="monospace">
                    {n.hostname.slice(0, 16)}
                  </text>
                  <text x={pos[0]} y={pos[1] + 19} textAnchor="middle" fill="#404040" fontSize="8.5" fontFamily="monospace">
                    {n.ip_address}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {/* Node Inspector Sidebar */}
        {selected && (
          <div className="soc-panel p-4 space-y-4 text-xs">
            <div className="border-b border-slate-800 pb-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[10px] font-mono text-cyan-400 uppercase">{selected.node_type}</span>
                <StatusBadge value={selected.status} />
              </div>
              <h3 className="text-base font-bold text-slate-50 font-mono mt-1">{selected.hostname}</h3>
              <p className="text-slate-400 mt-1">{selected.description}</p>
            </div>

            <div className="space-y-1.5 font-mono text-[11px]">
              <div className="flex justify-between"><span className="text-slate-500">IP Address:</span><span className="text-cyan-300">{selected.ip_address}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Subnet:</span><span className="text-slate-200">{selected.subnet}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Zone:</span><StatusBadge value={selected.zone} /></div>
              <div className="flex justify-between"><span className="text-slate-500">Latency:</span><span className="text-emerald-300">{selected.latency_ms} ms</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Active Conns:</span><span className="text-slate-50">{selected.active_conns}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Open Ports:</span><span className="text-amber-300">{(selected.open_ports || []).join(", ")}</span></div>
            </div>

            <div className="space-y-2.5 pt-1">
              <div>
                <div className="flex justify-between text-[11px] font-mono mb-1">
                  <span className="text-slate-400">CPU Utilization</span>
                  <span className="text-slate-50">{selected.cpu_pct}%</span>
                </div>
                <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                  <div className="h-full bg-cyan-500" style={{ width: `${selected.cpu_pct}%` }} />
                </div>
              </div>
              <div>
                <div className="flex justify-between text-[11px] font-mono mb-1">
                  <span className="text-slate-400">Memory Usage</span>
                  <span className="text-slate-50">{selected.mem_pct}%</span>
                </div>
                <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                  <div className="h-full bg-indigo-500" style={{ width: `${selected.mem_pct}%` }} />
                </div>
              </div>
            </div>

            <button
              onClick={() => handleToggleIsolate(selected.node_id)}
              className={`w-full flex items-center justify-center gap-2 py-2.5 rounded-lg font-semibold border transition ${
                selected.status === "ISOLATED"
                  ? "bg-emerald-500/15 hover:bg-emerald-500/25 border-emerald-500/40 text-emerald-300"
                  : "bg-rose-500/15 hover:bg-rose-500/25 border-rose-500/40 text-rose-300"
              }`}
            >
              {selected.status === "ISOLATED" ? (
                <>
                  <ShieldCheck className="w-4 h-4" /> Restore Workload to Mesh
                </>
              ) : (
                <>
                  <ShieldAlert className="w-4 h-4" /> Isolate / Quarantine Node
                </>
              )}
            </button>

            <div className="flex items-center gap-2 text-[10px] text-slate-500 font-mono">
              <Activity className="w-3 h-3 text-emerald-400" />
              Last telemetry heartbeat verified live
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
