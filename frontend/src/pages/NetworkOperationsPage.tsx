import React, { useEffect, useState } from "react";
import {
  Activity,
  Cpu,
  Flame,
  Globe2,
  Lock,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { StatusBadge } from "../components/StatusBadge";

const PROTO_COLORS = ["#262626", "#a3a3a3", "#525252", "#737373", "#0a0a0a", "#525252", "#525252"];

function projectLonLat(lon: number, lat: number, w = 860, h = 380): [number, number] {
  const x = ((lon + 180) / 360) * w;
  const y = ((90 - lat) / 180) * h;
  return [x, y];
}

// Simplified stylized continent polygons for a crisp cyber-SOC world map background
const CONTINENT_PATHS = [
  // North America
  "M 70,70 L 210,55 L 255,105 L 235,145 L 185,175 L 170,210 L 140,190 L 105,155 L 72,115 Z",
  // Greenland
  "M 265,30 L 325,25 L 340,65 L 290,78 Z",
  // South America
  "M 185,220 L 245,230 L 275,275 L 255,345 L 215,365 L 195,305 Z",
  // Europe
  "M 385,68 L 460,60 L 495,95 L 485,130 L 430,138 L 385,120 Z",
  // Africa
  "M 390,150 L 470,150 L 515,205 L 495,295 L 445,325 L 415,270 L 380,205 Z",
  // Asia
  "M 495,62 L 690,58 L 760,115 L 735,170 L 665,200 L 605,215 L 555,180 L 495,145 Z",
  // India peninsula highlight
  "M 595,165 L 632,168 L 620,222 L 600,200 Z",
  // Australia
  "M 675,260 L 765,258 L 780,315 L 710,328 L 668,298 Z",
];

export const NetworkOperationsPage: React.FC = () => {
  const { token, simContext } = useAuth();
  const [telemetry, setTelemetry] = useState<any>(null);
  const [geo, setGeo] = useState<any>(null);
  const [hovered, setHovered] = useState<any>(null);
  const [refreshMs, setRefreshMs] = useState<number>(5000);
  const [loading, setLoading] = useState(true);
  const [simulating, setSimulating] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);

  const loadAll = async () => {
    if (!token) return;
    setLoading(true);
    try {
      const [tRes, gRes] = await Promise.all([
        apiRequest("/api/network/telemetry", { token, simContext }),
        apiRequest("/api/network/geo-map", { token, simContext }),
      ]);
      setTelemetry(tRes);
      setGeo(gRes);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
    if (refreshMs === 0) return;
    const id = setInterval(loadAll, refreshMs);
    return () => clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, refreshMs]);

  const triggerBurst = async (mode: string, label: string) => {
    if (!token) return;
    setSimulating(mode);
    setBanner(null);
    try {
      const res = await apiRequest("/api/network/flows/simulate", {
        method: "POST",
        token,
        simContext,
        body: { mode, count: mode === "ddos_spike" ? 18 : 12 },
      });
      setBanner(`Injected ${res.created} live "${label}" flow events — telemetry & threat radar updated.`);
      await loadAll();
    } finally {
      setSimulating(null);
    }
  };

  const kpis = telemetry?.kpis || {};
  const hq = geo?.hq || { lat: 12.9716, lon: 77.5946, label: "HQ Core" };
  const [hqX, hqY] = projectLonLat(hq.lon, hq.lat);

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-slate-50 flex items-center gap-2.5">
            <Globe2 className="w-6 h-6 text-cyan-400" />
            SOC Network Operations Hub
            <span className="inline-flex items-center gap-1.5 text-[11px] font-mono px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/35">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-ping" />
              LIVE
            </span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 font-mono">
            Node: <span className="text-cyan-300">{telemetry?.host?.hostname || "scanning..."}</span>{" "}
            • Primary IP: <span className="text-cyan-300">{telemetry?.host?.primary_ip || "—"}</span>{" "}
            • {telemetry?.host?.os || ""}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <select
            value={refreshMs}
            onChange={(e) => setRefreshMs(Number(e.target.value))}
            className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono"
          >
            <option value={3000}>Poll: 3s</option>
            <option value={5000}>Poll: 5s</option>
            <option value={15000}>Poll: 15s</option>
            <option value={0}>Poll: Paused</option>
          </select>
          <button
            onClick={loadAll}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Sync
          </button>
        </div>
      </div>

      {/* Live Burst Controls */}
      <div className="soc-panel p-3.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs text-slate-300">
          <Zap className="w-4 h-4 text-amber-400" />
          <span className="font-semibold">Live Network Traffic Generator:</span>
          <span className="text-slate-500 hidden sm:inline">Emit real L3–L7 flows & trigger SOC telemetry</span>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {[
            { mode: "normal", label: "Normal Mesh", cls: "hover:border-emerald-500/50 text-emerald-300" },
            { mode: "port_scan", label: "SYN Port Scan", cls: "hover:border-amber-500/50 text-amber-300" },
            { mode: "c2_beacon", label: "C2 Beacon", cls: "hover:border-rose-500/50 text-rose-300" },
            { mode: "ddos_spike", label: "DDoS Spike", cls: "hover:border-rose-500/50 text-rose-300" },
            { mode: "data_exfil", label: "Tor Exfiltration", cls: "hover:border-purple-500/50 text-purple-300" },
          ].map((btn) => (
            <button
              key={btn.mode}
              disabled={simulating !== null}
              onClick={() => triggerBurst(btn.mode, btn.label)}
              className={`px-2.5 py-1 rounded-md text-xs font-medium bg-slate-950 border border-slate-800 ${btn.cls} transition disabled:opacity-50`}
            >
              {simulating === btn.mode ? "Emitting..." : btn.label}
            </button>
          ))}
        </div>
      </div>

      {banner && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-950/30 px-4 py-2 text-xs text-cyan-200 flex items-center justify-between">
          <span>{banner}</span>
          <button onClick={() => setBanner(null)} className="text-cyan-400 hover:text-slate-50">×</button>
        </div>
      )}

      {/* 6 High-Density KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
        {[
          { label: "Active Flows", value: kpis.total_flows ?? 0, sub: `${kpis.total_packets?.toLocaleString() ?? 0} pkts`, icon: Radio, color: "text-cyan-400" },
          { label: "Blocked Threats", value: kpis.blocked_flows ?? 0, sub: `${kpis.high_risk_flows ?? 0} high/crit`, icon: ShieldAlert, color: "text-rose-400" },
          { label: "Throughput", value: `${kpis.throughput_mbps ?? 0}`, sub: "Mbps (window)", icon: Activity, color: "text-emerald-400" },
          { label: "Avg Latency", value: `${kpis.avg_latency_ms ?? 0}ms`, sub: "PEP → Service", icon: Flame, color: "text-amber-400" },
          { label: "Host Processes", value: kpis.active_processes ?? 0, sub: `${kpis.listening_sockets ?? 0} listening`, icon: Cpu, color: "text-indigo-400" },
          { label: "TLS 1.3 Ratio", value: `${kpis.tls13_coverage_pct ?? 100}%`, sub: `${kpis.blocked_ips ?? 0} IPs banned`, icon: Lock, color: "text-emerald-300" },
        ].map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div key={kpi.label} className="soc-panel soc-panel-hover p-3.5">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>{kpi.label}</span>
                <Icon className={`w-3.5 h-3.5 ${kpi.color}`} />
              </div>
              <p className={`text-2xl font-bold font-mono mt-1.5 ${kpi.color}`}>{kpi.value}</p>
              <p className="text-[10px] text-slate-500 font-mono mt-0.5">{kpi.sub}</p>
            </div>
          );
        })}
      </div>

      {/* Global Geo Threat Map */}
      <div className="soc-panel p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-50">
              Global IP Threat & Active Session Geo-Map
            </h3>
            <p className="text-[11px] text-slate-400">
              Live vector arcs terminating at {hq.label} • Hover any node for ASN, IP & risk score
            </p>
          </div>
          <div className="flex items-center gap-3 text-[11px] text-slate-400">
            <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-rose-500" /> Blocked IP</span>
            <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-amber-400" /> Suspicious</span>
            <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-cyan-400" /> Live Session</span>
            <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-emerald-400" /> Trusted/HQ</span>
          </div>
        </div>

        <div className="relative rounded-lg border border-slate-800 bg-slate-950/90 overflow-hidden">
          <svg viewBox="0 0 860 380" className="w-full h-[300px] sm:h-[340px] block">
            {/* Subtle lat/lon grid */}
            {[60, 120, 180, 240, 300].map((y) => (
              <line key={`h-${y}`} x1="0" y1={y} x2="860" y2={y} stroke="#e5e5e5" strokeWidth="0.6" strokeDasharray="3 5" />
            ))}
            {[120, 240, 360, 480, 600, 720].map((x) => (
              <line key={`v-${x}`} x1={x} y1="0" x2={x} y2="380" stroke="#e5e5e5" strokeWidth="0.6" strokeDasharray="3 5" />
            ))}

            {/* Continents */}
            {CONTINENT_PATHS.map((d, idx) => (
              <path
                key={idx}
                d={d}
                fill="#f5f5f5"
                stroke="#d4d4d4"
                strokeWidth="1"
              />
            ))}

            {/* Animated Arcs to HQ */}
            {(geo?.points || []).map((pt: any) => {
              const [px, py] = projectLonLat(pt.lon, pt.lat);
              if (Math.abs(px - hqX) < 3 && Math.abs(py - hqY) < 3) return null;
              const mx = (px + hqX) / 2;
              const my = Math.min(py, hqY) - Math.max(25, Math.abs(px - hqX) * 0.16);
              const color =
                pt.kind === "BLOCKED"
                  ? "#0a0a0a"
                  : pt.kind === "THREAT"
                  ? "#737373"
                  : pt.kind === "SESSION"
                  ? "#404040"
                  : "#a3a3a3";
              return (
                <path
                  key={`arc-${pt.id}`}
                  d={`M ${px} ${py} Q ${mx} ${my} ${hqX} ${hqY}`}
                  fill="none"
                  stroke={color}
                  strokeWidth={pt.kind === "BLOCKED" ? 1.8 : 1.3}
                  strokeOpacity={0.7}
                  strokeDasharray="6 8"
                  className={pt.kind === "BLOCKED" ? "animate-dash-flow" : "animate-dash-flow-slow"}
                />
              );
            })}

            {/* HQ Core Marker */}
            <circle cx={hqX} cy={hqY} r="14" fill="#a3a3a3" fillOpacity="0.12" stroke="#a3a3a3" strokeWidth="1" />
            <circle cx={hqX} cy={hqY} r="5.5" fill="#a3a3a3" />
            <text x={hqX + 10} y={hqY + 4} fill="#a3a3a3" fontSize="10" fontFamily="monospace">
              HQ-BLR
            </text>

            {/* Nodes */}
            {(geo?.points || []).map((pt: any) => {
              const [px, py] = projectLonLat(pt.lon, pt.lat);
              const color =
                pt.kind === "BLOCKED"
                  ? "#0a0a0a"
                  : pt.kind === "THREAT"
                  ? "#737373"
                  : pt.kind === "SESSION"
                  ? "#404040"
                  : "#a3a3a3";
              return (
                <g
                  key={pt.id}
                  onMouseEnter={() => setHovered(pt)}
                  onMouseLeave={() => setHovered(null)}
                  className="cursor-pointer"
                >
                  <circle cx={px} cy={py} r="9" fill={color} fillOpacity="0.18" />
                  <circle cx={px} cy={py} r="4" fill={color} stroke="#ffffff" strokeWidth="1" />
                </g>
              );
            })}
          </svg>

          {hovered && (
            <div className="absolute bottom-3 left-3 rounded-lg border border-slate-700 bg-slate-900/95 px-3 py-2 text-xs shadow-xl max-w-xs">
              <div className="flex items-center justify-between gap-3">
                <span className="font-mono font-bold text-slate-50">{hovered.ip}</span>
                <StatusBadge value={hovered.classification} />
              </div>
              <p className="text-slate-300 mt-1">{hovered.label}</p>
              <p className="text-[11px] text-slate-400 font-mono">
                {hovered.asn} • {hovered.org}
              </p>
              <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                Risk: <span className="text-slate-50 font-semibold">{hovered.risk_score}/100</span> • Hits: {hovered.hits}
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 soc-panel p-4">
          <h3 className="text-sm font-semibold text-slate-50 mb-3">
            Throughput (Mbps) & Threat Drops
          </h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={telemetry?.timeseries || []}>
                <defs>
                  <linearGradient id="mbpsGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#262626" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#262626" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="blkGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#0a0a0a" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#0a0a0a" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#e5e5e5" />
                <XAxis dataKey="time" stroke="#737373" fontSize={10} />
                <YAxis stroke="#737373" fontSize={10} />
                <Tooltip contentStyle={{ backgroundColor: "#f5f5f5", borderColor: "#d4d4d4", fontSize: "11px" }} />
                <Area type="monotone" dataKey="mbps" name="Mbps" stroke="#262626" fill="url(#mbpsGrad)" strokeWidth={2} />
                <Area type="monotone" dataKey="blocked" name="Blocked Flows" stroke="#0a0a0a" fill="url(#blkGrad)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel p-4">
          <h3 className="text-sm font-semibold text-slate-50 mb-3">Protocol Distribution</h3>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={telemetry?.protocols || []}
                  dataKey="count"
                  nameKey="name"
                  innerRadius={45}
                  outerRadius={70}
                  paddingAngle={3}
                >
                  {(telemetry?.protocols || []).map((_: any, i: number) => (
                    <Cell key={i} fill={PROTO_COLORS[i % PROTO_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: "#f5f5f5", borderColor: "#d4d4d4", fontSize: "11px" }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-1.5 mt-2 text-[11px] font-mono">
            {(telemetry?.protocols || []).map((p: any, i: number) => (
              <div key={p.name} className="flex items-center justify-between bg-slate-950/70 rounded px-2 py-1 border border-slate-800/80">
                <span className="flex items-center gap-1.5 text-slate-300">
                  <span className="w-2 h-2 rounded-full" style={{ backgroundColor: PROTO_COLORS[i % PROTO_COLORS.length] }} />
                  {p.name}
                </span>
                <span className="text-slate-50">{p.count}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Bottom Row: Top Talkers + Top Ports + High-Risk Events */}
      <div className="grid lg:grid-cols-3 gap-5">
        <div className="soc-panel p-4">
          <h3 className="text-sm font-semibold text-slate-50 mb-3">Top Talker Source IPs (MB)</h3>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={telemetry?.top_talkers || []} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#e5e5e5" />
                <XAxis type="number" stroke="#737373" fontSize={10} />
                <YAxis type="category" dataKey="ip" width={108} stroke="#737373" fontSize={10} />
                <Tooltip contentStyle={{ backgroundColor: "#f5f5f5", borderColor: "#d4d4d4", fontSize: "11px" }} />
                <Bar dataKey="mb" fill="#262626" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel p-4">
          <h3 className="text-sm font-semibold text-slate-50 mb-3">Top Targeted Ports</h3>
          <div className="space-y-2">
            {(telemetry?.top_ports || []).map((tp: any) => {
              const maxHits = telemetry?.top_ports?.[0]?.hits || 1;
              const pct = Math.max(8, Math.round((tp.hits / maxHits) * 100));
              return (
                <div key={tp.port} className="space-y-1">
                  <div className="flex justify-between text-xs font-mono">
                    <span className="text-cyan-300">{tp.port}</span>
                    <span className="text-slate-400">{tp.hits} flows</span>
                  </div>
                  <div className="h-1.5 rounded-full bg-slate-800 overflow-hidden">
                    <div className="h-full bg-gradient-to-r from-cyan-500 to-emerald-400" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="soc-panel p-4">
          <h3 className="text-sm font-semibold text-slate-50 mb-3 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-rose-400" />
            Recent High-Risk Interceptions
          </h3>
          <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
            {(telemetry?.recent_alerts || []).map((a: any) => (
              <div key={a.id} className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-[11px] space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-slate-50">{a.src_ip} → :{a.dst_port}</span>
                  <StatusBadge value={a.risk_level} />
                </div>
                <p className="text-slate-400 truncate">{a.notes || a.rule_matched}</p>
                <p className="text-[10px] font-mono text-slate-500">
                  {a.protocol} • {a.process_name} • {a.action}
                </p>
              </div>
            ))}
            {(!telemetry?.recent_alerts || telemetry.recent_alerts.length === 0) && (
              <p className="text-xs text-slate-500 py-6 text-center">No high-risk flows detected.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
