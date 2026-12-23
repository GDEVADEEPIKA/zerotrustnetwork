import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertOctagon,
  CheckCircle2,
  Cpu,
  Globe2,
  Lock,
  Network,
  Radio,
  RefreshCw,
  Shield,
  Users,
  Waypoints,
  XOctagon,
} from "lucide-react";
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { StatusBadge } from "../components/StatusBadge";

export const AdminDashboardPage: React.FC = () => {
  const { token, simContext } = useAuth();
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  const loadOverview = async () => {
    if (!token) return;
    setLoading(true);
    try {
      const res = await apiRequest("/api/admin/overview", { token, simContext });
      setData(res);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadOverview();
    const t = setInterval(loadOverview, 15000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);

  const handleRevoke = async (sessionId: string) => {
    if (!token) return;
    await apiRequest(`/api/admin/sessions/${sessionId}/revoke`, {
      method: "POST",
      token,
      simContext,
    });
    loadOverview();
  };

  const handleResolveAlert = async (alertId: number) => {
    if (!token) return;
    await apiRequest(`/api/admin/alerts/${alertId}/resolve`, {
      method: "POST",
      token,
      simContext,
    });
    loadOverview();
  };

  const kpis = data?.kpis || {
    active_sessions: 0,
    average_trust_score: 100,
    unresolved_alerts: 0,
    locked_accounts: 0,
    pending_requests: 0,
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-slate-50 flex items-center gap-2">
            <Shield className="w-6 h-6 text-cyan-400" />
            Admin Security Operations Dashboard
          </h2>
          <p className="text-sm text-slate-400">
            Live session telemetry, trust trends, and continuous anomaly alerts
          </p>
        </div>
        <button
          onClick={loadOverview}
          className="inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {/* SOC Network Modules Quick Launch */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
        {[
          { to: "/network", title: "SOC Network Hub", desc: "Geo-map & live traffic", icon: Globe2, cls: "text-cyan-400" },
          { to: "/network/flows", title: "L3–L7 Flow Inspector", desc: "JA3, TLS & packet table", icon: Radio, cls: "text-emerald-400" },
          { to: "/network/processes", title: "Host Processes", desc: "Real PIDs, ports & NICs", icon: Cpu, cls: "text-indigo-400" },
          { to: "/network/firewall", title: "IP Intel & Firewall", desc: "CIDR math & blocklist", icon: Network, cls: "text-amber-400" },
          { to: "/network/topology", title: "ZTNA Topology", desc: "Live mesh & quarantine", icon: Waypoints, cls: "text-rose-400" },
        ].map((card) => {
          const Icon = card.icon;
          return (
            <Link
              key={card.to}
              to={card.to}
              className="soc-panel soc-panel-hover p-3.5 flex items-start gap-2.5 group"
            >
              <div className={`p-2 rounded-lg bg-slate-950 border border-slate-800 ${card.cls}`}>
                <Icon className="w-4 h-4" />
              </div>
              <div className="min-w-0">
                <p className="text-xs font-semibold text-slate-50 group-hover:text-cyan-300 transition truncate">
                  {card.title}
                </p>
                <p className="text-[11px] text-slate-500 truncate">{card.desc}</p>
              </div>
            </Link>
          );
        })}
      </div>

      {/* KPI Cards */}
      <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Active Sessions</span>
            <Users className="w-4 h-4 text-cyan-400" />
          </div>
          <p className="text-3xl font-bold text-slate-50 mt-2">{kpis.active_sessions}</p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Average Trust Score</span>
            <Activity className="w-4 h-4 text-emerald-400" />
          </div>
          <p className="text-3xl font-bold text-emerald-400 mt-2">
            {kpis.average_trust_score}
          </p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Unresolved Alerts</span>
            <AlertOctagon className="w-4 h-4 text-amber-400" />
          </div>
          <p className="text-3xl font-bold text-amber-400 mt-2">
            {kpis.unresolved_alerts}
          </p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Locked Accounts</span>
            <Lock className="w-4 h-4 text-rose-400" />
          </div>
          <p className="text-3xl font-bold text-rose-400 mt-2">{kpis.locked_accounts}</p>
        </div>
        <Link
          to="/admin/manage"
          className="rounded-xl border border-slate-800 hover:border-amber-500/50 bg-slate-900/70 p-4 transition"
        >
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Pending Requests</span>
            <Users className="w-4 h-4 text-amber-400" />
          </div>
          <p className="text-3xl font-bold text-amber-400 mt-2">{kpis.pending_requests ?? 0}</p>
        </Link>
      </div>

      {/* Trust Trends Chart */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="text-sm font-semibold text-slate-50 mb-4">
          Global Trust Score Evaluations Trend
        </h3>
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={data?.trust_trends || []}>
              <CartesianGrid strokeDasharray="3 3" stroke="#e5e5e5" />
              <XAxis dataKey="time" stroke="#737373" fontSize={11} />
              <YAxis domain={[0, 100]} stroke="#737373" fontSize={11} />
              <Tooltip
                contentStyle={{
                  backgroundColor: "#f5f5f5",
                  borderColor: "#d4d4d4",
                  fontSize: "12px",
                }}
              />
              <Line
                type="monotone"
                dataKey="score"
                stroke="#262626"
                strokeWidth={2}
                dot={{ r: 3 }}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Live Sessions + Alerts */}
      <div className="grid lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/70 p-5 overflow-x-auto">
          <h3 className="text-sm font-semibold text-slate-50 mb-3">
            Live Server-Side Sessions
          </h3>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3">User</th>
                <th className="py-2 pr-3">Context</th>
                <th className="py-2 pr-3">Trust</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(data?.sessions || []).map((s: any) => (
                <tr key={s.id}>
                  <td className="py-3 pr-3">
                    <p className="font-semibold text-slate-50">{s.username}</p>
                    <p className="text-slate-500">{s.role}</p>
                  </td>
                  <td className="py-3 pr-3 font-mono text-slate-300">
                    <div>
                      {s.ip_address} ({s.geo_country})
                    </div>
                    <div className="text-[11px] text-slate-500 truncate max-w-[180px]">
                      {s.device_fingerprint}
                    </div>
                  </td>
                  <td className="py-3 pr-3 font-mono font-bold text-slate-50">
                    {s.trust_score}
                  </td>
                  <td className="py-3 pr-3">
                    <StatusBadge value={s.status} />
                  </td>
                  <td className="py-3 text-right">
                    <button
                      onClick={() => handleRevoke(s.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-500/15 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30"
                    >
                      <XOctagon className="w-3 h-3" /> Revoke
                    </button>
                  </td>
                </tr>
              ))}
              {(!data?.sessions || data.sessions.length === 0) && (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-slate-500">
                    No active sessions.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-50">Security Alerts</h3>
          <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
            {(data?.alerts || []).map((a: any) => (
              <div
                key={a.id}
                className="p-3 rounded-lg bg-slate-950/70 border border-slate-800 text-xs space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <StatusBadge value={a.severity} />
                  <span className="font-mono text-[11px] text-slate-400">
                    {a.event_type}
                  </span>
                </div>
                <p className="text-slate-200">{a.description}</p>
                <div className="flex items-center justify-between text-[11px] text-slate-500">
                  <span>
                    {a.username} • {a.ip_address}
                  </span>
                  <button
                    onClick={() => handleResolveAlert(a.id)}
                    className="inline-flex items-center gap-1 text-emerald-400 hover:text-emerald-300 font-medium"
                  >
                    <CheckCircle2 className="w-3 h-3" /> Resolve
                  </button>
                </div>
              </div>
            ))}
            {(!data?.alerts || data.alerts.length === 0) && (
              <p className="text-xs text-slate-500 text-center py-8">
                No unresolved security alerts.
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
