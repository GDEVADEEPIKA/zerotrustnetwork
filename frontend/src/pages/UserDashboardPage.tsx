import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, Laptop, RefreshCw, Shield } from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { FactorBreakdown } from "../components/FactorBreakdown";
import { StatusBadge } from "../components/StatusBadge";
import { TrustGauge } from "../components/TrustGauge";
import { ResourceItem, TrustResult } from "../types";

export const UserDashboardPage: React.FC = () => {
  const { token, user, session, trust, simContext } = useAuth();
  const [resources, setResources] = useState<ResourceItem[]>([]);
  const [liveTrust, setLiveTrust] = useState<TrustResult | null>(trust);
  const [history, setHistory] = useState<Array<{ score: number; created_at: string }>>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  const loadDashboard = async () => {
    if (!token) return;
    setLoading(true);
    try {
      const res = await apiRequest<{
        resources: ResourceItem[];
        trust: TrustResult;
        trust_history: Array<{ score: number; created_at: string }>;
        devices: any[];
      }>("/api/resources", { token, simContext });
      setResources(res.resources);
      setLiveTrust(res.trust);
      setHistory(res.trust_history || []);
      setDevices(res.devices || []);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDashboard();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, simContext, trust?.score]);

  const displayedTrust = trust || liveTrust;
  const score = displayedTrust?.score ?? session?.trust_score ?? 100;
  const decision =
    displayedTrust?.decision ??
    (score >= 70 ? "ALLOW" : score >= 40 ? "STEP-UP" : "DENY");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-slate-50">User Security Posture</h2>
          <p className="text-sm text-slate-400">
            Real-time continuous trust evaluation for{" "}
            <span className="text-slate-200 font-medium">{user?.username}</span>
          </p>
        </div>
        <button
          onClick={loadDashboard}
          className="inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          Re-evaluate Trust
        </button>
      </div>

      {/* Top Grid: Gauge + Session Info + Trust History */}
      <div className="grid lg:grid-cols-3 gap-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col items-center justify-center">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
            Live Trust Score
          </h3>
          <TrustGauge score={score} decision={decision} />
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Active Session Context
            </h3>
            {session && <StatusBadge value={session.status} />}
          </div>
          <dl className="grid grid-cols-2 gap-y-2.5 gap-x-3 text-xs">
            <dt className="text-slate-500">Observed IP</dt>
            <dd className="text-slate-200 font-mono">{simContext.ip_address}</dd>
            <dt className="text-slate-500">Geo Location</dt>
            <dd className="text-slate-200">{simContext.geo_country}</dd>
            <dt className="text-slate-500">Device Fingerprint</dt>
            <dd className="text-slate-200 font-mono truncate" title={simContext.device_fingerprint}>
              {simContext.device_fingerprint}
            </dd>
            <dt className="text-slate-500">Allowed Hours</dt>
            <dd className="text-slate-200">
              {String(user?.normal_hours_start ?? 8).padStart(2, "0")}:00 –{" "}
              {String(user?.normal_hours_end ?? 20).padStart(2, "0")}:00
            </dd>
            <dt className="text-slate-500">Registered Devices</dt>
            <dd className="text-slate-200 flex items-center gap-1">
              <Laptop className="w-3.5 h-3.5 text-cyan-400" />
              {devices.filter((d) => d.is_trusted && !d.is_revoked).length} trusted
            </dd>
          </dl>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
            Session Trust Trend
          </h3>
          <div className="flex-1 min-h-[160px]">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={
                  history.length > 0
                    ? history.map((h) => ({
                        time: new Date(h.created_at).toLocaleTimeString(),
                        score: h.score,
                      }))
                    : [{ time: "Now", score }]
                }
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#e5e5e5" />
                <XAxis dataKey="time" stroke="#737373" fontSize={10} />
                <YAxis domain={[0, 100]} stroke="#737373" fontSize={10} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#f5f5f5",
                    borderColor: "#d4d4d4",
                    fontSize: "12px",
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="score"
                  stroke="#262626"
                  fill="#262626"
                  fillOpacity={0.2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Factor Breakdown + Permitted Resources */}
      <div className="grid lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-slate-50 mb-3 flex items-center gap-2">
            <Shield className="w-4 h-4 text-cyan-400" />
            Trust Score Explainability (Factor Breakdown)
          </h3>
          <FactorBreakdown factors={displayedTrust?.factors || []} />
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-slate-50">
                Available Resources ({resources.filter((r) => r.rbac_allowed).length} Permitted by RBAC)
              </h3>
              <Link
                to="/resources"
                className="inline-flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300 font-medium"
              >
                Open Access Console <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
            <div className="space-y-2">
              {resources.map((r) => (
                <div
                  key={r.slug}
                  className="flex items-center justify-between gap-3 p-3 rounded-lg bg-slate-950/60 border border-slate-800"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-100 truncate">
                      {r.name}
                    </p>
                    <p className="text-xs text-slate-500">
                      Min Trust: {r.effective_threshold} • {r.category}
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <StatusBadge value={r.sensitivity_level} />
                    <StatusBadge
                      value={
                        !r.rbac_allowed || !r.policy_allowed
                          ? "DENY"
                          : score >= r.effective_threshold
                          ? "ALLOW"
                          : score >= 40
                          ? "STEP-UP"
                          : "DENY"
                      }
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
