import React, { useEffect, useState } from "react";
import { Link, NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  Bell,
  CheckCircle2,
  Cpu,
  FileSearch,
  FolderLock,
  Globe2,
  LayoutDashboard,
  LogOut,
  Network,
  Radio,
  Shield,
  ShieldCheck,
  Sliders,
  Swords,
  Users,
  Waypoints,
} from "lucide-react";
import { apiRequest } from "../api/client";
import { defaultFingerprintForUser, useAuth } from "../context/AuthContext";
import { StatusBadge } from "./StatusBadge";
import { StepUpModal } from "./StepUpModal";

export const ConsoleLayout: React.FC = () => {
  const {
    token,
    user,
    session,
    trust,
    simContext,
    setSimContext,
    logout,
    refreshHeartbeat,
    lastHeartbeatAt,
  } = useAuth();
  const [showSimBar, setShowSimBar] = useState(false);
  const [showAlerts, setShowAlerts] = useState(false);
  const [notif, setNotif] = useState<{
    unread_count: number;
    suspicious_count: number;
    pending_users_count: number;
    alerts: any[];
    pending_users: any[];
  }>({
    unread_count: 0,
    suspicious_count: 0,
    pending_users_count: 0,
    alerts: [],
    pending_users: [],
  });

  const isAdmin = user?.role === "admin";
  const score = trust?.score ?? session?.trust_score ?? 100;
  const decision = trust?.decision ?? (score >= 70 ? "ALLOW" : score >= 40 ? "STEP-UP" : "DENY");

  const loadNotifications = async () => {
    if (!token || !isAdmin) return;
    try {
      const res = await apiRequest("/api/admin/notifications", { token, simContext });
      setNotif(res);
    } catch {
      // ignore background poll failures
    }
  };

  useEffect(() => {
    if (!isAdmin || !token) return;
    loadNotifications();
    const t = setInterval(loadNotifications, 8000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAdmin, token]);

  const handleResolveAlert = async (alertId: number) => {
    if (!token) return;
    await apiRequest(`/api/admin/alerts/${alertId}/resolve`, {
      method: "POST",
      token,
      simContext,
    });
    loadNotifications();
  };

  const navLinkClass = ({ isActive }: { isActive: boolean }) =>
    `flex items-center gap-2.5 px-3 py-2 rounded-lg text-[13px] font-medium transition ${
      isActive
        ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/35 shadow-sm shadow-cyan-500/10"
        : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent"
    }`;

  return (
    <div className="min-h-screen flex bg-slate-950 text-slate-100 cyber-grid">
      {/* Sidebar */}
      <aside className="w-64 shrink-0 border-r border-slate-800/90 bg-slate-950/90 backdrop-blur hidden md:flex flex-col justify-between sticky top-0 h-screen">
        <div className="overflow-y-auto">
          <div className="p-4 border-b border-slate-800/90 flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-gradient-to-br from-cyan-500/20 to-emerald-500/15 text-cyan-400 border border-cyan-500/30">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-sm font-bold tracking-wider text-slate-50 flex items-center gap-1.5">
                OPENQUEST <span className="text-[10px] font-mono text-cyan-400 bg-cyan-500/10 border border-cyan-500/30 px-1.5 rounded">SOC</span>
              </h1>
              <p className="text-[10px] text-slate-400 tracking-wide">Enterprise Zero Trust Engine</p>
            </div>
          </div>

          <nav className="p-3 space-y-1">
            <p className="px-3 pt-2 pb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
              Workspace
            </p>
            <NavLink to="/dashboard" className={navLinkClass}>
              <LayoutDashboard className="w-4 h-4" />
              User Dashboard
            </NavLink>
            <NavLink to="/resources" className={navLinkClass}>
              <FolderLock className="w-4 h-4" />
              Resource Access
            </NavLink>

            {isAdmin && (
              <>
                <p className="px-3 pt-4 pb-1 text-[10px] font-semibold uppercase tracking-widest text-cyan-500/80">
                  Network & SOC Ops
                </p>
                <NavLink to="/network" end className={navLinkClass}>
                  <Globe2 className="w-4 h-4" />
                  SOC Network Hub
                </NavLink>
                <NavLink to="/network/flows" className={navLinkClass}>
                  <Radio className="w-4 h-4" />
                  Live Traffic & Flows
                </NavLink>
                <NavLink to="/network/processes" className={navLinkClass}>
                  <Cpu className="w-4 h-4" />
                  Host Processes & NICs
                </NavLink>
                <NavLink to="/network/firewall" className={navLinkClass}>
                  <Network className="w-4 h-4" />
                  IP Intel & Firewall
                </NavLink>
                <NavLink to="/network/topology" className={navLinkClass}>
                  <Waypoints className="w-4 h-4" />
                  Zero Trust Topology
                </NavLink>

                <p className="px-3 pt-4 pb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                  Governance & Testing
                </p>
                <NavLink to="/admin" end className={navLinkClass}>
                  <Shield className="w-4 h-4" />
                  Admin Dashboard
                </NavLink>
                <NavLink to="/admin/manage" className={navLinkClass}>
                  <Users className="w-4 h-4" />
                  Manage ZTNA
                </NavLink>
                <NavLink to="/admin/audit" className={navLinkClass}>
                  <FileSearch className="w-4 h-4" />
                  Audit Logs
                </NavLink>
                <NavLink to="/simulation" className={navLinkClass}>
                  <Swords className="w-4 h-4" />
                  Attack Simulation
                </NavLink>
              </>
            )}
          </nav>
        </div>

        <div className="p-4 border-t border-slate-800/90 space-y-3 bg-slate-950/80">
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5 text-xs space-y-1">
            <div className="flex items-center justify-between">
              <p className="text-slate-200 font-semibold">{user?.username}</p>
              <span className="inline-flex items-center gap-1 text-[10px] text-emerald-400">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                mTLS
              </span>
            </div>
            <p className="uppercase tracking-wider text-[10px] text-cyan-400 font-mono">
              ROLE: {user?.role}
            </p>
            <p className="text-[10px] text-slate-500 font-mono truncate">
              IP: {simContext.ip_address} ({simContext.geo_country})
            </p>
          </div>
          <button
            onClick={logout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-medium bg-slate-900 hover:bg-rose-950/60 hover:text-rose-300 border border-slate-800 hover:border-rose-500/40 transition"
          >
            <LogOut className="w-3.5 h-3.5" />
            Revoke & Logout
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Telemetry Bar */}
        <header className="sticky top-0 z-20 border-b border-slate-800/90 bg-slate-950/85 backdrop-blur-md px-4 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 flex-wrap">
            <div className="flex items-center gap-2 text-xs bg-slate-900/90 border border-slate-800 rounded-full px-3 py-1">
              <Activity className="w-3.5 h-3.5 text-emerald-400 animate-pulse" />
              <span className="text-slate-400">Heartbeat:</span>
              <span className="text-emerald-300 font-mono">
                {lastHeartbeatAt || "15s Active"}
              </span>
            </div>
            <div className="hidden sm:flex items-center gap-1.5 text-xs bg-slate-900/90 border border-slate-800 rounded-full px-3 py-1 font-mono text-slate-300">
              <span className="text-slate-500">SRC:</span>
              <span className="text-cyan-300">{simContext.ip_address}</span>
              <span className="text-slate-500">[{simContext.geo_country}]</span>
            </div>
            <div className="flex items-center gap-2 text-xs">
              <span className="text-slate-400">Trust:</span>
              <span className="font-mono font-bold text-slate-50">{score}</span>
              <StatusBadge value={decision} />
              {session && <StatusBadge value={session.status} />}
            </div>
          </div>

          <div className="flex items-center gap-2 relative">
            {isAdmin && (
              <div className="relative">
                <button
                  onClick={() => {
                    setShowAlerts((v) => !v);
                    loadNotifications();
                  }}
                  aria-label="Admin Notifications"
                  className={`relative flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium border transition ${
                    notif.unread_count > 0
                      ? "bg-rose-950/60 border-rose-500/60 text-rose-300"
                      : "bg-slate-900 border-slate-700 text-slate-300 hover:bg-slate-800"
                  }`}
                >
                  <Bell className="w-3.5 h-3.5" />
                  {notif.unread_count > 0 ? (
                    <>
                      <span className="inline-flex items-center justify-center w-2 h-2 rounded-full bg-rose-500 animate-ping absolute -top-0.5 -right-0.5" />
                      <span className="inline-flex items-center justify-center min-w-[18px] h-[18px] px-1 rounded-full bg-rose-600 text-white text-[10px] font-bold">
                        {notif.unread_count}
                      </span>
                    </>
                  ) : (
                    <span className="text-[11px] text-slate-400">0</span>
                  )}
                </button>

                {showAlerts && (
                  <div className="absolute right-0 mt-2 w-80 sm:w-96 rounded-xl border border-slate-700 bg-slate-950 shadow-2xl z-50 overflow-hidden">
                    <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between">
                      <span className="text-xs font-bold text-slate-100">
                        Admin Alerts ({notif.unread_count})
                      </span>
                      <div className="flex items-center gap-2 text-[10px]">
                        {notif.pending_users_count > 0 && (
                          <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40">
                            {notif.pending_users_count} pending
                          </span>
                        )}
                        {notif.suspicious_count > 0 && (
                          <span className="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/40">
                            {notif.suspicious_count} suspicious
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="max-h-80 overflow-y-auto divide-y divide-slate-800/80 text-xs">
                      {notif.alerts.length === 0 ? (
                        <p className="p-4 text-center text-slate-500">
                          No active security alerts.
                        </p>
                      ) : (
                        notif.alerts.map((a) => (
                          <div key={a.id} className="p-3 space-y-1 hover:bg-slate-900/70">
                            <div className="flex items-center justify-between gap-2">
                              <span
                                className={`font-mono text-[10px] font-bold px-1.5 py-0.5 rounded ${
                                  a.severity === "CRITICAL"
                                    ? "bg-rose-600/30 text-rose-300 border border-rose-500/40"
                                    : a.severity === "HIGH"
                                    ? "bg-amber-500/20 text-amber-300 border border-amber-500/40"
                                    : "bg-slate-800 text-slate-300"
                                }`}
                              >
                                {a.severity} • {a.event_type}
                              </span>
                              <button
                                onClick={() => handleResolveAlert(a.id)}
                                className="inline-flex items-center gap-1 text-[10px] text-emerald-400 hover:text-emerald-300"
                              >
                                <CheckCircle2 className="w-3 h-3" /> Resolve
                              </button>
                            </div>
                            <p className="text-slate-200 leading-snug">{a.description}</p>
                            <p className="text-[10px] text-slate-500 font-mono">
                              {a.username} • {a.ip_address}
                            </p>
                          </div>
                        ))
                      )}
                    </div>

                    <div className="px-4 py-2 border-t border-slate-800 bg-slate-900/80 flex items-center justify-between text-[11px]">
                      <Link
                        to="/admin/manage"
                        onClick={() => setShowAlerts(false)}
                        className="text-cyan-400 hover:text-cyan-300 font-medium"
                      >
                        Review Requests →
                      </Link>
                      <Link
                        to="/admin/audit"
                        onClick={() => setShowAlerts(false)}
                        className="text-slate-300 hover:text-slate-100"
                      >
                        All Activity Logs →
                      </Link>
                    </div>
                  </div>
                )}
              </div>
            )}

            <button
              onClick={() => setShowSimBar((v) => !v)}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 transition"
            >
              <Sliders className="w-3.5 h-3.5" />
              {showSimBar ? "Hide Simulator" : "Context Simulator"}
            </button>
            <button
              onClick={refreshHeartbeat}
              className="px-3 py-1.5 rounded-lg text-xs font-medium bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300 transition"
            >
              Verify Now
            </button>
          </div>
        </header>

        {/* Live Context Simulator Drawer */}
        {showSimBar && (
          <div className="border-b border-slate-800 bg-slate-900/95 backdrop-blur px-6 py-3">
            <div className="flex flex-wrap items-end gap-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Device Posture</label>
                <select
                  value={simContext.device_fingerprint}
                  onChange={(e) =>
                    setSimContext((prev) => ({
                      ...prev,
                      device_fingerprint: e.target.value,
                    }))
                  }
                  className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-100"
                >
                  <option value={defaultFingerprintForUser(user?.username || "alice")}>
                    Trusted Registered Device ({defaultFingerprintForUser(user?.username || "alice")})
                  </option>
                  <option value="unregistered-byod-device">
                    Unknown / Unregistered Device (-25)
                  </option>
                </select>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">IP / Geo Preset</label>
                <select
                  value={simContext.geo_country}
                  onChange={(e) => {
                    const val = e.target.value;
                    if (val === "IN") {
                      setSimContext((p) => ({
                        ...p,
                        ip_address: "127.0.0.1",
                        geo_country: "IN",
                        geo_lat: 12.9716,
                        geo_lon: 77.5946,
                      }));
                    } else if (val === "IN-NEW") {
                      setSimContext((p) => ({
                        ...p,
                        ip_address: "103.21.58.19",
                        geo_country: "IN",
                        geo_lat: 13.0827,
                        geo_lon: 80.2707,
                      }));
                    } else if (val === "DE") {
                      setSimContext((p) => ({
                        ...p,
                        ip_address: "198.51.100.77",
                        geo_country: "DE",
                        geo_lat: 52.52,
                        geo_lon: 13.405,
                      }));
                    }
                  }}
                  className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-100"
                >
                  <option value="IN">Baseline IP (127.0.0.1, Bengaluru IN)</option>
                  <option value="IN-NEW">New IP (-15) (103.21.58.19)</option>
                  <option value="DE">Berlin DE — Impossible Travel (-40)</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Simulated Hour</label>
                <select
                  value={simContext.hour === null ? "real" : String(simContext.hour)}
                  onChange={(e) =>
                    setSimContext((p) => ({
                      ...p,
                      hour: e.target.value === "real" ? null : Number(e.target.value),
                    }))
                  }
                  className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-100"
                >
                  <option value="real">System Clock</option>
                  <option value="12">12:00 (Business Hours)</option>
                  <option value="23">23:00 (After Hours -10)</option>
                </select>
              </div>

              <button
                onClick={() =>
                  setSimContext({
                    device_fingerprint: defaultFingerprintForUser(user?.username || "alice"),
                    ip_address: "127.0.0.1",
                    geo_country: "IN",
                    geo_lat: 12.9716,
                    geo_lon: 77.5946,
                    hour: null,
                  })
                }
                className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700"
              >
                Reset Baseline
              </button>
            </div>
          </div>
        )}

        {/* Mobile Nav */}
        <div className="md:hidden flex items-center gap-1.5 overflow-x-auto px-3 py-2 border-b border-slate-800 bg-slate-950/80">
          <NavLink to="/dashboard" className={navLinkClass}>Dashboard</NavLink>
          <NavLink to="/resources" className={navLinkClass}>Resources</NavLink>
          {isAdmin && (
            <>
              <NavLink to="/network" end className={navLinkClass}>SOC Hub</NavLink>
              <NavLink to="/network/flows" className={navLinkClass}>Flows</NavLink>
              <NavLink to="/network/processes" className={navLinkClass}>Processes</NavLink>
              <NavLink to="/network/firewall" className={navLinkClass}>Firewall</NavLink>
              <NavLink to="/network/topology" className={navLinkClass}>Topology</NavLink>
              <NavLink to="/admin" end className={navLinkClass}>Admin</NavLink>
              <NavLink to="/simulation" className={navLinkClass}>Sim</NavLink>
            </>
          )}
        </div>

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>

      <StepUpModal />
    </div>
  );
};
