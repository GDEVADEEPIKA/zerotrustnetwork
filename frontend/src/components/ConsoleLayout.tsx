import React, { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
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
import { defaultFingerprintForUser, useAuth } from "../context/AuthContext";
import { StepUpModal } from "./StepUpModal";
import { NotificationBell } from "./NotificationBell";
import { roleName } from "../labels";

export const ConsoleLayout: React.FC = () => {
  const { user, simContext, setSimContext, logout } = useAuth();
  const [showSimBar, setShowSimBar] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);

  const isAdmin = user?.role === "admin";
  const score = user?.trust_score ?? 100;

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
            {isAdmin ? (
              <>
                <NavLink to="/admin" end className={navLinkClass}>
                  <Shield className="w-4 h-4" />
                  Admin Home
                </NavLink>
                <NavLink to="/admin/manage" className={navLinkClass}>
                  <Users className="w-4 h-4" />
                  Users
                </NavLink>
                <NavLink to="/resources" className={navLinkClass}>
                  <FolderLock className="w-4 h-4" />
                  All Resources
                </NavLink>
                <NavLink to="/admin/audit" className={navLinkClass}>
                  <FileSearch className="w-4 h-4" />
                  Activity Log
                </NavLink>
                <NavLink to="/dashboard" className={navLinkClass}>
                  <LayoutDashboard className="w-4 h-4" />
                  My Account
                </NavLink>
                <button
                  onClick={() => setShowAdvanced((v) => !v)}
                  className="w-full text-left px-3 pt-4 pb-1 text-[11px] font-semibold uppercase tracking-widest text-slate-500"
                >
                  {showAdvanced ? "▾" : "▸"} Advanced tools
                </button>
                {showAdvanced && (
                  <>
                    <NavLink to="/network" end className={navLinkClass}>
                      <Globe2 className="w-4 h-4" />
                      Network Overview
                    </NavLink>
                    <NavLink to="/network/flows" className={navLinkClass}>
                      <Radio className="w-4 h-4" />
                      Traffic
                    </NavLink>
                    <NavLink to="/network/processes" className={navLinkClass}>
                      <Cpu className="w-4 h-4" />
                      Computer Processes
                    </NavLink>
                    <NavLink to="/network/firewall" className={navLinkClass}>
                      <Network className="w-4 h-4" />
                      Firewall
                    </NavLink>
                    <NavLink to="/network/topology" className={navLinkClass}>
                      <Waypoints className="w-4 h-4" />
                      Network Map
                    </NavLink>
                    <NavLink to="/simulation" className={navLinkClass}>
                      <Swords className="w-4 h-4" />
                      Attack Demo
                    </NavLink>
                  </>
                )}
              </>
            ) : (
              <>
                <NavLink to="/dashboard" className={navLinkClass}>
                  <LayoutDashboard className="w-4 h-4" />
                  My Dashboard
                </NavLink>
                <NavLink to="/resources" className={navLinkClass}>
                  <FolderLock className="w-4 h-4" />
                  My Resources
                </NavLink>
              </>
            )}
          </nav>
        </div>

        <div className="p-4 border-t border-slate-800/90 space-y-3 bg-slate-950/80">
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5 text-xs space-y-1">
            <div className="flex items-center justify-between">
              <p className="text-slate-200 font-semibold">{user?.full_name || user?.username}</p>
            </div>
            <p className="text-slate-500">{roleName(user?.role)}</p>
          </div>
          <button
            onClick={logout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-medium bg-slate-900 hover:bg-rose-950/60 hover:text-rose-300 border border-slate-800 hover:border-rose-500/40 transition"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Telemetry Bar */}
        <header className="sticky top-0 z-20 border-b border-slate-800/90 bg-slate-950/85 backdrop-blur-md px-4 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="text-sm text-slate-400">
            My trust score: <span className="font-mono font-bold text-slate-50">{score}</span> / 100
          </div>

          <div className="flex items-center gap-2">
            {isAdmin && <NotificationBell />}
            {isAdmin && showAdvanced && (
              <button
                onClick={() => setShowSimBar((v) => !v)}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 border border-slate-700 text-slate-300"
              >
                <Sliders className="w-3.5 h-3.5" />
                {showSimBar ? "Hide test settings" : "Test settings"}
              </button>
            )}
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
                        ip_address: "",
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
                  <option value="IN">Normal location (India)</option>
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
                    ip_address: "",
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
        <div className="md:hidden flex items-center gap-1.5 overflow-x-auto px-3 py-2 border-b border-slate-800">
          {isAdmin && (
            <>
              <NavLink to="/admin" end className={navLinkClass}>Home</NavLink>
              <NavLink to="/admin/manage" className={navLinkClass}>Users</NavLink>
              <NavLink to="/admin/audit" className={navLinkClass}>Log</NavLink>
            </>
          )}
          <NavLink to="/dashboard" className={navLinkClass}>My account</NavLink>
          <NavLink to="/resources" className={navLinkClass}>Resources</NavLink>
          <button onClick={logout} className="px-3 py-2 text-xs">Sign out</button>
        </div>

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>

      <StepUpModal />
    </div>
  );
};
