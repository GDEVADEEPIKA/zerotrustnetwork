import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { DEPARTMENTS, roleName, time } from "../labels";
import { LowTrustMark } from "../components/LowTrustMark";

const BOX = "rounded-xl border border-slate-800 bg-slate-900/70 p-5 overflow-x-auto";
const BUTTON = "px-3 py-1 rounded border border-slate-700 bg-slate-950 text-xs";

export const AdminDashboardPage: React.FC = () => {
  const { token, verifiedCount } = useAuth();
  const [summary, setSummary] = useState<any>(null);
  const [users, setUsers] = useState<any[]>([]);
  const [sessions, setSessions] = useState<any[]>([]);

  const load = useCallback(async () => {
    try {
      const [s, u, o] = await Promise.all([
        apiRequest("/api/admin/summary", { token }),
        apiRequest("/api/admin/users", { token }),
        apiRequest("/api/admin/overview", { token }),
      ]);
      setSummary(s);
      setUsers(u.users);
      setSessions(o.sessions);
    } catch {
      // a code request opens its own box
    }
  }, [token]);

  useEffect(() => {
    load();
    const timer = setInterval(load, 15000);
    return () => clearInterval(timer);
  }, [load, verifiedCount]);

  const post = async (path: string, body?: any) => {
    await apiRequest(path, { method: "POST", token, body });
    load();
  };

  if (!summary) return <p className="text-sm text-slate-500">Loading…</p>;

  const counts = summary.counts;
  const waiting = users.filter((u) => u.status === "PENDING");
  const low = users.filter((u) => u.low_trust);
  const tiles: Array<[string, number]> = [
    ["Registered", counts.registered],
    ["Approved", counts.approved],
    ["Waiting", counts.pending],
    ["Signed in now", counts.active_sessions],
    ["Low trust", counts.low_trust],
    ["Blocked attempts", counts.blocked_attempts],
  ];

  return (
    <div className="space-y-5">
      <h2 className="text-2xl font-bold text-slate-50">Admin Home</h2>

      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        {tiles.map(([label, value]) => (
          <div key={label} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <p className="text-2xl font-bold text-slate-50">{value}</p>
            <p className="text-xs text-slate-500">{label}</p>
          </div>
        ))}
      </div>
      <p className="text-xs text-slate-500">
        {Object.entries(counts.per_role).map(([role, n]) => `${roleName(role)}: ${n}`).join(" · ")}
      </p>

      <section className={BOX}>
        <h3 className="text-sm font-semibold text-slate-50 mb-2">Registration requests</h3>
        {waiting.length === 0 && <p className="text-xs text-slate-500">Nobody is waiting.</p>}
        {waiting.length > 0 && (
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="text-slate-400 border-b border-slate-800">
                {["Full name", "Username", "Email", "Department", "IP address", "Status", ""].map((h) => <th key={h} className="py-2 pr-3">{h}</th>)}
              </tr>
            </thead>
            <tbody>
              {waiting.map((u) => (
                <tr key={u.id}>
                  <td className="py-2 pr-3">{u.full_name}</td>
                  <td className="py-2 pr-3">{u.username}</td>
                  <td className="py-2 pr-3">{u.email}</td>
                  <td className="py-2 pr-3">{roleName(u.requested_role)}</td>
                  <td className="py-2 pr-3 font-mono">{u.registered_ip}</td>
                  <td className="py-2 pr-3">{u.status}</td>
                  <td className="py-2 flex gap-1">
                    <button className={BUTTON} onClick={() => post(`/api/admin/users/${u.id}/approve`)}>Approve</button>
                    <button className={BUTTON} onClick={() => post(`/api/admin/users/${u.id}/reject`, { reason: window.prompt("Reason (optional)") || "" })}>Reject</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className={BOX}>
        <h3 className="text-sm font-semibold text-slate-50 mb-2">Users with low trust</h3>
        {low.length === 0 && <p className="text-xs text-slate-500">None. Everyone can open their resources.</p>}
        {low.map((u) => (
          <div key={u.id} className="flex flex-wrap gap-3 text-xs py-1.5 border-b border-slate-800">
            <LowTrustMark />
            <span className="font-semibold">{u.full_name}</span>
            <span className="text-slate-500">{roleName(u.role)}</span>
            <span>trust {u.trust_score}</span>
            <Link to="/admin/manage" className="underline">Open in Users</Link>
          </div>
        ))}
      </section>

      <section className={BOX}>
        <h3 className="text-sm font-semibold text-slate-50 mb-2">Recent requests to open resources</h3>
        {summary.recent_requests.map((r: any) => (
          <p key={r.id} className="text-xs py-1 border-b border-slate-800">
            <span className="text-slate-500">{time(r.timestamp)}</span> {r.username} → {r.resource_slug}:{" "}
            <b className={r.decision === "ALLOW" ? "" : "text-[#dc2626]"}>{r.decision}</b> — {r.reason}
          </p>
        ))}
        <Link to="/admin/audit" className="text-xs underline">See the full activity log</Link>
      </section>

      <section className={BOX}>
        <h3 className="text-sm font-semibold text-slate-50 mb-2">Signed in now</h3>
        {sessions.map((s) => (
          <div key={s.id} className="flex flex-wrap gap-3 items-center text-xs py-1.5 border-b border-slate-800">
            <span className="font-semibold">{s.username}</span>
            <span className="text-slate-500">{roleName(s.role)}</span>
            <span className="font-mono">{s.ip_address}</span>
            <button className={BUTTON} onClick={() => post(`/api/admin/sessions/${s.id}/revoke`)}>Sign out</button>
          </div>
        ))}
      </section>

      <section className={BOX}>
        <h3 className="text-sm font-semibold text-slate-50 mb-2">The nine resources</h3>
        <div className="grid md:grid-cols-3 gap-4 text-xs">
          {Object.entries(DEPARTMENTS).map(([dept, label]) => (
            <div key={dept}>
              <p className="font-semibold mb-1">{label}</p>
              {summary.resources.filter((r: any) => r.department === dept).map((r: any) => (
                <p key={r.slug} className="text-slate-400">{r.name} — needs {r.required_trust_score}</p>
              ))}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};
