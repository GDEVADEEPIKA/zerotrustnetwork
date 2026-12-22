import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { roleName, time } from "../labels";

const BOX = "rounded-xl border border-slate-800 bg-slate-900/70 p-5";

const Card: React.FC<{ title: string; value: React.ReactNode; note: React.ReactNode }> = ({ title, value, note }) => (
  <div className={BOX}>
    <p className="text-xs text-slate-500">{title}</p>
    <p className="text-2xl font-bold text-slate-50 my-1">{value}</p>
    <p className="text-xs text-slate-400">{note}</p>
  </div>
);

export const UserDashboardPage: React.FC = () => {
  const { token, simContext, verifiedCount } = useAuth();
  const [data, setData] = useState<any>(null);
  const [now, setNow] = useState(Date.now());

  const load = useCallback(async () => {
    try {
      setData(await apiRequest("/api/resources", { token, simContext }));
    } catch {
      // a code request opens its own box
    }
  }, [token, simContext]);

  useEffect(() => {
    load();
    const refresh = setInterval(load, 15000);
    const clock = setInterval(() => setNow(Date.now()), 1000);
    return () => {
      clearInterval(refresh);
      clearInterval(clock);
    };
  }, [load, verifiedCount]);

  if (!data) return <p className="text-sm text-slate-500">Loading…</p>;

  const me = data.me;
  const secondsLeft = me.next_totp_due_at
    ? Math.max(0, Math.floor((new Date(me.next_totp_due_at).getTime() - now) / 1000))
    : 0;
  const countdown = `${Math.floor(secondsLeft / 60)}:${String(secondsLeft % 60).padStart(2, "0")}`;

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-2xl font-bold text-slate-50">{me.full_name}</h2>
        <p className="text-sm text-slate-400">{roleName(me.role)} · signed in with password and code</p>
      </div>

      <div className="grid sm:grid-cols-3 gap-3">
        <Card title="Trust score" value={`${me.trust_score} / 100`} note="Only goes down. Ask the admin to reset it." />
        <Card
          title="IP address"
          value={me.ip_ok ? "OK" : <span className="text-[#dc2626]">Not registered</span>}
          note={`Registered ${me.registered_ip} · now ${me.current_ip} · mismatches: ${me.ip_mismatch_count}`}
        />
        <Card title="Next code check in" value={countdown} note={`Last code: ${time(me.last_totp_verified_at)} · next: ${time(me.next_totp_due_at)}`} />
      </div>

      <section className={BOX}>
        <div className="flex justify-between mb-2">
          <h3 className="text-sm font-semibold text-slate-50">Resources</h3>
          <Link to="/resources" className="text-xs underline">Open a resource</Link>
        </div>
        {data.resources.map((r: any) => (
          <div key={r.slug} className="flex justify-between gap-3 text-sm py-2 border-b border-slate-800">
            <span>{r.name}</span>
            <span className="text-xs">
              needs {r.required_trust_score} ·{" "}
              <b className={r.allowed ? "" : "text-[#dc2626]"}>{r.allowed ? "Allowed" : "Denied"}</b>
            </span>
          </div>
        ))}
      </section>

      <section className={BOX}>
        <h3 className="text-sm font-semibold text-slate-50 mb-2">My recent activity</h3>
        {data.activity.map((a: any) => (
          <p key={a.id} className="text-xs py-1 border-b border-slate-800">
            <span className="text-slate-500">{time(a.timestamp)}</span> — {a.reason || a.event_type}
          </p>
        ))}
      </section>
    </div>
  );
};
