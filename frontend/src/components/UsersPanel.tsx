import React, { useCallback, useEffect, useState } from "react";
import { ApiError, apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { DEPARTMENTS, roleName, time } from "../labels";
import { LowTrustMark } from "./LowTrustMark";

const BOX = "rounded-xl border border-slate-800 bg-slate-900/70 p-5 overflow-x-auto";
const INPUT = "px-2 py-1 rounded bg-slate-950 border border-slate-700 text-xs text-slate-50";
const BUTTON = "px-2 py-1 rounded border border-slate-700 bg-slate-950 text-xs";
const ROLES = [...Object.keys(DEPARTMENTS), "admin"];
const NEW_USER = { username: "", email: "", password: "", role: "it_support" };

export const UsersPanel: React.FC<{ onChange: () => void }> = ({ onChange }) => {
  const { token, user: me, verifiedCount } = useAuth();
  const [users, setUsers] = useState<any[]>([]);
  const [history, setHistory] = useState<{ name: string; events: any[] } | null>(null);
  const [message, setMessage] = useState("");
  const [newUser, setNewUser] = useState(NEW_USER);

  const load = useCallback(async () => {
    const res = await apiRequest("/api/admin/users", { token });
    setUsers(res.users);
  }, [token]);

  useEffect(() => {
    load().catch(() => undefined);
  }, [load, verifiedCount]);

  const act = async (path: string, method = "POST", body?: any) => {
    try {
      await apiRequest(`/api/admin/users${path}`, { method, body, token });
      setMessage("Saved.");
    } catch (err) {
      setMessage(err instanceof ApiError ? err.message : "That did not work.");
    }
    await load();
    onChange();
  };

  const showHistory = async (u: any) => {
    const res = await apiRequest(`/api/admin/trust-events?user_id=${u.id}`, { token });
    setHistory({ name: u.full_name, events: res.events });
  };

  const editIp = (u: any) => {
    const ip = window.prompt(`Registered IP address for ${u.full_name}`, u.registered_ip);
    if (ip) act(`/${u.id}/registered-ip`, "PUT", { registered_ip: ip.trim() });
  };

  const editTrust = (u: any) => {
    const value = window.prompt(`New trust score (0-100) for ${u.full_name}`, "100");
    if (value === null || value.trim() === "") return;
    act(`/${u.id}/trust-score`, "PUT", { score: Number(value) });
  };

  return (
    <div className="space-y-4">
      {message && <p className="text-xs text-slate-400">{message}</p>}
      <div className={BOX}>
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="text-slate-400 border-b border-slate-800">
              <th className="py-2 pr-3">Person</th>
              <th className="py-2 pr-3">Role</th>
              <th className="py-2 pr-3">Status</th>
              <th className="py-2 pr-3">Registered IP</th>
              <th className="py-2 pr-3">Trust</th>
              <th className="py-2">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {users.map((u) => {
              const self = u.id === me?.id;
              return (
                <tr key={u.id} className="align-top">
                  <td className="py-3 pr-3">
                    <p className="font-semibold text-slate-50">{u.full_name}</p>
                    <p className="text-slate-500">{u.username} · {u.email}</p>
                  </td>
                  <td className="py-3 pr-3">
                    <select disabled={self} value={u.role} onChange={(e) => act(`/${u.id}/role`, "PUT", { role: e.target.value })} className={INPUT}>
                      {ROLES.map((r) => <option key={r} value={r}>{roleName(r)}</option>)}
                    </select>
                  </td>
                  <td className="py-3 pr-3">{u.status}{u.status === "APPROVED" && !u.is_active ? " (off)" : ""}{u.is_locked ? " (locked)" : ""}</td>
                  <td className="py-3 pr-3">
                    <button onClick={() => editIp(u)} className="underline font-mono">{u.registered_ip}</button>
                    {u.last_seen_ip && u.last_seen_ip !== u.registered_ip && <p className="text-[#dc2626]">last seen: {u.last_seen_ip}</p>}
                  </td>
                  <td className="py-3 pr-3">
                    <button onClick={() => editTrust(u)} className="underline font-mono font-bold">{u.trust_score}</button>
                    {u.low_trust && <div><LowTrustMark /></div>}
                  </td>
                  <td className="py-3">
                    <div className="flex flex-wrap gap-1">
                      {(u.status === "PENDING" || u.status === "REJECTED" || u.status === "REVOKED") && <button className={BUTTON} onClick={() => act(`/${u.id}/approve`)}>Approve</button>}
                      {u.status === "PENDING" && <button className={BUTTON} onClick={() => act(`/${u.id}/reject`, "POST", { reason: window.prompt("Reason (optional)") || "" })}>Reject</button>}
                      {u.status === "APPROVED" && !self && (
                        <>
                          <button className={BUTTON} onClick={() => act(`/${u.id}/active`, "PUT", { is_active: !u.is_active })}>{u.is_active ? "Switch off" : "Switch on"}</button>
                          <button className={BUTTON} onClick={() => act(`/${u.id}/revoke-sessions`)}>Sign out</button>
                          <button className={BUTTON} onClick={() => act(`/${u.id}/revoke`)}>Remove access</button>
                        </>
                      )}
                      {u.is_locked && <button className={BUTTON} onClick={() => act(`/${u.id}/unlock`)}>Unlock</button>}
                      <button className={BUTTON} onClick={() => act(`/${u.id}/reset-mfa`)}>Reset authenticator</button>
                      <button className={BUTTON} onClick={() => showHistory(u)}>Trust history</button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {history && (
        <div className={BOX}>
          <div className="flex justify-between text-sm mb-2">
            <h3 className="font-semibold text-slate-50">Trust history: {history.name}</h3>
            <button onClick={() => setHistory(null)} className="underline text-xs">Close</button>
          </div>
          {history.events.length === 0 && <p className="text-xs text-slate-500">No changes yet.</p>}
          {history.events.map((e) => (
            <p key={e.id} className="text-xs py-1 border-b border-slate-800">
              <span className="text-slate-500">{time(e.created_at)}</span> — {e.previous_score} → <b>{e.new_score}</b>: {e.reason}
              {e.attempted_ip && <span className="text-slate-500"> (from {e.attempted_ip}, registered {e.original_ip})</span>}
            </p>
          ))}
        </div>
      )}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          act("", "POST", newUser).then(() => setNewUser(NEW_USER));
        }}
        className={`${BOX} flex flex-wrap gap-2 items-center`}
      >
        <h3 className="text-sm font-semibold text-slate-50 w-full">Add a user directly</h3>
        {(["username", "email", "password"] as const).map((key) => (
          <input key={key} required placeholder={key} type={key === "password" ? "password" : "text"} value={newUser[key]} onChange={(e) => setNewUser({ ...newUser, [key]: e.target.value })} className={INPUT} />
        ))}
        <select value={newUser.role} onChange={(e) => setNewUser({ ...newUser, role: e.target.value })} className={INPUT}>
          {ROLES.map((r) => <option key={r} value={r}>{roleName(r)}</option>)}
        </select>
        <button type="submit" className={BUTTON}>Add user</button>
      </form>
    </div>
  );
};
