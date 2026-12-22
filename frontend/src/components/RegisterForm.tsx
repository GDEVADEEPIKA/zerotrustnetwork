import React, { useEffect, useState } from "react";
import { ApiError, apiRequest } from "../api/client";
import { DEPARTMENTS } from "../labels";

const EMPTY = { full_name: "", username: "", email: "", password: "", confirm_password: "", requested_role: "it_support" };
const FIELDS: Array<[keyof typeof EMPTY, string, string]> = [
  ["full_name", "Full name", "text"],
  ["username", "Username", "text"],
  ["email", "Email", "email"],
  ["password", "Password (8 or more characters)", "password"],
  ["confirm_password", "Confirm password", "password"],
];
const INPUT = "w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-50";

export const RegisterForm: React.FC<{ onBack: () => void }> = ({ onBack }) => {
  const [form, setForm] = useState(EMPTY);
  const [ip, setIp] = useState("");
  const [error, setError] = useState("");
  const [done, setDone] = useState("");

  useEffect(() => {
    apiRequest<{ ip_address: string }>("/api/auth/client-ip")
      .then((res) => setIp(res.ip_address))
      .catch(() => setIp("unknown"));
  }, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      const res = await apiRequest<{ message: string }>("/api/auth/register", { method: "POST", body: form });
      setDone(res.message);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not send the request.");
    }
  };

  if (done) {
    return (
      <div className="space-y-4">
        <h2 className="text-xl font-bold text-slate-50">Request sent</h2>
        <p className="text-sm text-slate-400">{done}</p>
        <button onClick={onBack} className="w-full py-2.5 rounded-lg bg-cyan-500 text-slate-950 text-sm font-semibold">Back to sign in</button>
      </div>
    );
  }

  return (
    <form onSubmit={submit} className="space-y-3">
      <div>
        <h2 className="text-xl font-bold text-slate-50">Request access</h2>
        <p className="text-xs text-slate-400">The admin must approve you before you can sign in.</p>
      </div>
      {FIELDS.map(([key, label, type]) => (
        <label key={key} className="block text-xs text-slate-400">
          {label}
          <input required type={type} value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })} className={INPUT} />
        </label>
      ))}
      <label className="block text-xs text-slate-400">
        Department
        <select value={form.requested_role} onChange={(e) => setForm({ ...form, requested_role: e.target.value })} className={INPUT}>
          {Object.entries(DEPARTMENTS).map(([value, label]) => (
            <option key={value} value={value}>{label}</option>
          ))}
        </select>
      </label>
      <label className="block text-xs text-slate-400">
        Your IP address (filled in automatically)
        <input readOnly value={ip} className={`${INPUT} bg-slate-900`} />
      </label>
      {error && <p className="text-xs text-[#dc2626]">{error}</p>}
      <div className="flex gap-2">
        <button type="button" onClick={onBack} className="px-4 py-2.5 rounded-lg border border-slate-700 text-sm">Back</button>
        <button type="submit" className="flex-1 py-2.5 rounded-lg bg-cyan-500 text-slate-950 text-sm font-semibold">Request Access</button>
      </div>
    </form>
  );
};
