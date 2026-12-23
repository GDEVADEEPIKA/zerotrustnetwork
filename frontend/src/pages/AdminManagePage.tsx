import React, { useEffect, useState } from "react";
import {
  Ban,
  Calculator,
  CheckCircle2,
  KeyRound,
  Laptop,
  Lock,
  Plus,
  ShieldCheck,
  Sliders,
  Trash2,
  Unlock,
  Users,
  XCircle,
} from "lucide-react";
import { ApiError, apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { StatusBadge } from "../components/StatusBadge";

type TabKey = "users" | "devices" | "roles" | "policies";

const PRIMARY_ROLES = ["admin", "it_developer", "technical_support", "developer", "test"];

export const AdminManagePage: React.FC = () => {
  const { token, simContext } = useAuth();
  const [tab, setTab] = useState<TabKey>("users");
  const [users, setUsers] = useState<any[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [roles, setRoles] = useState<any[]>([]);
  const [allPerms, setAllPerms] = useState<any[]>([]);
  const [policies, setPolicies] = useState<any[]>([]);
  const [rolePolicies, setRolePolicies] = useState<Record<string, any>>({});
  const [trustFormula, setTrustFormula] = useState<any>(null);
  const [resetPwUser, setResetPwUser] = useState<{ id: number; username: string } | null>(null);
  const [resetPwValue, setResetPwValue] = useState("");
  const [thresholds, setThresholds] = useState<any>({
    allow_threshold: 70,
    step_up_threshold: 40,
    step_up_freshness_seconds: 300,
    session_idle_terminate_seconds: 900,
    terminate_threshold: 20,
  });
  const [banner, setBanner] = useState<string | null>(null);

  // Forms
  const [newUser, setNewUser] = useState({
    full_name: "",
    username: "",
    email: "",
    password: "",
    role: "developer",
  });
  const [newDevice, setNewDevice] = useState({
    user_id: "",
    fingerprint_hash: "",
    device_name: "",
    os_info: "Windows 11",
  });
  const [newPolicy, setNewPolicy] = useState({
    name: "",
    description: "",
    effect: "ALLOW",
    priority: 50,
    rulesText: JSON.stringify(
      { categories: ["finance"], allowed_roles: ["finance", "admin"], min_trust: 75 },
      null,
      2
    ),
  });

  const loadAll = async () => {
    if (!token) return;
    const [uRes, dRes, rRes, pRes, rpRes] = await Promise.all([
      apiRequest("/api/admin/users", { token, simContext }),
      apiRequest("/api/admin/devices", { token, simContext }),
      apiRequest("/api/admin/roles", { token, simContext }),
      apiRequest("/api/admin/policies", { token, simContext }),
      apiRequest("/api/admin/role-policies", { token, simContext }),
    ]);
    setUsers(uRes.users || []);
    setDevices(dRes.devices || []);
    setRoles(rRes.roles || []);
    setAllPerms(rRes.permissions || []);
    setPolicies(pRes.policies || []);
    setRolePolicies(rpRes.role_policies || {});
    setTrustFormula(rpRes.trust_formula || null);
    if (pRes.thresholds) setThresholds(pRes.thresholds);
    if (!newDevice.user_id && uRes.users?.length) {
      setNewDevice((d) => ({ ...d, user_id: String(uRes.users[0].id) }));
    }
  };

  useEffect(() => {
    loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);

  const showMsg = (msg: string) => {
    setBanner(msg);
    setTimeout(() => setBanner(null), 4000);
  };

  const handleUnlock = async (id: number) => {
    await apiRequest(`/api/admin/users/${id}/unlock`, { method: "POST", token, simContext });
    showMsg("Account unlocked.");
    loadAll();
  };

  const handleResetMfa = async (id: number) => {
    await apiRequest(`/api/admin/users/${id}/reset-mfa`, {
      method: "POST",
      token,
      simContext,
    });
    showMsg("MFA enrollment reset; user will see QR enrollment on next login.");
    loadAll();
  };

  const handleApproveUser = async (id: number, username: string) => {
    await apiRequest(`/api/admin/users/${id}/approve`, {
      method: "POST",
      token,
      simContext,
      body: {},
    });
    showMsg(`Approved '${username}' and generated encrypted TOTP secret.`);
    loadAll();
  };

  const handleRejectUser = async (id: number, username: string) => {
    const reason = window.prompt(`Reason for rejecting '${username}':`, "Not authorized");
    if (reason === null) return;
    await apiRequest(`/api/admin/users/${id}/reject`, {
      method: "POST",
      token,
      simContext,
      body: { reason },
    });
    showMsg(`Rejected '${username}'.`);
    loadAll();
  };

  const handleRevokeUser = async (id: number, username: string) => {
    const reason = window.prompt(`Reason for revoking '${username}':`, "Policy violation");
    if (reason === null) return;
    await apiRequest(`/api/admin/users/${id}/revoke`, {
      method: "POST",
      token,
      simContext,
      body: { reason },
    });
    showMsg(`Revoked access for '${username}' and terminated active sessions.`);
    loadAll();
  };

  const handleResetPasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetPwUser) return;
    try {
      await apiRequest(`/api/admin/users/${resetPwUser.id}/reset-password`, {
        method: "POST",
        token,
        simContext,
        body: { new_password: resetPwValue },
      });
      showMsg(`Password securely reset (bcrypt) for '${resetPwUser.username}'.`);
      setResetPwUser(null);
      setResetPwValue("");
      loadAll();
    } catch (err) {
      showMsg(err instanceof ApiError ? err.message : "Failed to reset password.");
    }
  };

  const handleSaveRolePolicy = async (roleName: string) => {
    const cfg = rolePolicies[roleName];
    if (!cfg) return;
    await apiRequest(`/api/admin/role-policies/${roleName}`, {
      method: "PUT",
      token,
      simContext,
      body: cfg,
    });
    showMsg(`Saved policy & stop limit for role '${roleName}'.`);
    loadAll();
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest("/api/admin/users", {
        method: "POST",
        token,
        simContext,
        body: newUser,
      });
      setNewUser({ full_name: "", username: "", email: "", password: "", role: "developer" });
      showMsg("User created.");
      loadAll();
    } catch (err) {
      showMsg(err instanceof ApiError ? err.message : "Failed to create user.");
    }
  };

  const handleRegisterDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    await apiRequest("/api/admin/devices", {
      method: "POST",
      token,
      simContext,
      body: { ...newDevice, user_id: Number(newDevice.user_id) },
    });
    setNewDevice((d) => ({ ...d, fingerprint_hash: "", device_name: "" }));
    showMsg("Trusted device registered.");
    loadAll();
  };

  const handleToggleDevice = async (dev: any, field: "is_trusted" | "is_revoked") => {
    await apiRequest(`/api/admin/devices/${dev.id}`, {
      method: "PATCH",
      token,
      simContext,
      body: { [field]: !dev[field] },
    });
    loadAll();
  };

  const handleToggleRolePerm = async (role: any, permCode: string) => {
    const has = role.permissions.includes(permCode);
    const updated = has
      ? role.permissions.filter((p: string) => p !== permCode)
      : [...role.permissions, permCode];
    await apiRequest(`/api/admin/roles/${role.id}/permissions`, {
      method: "PUT",
      token,
      simContext,
      body: { permissions: updated },
    });
    showMsg(`Updated permissions for role '${role.name}'.`);
    loadAll();
  };

  const handleSaveThresholds = async (e: React.FormEvent) => {
    e.preventDefault();
    await apiRequest("/api/admin/thresholds", {
      method: "PUT",
      token,
      simContext,
      body: thresholds,
    });
    showMsg("Adaptive trust thresholds updated.");
    loadAll();
  };

  const handleCreatePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const parsed = JSON.parse(newPolicy.rulesText);
      await apiRequest("/api/admin/policies", {
        method: "POST",
        token,
        simContext,
        body: {
          name: newPolicy.name,
          description: newPolicy.description,
          effect: newPolicy.effect,
          priority: Number(newPolicy.priority),
          rules_json: parsed,
        },
      });
      setNewPolicy((p) => ({ ...p, name: "", description: "" }));
      showMsg("Security policy created.");
      loadAll();
    } catch (err) {
      showMsg(err instanceof ApiError ? err.message : "Invalid JSON in policy rules.");
    }
  };

  const handleTogglePolicy = async (pol: any) => {
    await apiRequest(`/api/admin/policies/${pol.id}`, {
      method: "PUT",
      token,
      simContext,
      body: { is_active: !pol.is_active },
    });
    loadAll();
  };

  const handleDeletePolicy = async (id: number) => {
    await apiRequest(`/api/admin/policies/${id}`, {
      method: "DELETE",
      token,
      simContext,
    });
    loadAll();
  };

  const tabBtn = (key: TabKey, label: string, Icon: any) => (
    <button
      onClick={() => setTab(key)}
      className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold border transition ${
        tab === key
          ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/40"
          : "bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200"
      }`}
    >
      <Icon className="w-4 h-4" />
      {label}
    </button>
  );

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-50">ZTNA Administration Console</h2>
        <p className="text-sm text-slate-400">
          Manage identities, devices, RBAC permissions, JSON policies, and trust thresholds
        </p>
      </div>

      {banner && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-950/30 px-4 py-2.5 text-xs text-cyan-300">
          {banner}
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        {tabBtn("users", "Users & Approvals", Users)}
        {tabBtn("devices", "Devices", Laptop)}
        {tabBtn("roles", "Roles & RBAC", KeyRound)}
        {tabBtn("policies", "Policies & Trust Score", Sliders)}
      </div>

      {/* USERS TAB */}
      {tab === "users" && (
        <div className="space-y-6">
          {/* Pending Access Requests */}
          {users.some((u) => u.status === "PENDING") && (
            <div className="rounded-xl border border-amber-500/40 bg-amber-950/20 p-5 overflow-x-auto">
              <h3 className="text-sm font-semibold text-amber-300 mb-3">
                Pending Access Requests ({users.filter((u) => u.status === "PENDING").length})
              </h3>
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-amber-500/20 text-slate-400">
                    <th className="py-2 pr-3">Name & Email</th>
                    <th className="py-2 pr-3">Username</th>
                    <th className="py-2 pr-3">Requested Role</th>
                    <th className="py-2 pr-3">Registered IP</th>
                    <th className="py-2 text-right">Decision</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-amber-500/15">
                  {users
                    .filter((u) => u.status === "PENDING")
                    .map((u) => (
                      <tr key={u.id}>
                        <td className="py-2.5 pr-3">
                          <p className="font-semibold text-slate-50">{u.full_name || u.username}</p>
                          <p className="text-slate-400">{u.email}</p>
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-200">{u.username}</td>
                        <td className="py-2.5 pr-3 uppercase text-cyan-400 font-semibold">
                          {u.requested_role || u.role}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-400">
                          {u.registered_ip || "—"}
                        </td>
                        <td className="py-2.5 text-right space-x-2">
                          <button
                            onClick={() => handleApproveUser(u.id, u.username)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40 font-semibold"
                          >
                            <CheckCircle2 className="w-3.5 h-3.5" /> Accept
                          </button>
                          <button
                            onClick={() => handleRejectUser(u.id, u.username)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/40 font-semibold"
                          >
                            <XCircle className="w-3.5 h-3.5" /> Reject
                          </button>
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="grid lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/70 p-5 overflow-x-auto">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                <h3 className="text-sm font-semibold text-slate-50">
                  All Members ({users.length})
                </h3>
                <span className="text-[11px] text-slate-400">
                  Passwords are stored as non-reversible bcrypt hashes. Use Reset to update.
                </span>
              </div>
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2 pr-3">User</th>
                    <th className="py-2 pr-3">Role</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">Password</th>
                    <th className="py-2 pr-3">MFA</th>
                    <th className="py-2 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {users.map((u) => {
                    const statusBadge =
                      u.status === "APPROVED"
                        ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                        : u.status === "PENDING"
                        ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
                        : "bg-rose-500/15 text-rose-300 border-rose-500/30";
                    return (
                      <tr key={u.id}>
                        <td className="py-3 pr-3">
                          <p className="font-semibold text-slate-50">
                            {u.full_name || u.username}
                          </p>
                          <p className="text-slate-400 font-mono text-[11px]">
                            @{u.username} • {u.email}
                          </p>
                          {u.registered_ip && (
                            <p className="text-[10px] text-slate-500 font-mono">
                              IP: {u.registered_ip}
                              {u.reviewed_by_username ? ` • reviewed by ${u.reviewed_by_username}` : ""}
                            </p>
                          )}
                        </td>
                        <td className="py-3 pr-3 uppercase text-cyan-400 font-semibold">
                          {u.role}
                        </td>
                        <td className="py-3 pr-3">
                          <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${statusBadge}`}>
                            {u.status}
                          </span>
                          {u.is_locked && (
                            <span className="ml-1 px-1.5 py-0.5 rounded bg-rose-600/30 text-rose-200 text-[10px]">
                              LOCKED
                            </span>
                          )}
                        </td>
                        <td className="py-3 pr-3 whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono text-slate-400">••••••••</span>
                            <button
                              onClick={() => {
                                setResetPwUser({ id: u.id, username: u.username });
                                setResetPwValue("");
                              }}
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-[10px] text-cyan-300 border border-slate-700"
                            >
                              <Lock className="w-2.5 h-2.5" /> Reset
                            </button>
                          </div>
                          <p className="text-[9px] text-slate-500">{u.password_scheme || "bcrypt"}</p>
                        </td>
                        <td className="py-3 pr-3">
                          <StatusBadge value={u.mfa_enrolled ? "ALLOW" : "STEP-UP"} />
                        </td>
                        <td className="py-3 text-right space-x-1.5 whitespace-nowrap">
                          {u.status !== "APPROVED" && (
                            <button
                              onClick={() => handleApproveUser(u.id, u.username)}
                              className="px-2 py-1 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[11px]"
                            >
                              Approve
                            </button>
                          )}
                          {u.is_locked && (
                            <button
                              onClick={() => handleUnlock(u.id)}
                              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[11px]"
                            >
                              <Unlock className="w-3 h-3" /> Unlock
                            </button>
                          )}
                          <button
                            onClick={() => handleResetMfa(u.id)}
                            className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-[11px]"
                          >
                            Reset MFA
                          </button>
                          {u.status === "APPROVED" && u.username !== "admin" && (
                            <button
                              onClick={() => handleRevokeUser(u.id, u.username)}
                              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 text-[11px]"
                            >
                              <Ban className="w-3 h-3" /> Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="space-y-4">
              {resetPwUser && (
                <form
                  onSubmit={handleResetPasswordSubmit}
                  className="rounded-xl border border-cyan-500/40 bg-cyan-950/20 p-5 space-y-3"
                >
                  <h3 className="text-sm font-semibold text-cyan-300 flex items-center gap-2">
                    <Lock className="w-4 h-4" /> Reset Password: @{resetPwUser.username}
                  </h3>
                  <input
                    type="password"
                    required
                    minLength={8}
                    placeholder="New password (min 8 chars)"
                    value={resetPwValue}
                    onChange={(e) => setResetPwValue(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
                  />
                  <div className="flex gap-2">
                    <button
                      type="submit"
                      className="flex-1 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs"
                    >
                      Save New Password
                    </button>
                    <button
                      type="button"
                      onClick={() => setResetPwUser(null)}
                      className="px-3 py-2 rounded-lg bg-slate-800 text-slate-300 text-xs"
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              )}

              <form
                onSubmit={handleCreateUser}
                className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3 h-fit"
              >
                <h3 className="text-sm font-semibold text-slate-50 flex items-center gap-2">
                  <Plus className="w-4 h-4 text-cyan-400" /> Create User
                </h3>
                <input
                  type="text"
                  required
                  placeholder="Full Name"
                  value={newUser.full_name}
                  onChange={(e) => setNewUser({ ...newUser, full_name: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
                />
                <input
                  type="text"
                  required
                  placeholder="Username"
                  value={newUser.username}
                  onChange={(e) => setNewUser({ ...newUser, username: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
                />
                <input
                  type="email"
                  required
                  placeholder="Email"
                  value={newUser.email}
                  onChange={(e) => setNewUser({ ...newUser, email: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
                />
                <input
                  type="password"
                  required
                  placeholder="Password (min 8 chars)"
                  value={newUser.password}
                  onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
                />
                <select
                  value={newUser.role}
                  onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
                >
                  {roles.map((r) => (
                    <option key={r.id} value={r.name}>
                      {r.name}
                    </option>
                  ))}
                </select>
                <button
                  type="submit"
                  className="w-full py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs"
                >
                  Add Approved User
                </button>
              </form>
            </div>
          </div>
        </div>
      )}

      {/* DEVICES TAB */}
      {tab === "devices" && (
        <div className="grid lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/70 p-5 overflow-x-auto">
            <h3 className="text-sm font-semibold text-slate-50 mb-3">Endpoint Devices</h3>
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3">Owner</th>
                  <th className="py-2 pr-3">Device / Fingerprint</th>
                  <th className="py-2 pr-3">Posture</th>
                  <th className="py-2 text-right">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {devices.map((d) => (
                  <tr key={d.id}>
                    <td className="py-3 pr-3 font-semibold text-slate-50">{d.username}</td>
                    <td className="py-3 pr-3">
                      <p className="text-slate-200">{d.device_name}</p>
                      <p className="font-mono text-[11px] text-slate-500">
                        {d.fingerprint_hash} • {d.os_info}
                      </p>
                    </td>
                    <td className="py-3 pr-3">
                      {d.is_revoked ? (
                        <StatusBadge value="DENY" />
                      ) : d.is_trusted ? (
                        <StatusBadge value="ALLOW" />
                      ) : (
                        <StatusBadge value="STEP-UP" />
                      )}
                    </td>
                    <td className="py-3 text-right space-x-2">
                      <button
                        onClick={() => handleToggleDevice(d, "is_trusted")}
                        className="px-2.5 py-1 rounded bg-slate-800 border border-slate-700 text-slate-300"
                      >
                        {d.is_trusted ? "Mark Untrusted" : "Trust"}
                      </button>
                      <button
                        onClick={() => handleToggleDevice(d, "is_revoked")}
                        className="px-2.5 py-1 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300"
                      >
                        {d.is_revoked ? "Restore" : "Revoke"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <form
            onSubmit={handleRegisterDevice}
            className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3 h-fit"
          >
            <h3 className="text-sm font-semibold text-slate-50">Register Trusted Device</h3>
            <select
              value={newDevice.user_id}
              onChange={(e) => setNewDevice({ ...newDevice, user_id: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
            >
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.username} ({u.role})
                </option>
              ))}
            </select>
            <input
              type="text"
              required
              placeholder="Device Name (e.g. Alice Work Laptop)"
              value={newDevice.device_name}
              onChange={(e) => setNewDevice({ ...newDevice, device_name: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
            />
            <input
              type="text"
              required
              placeholder="Fingerprint Hash (e.g. fp-alice-mac)"
              value={newDevice.fingerprint_hash}
              onChange={(e) =>
                setNewDevice({ ...newDevice, fingerprint_hash: e.target.value })
              }
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50 font-mono"
            />
            <input
              type="text"
              placeholder="OS Info"
              value={newDevice.os_info}
              onChange={(e) => setNewDevice({ ...newDevice, os_info: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
            />
            <button
              type="submit"
              className="w-full py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs"
            >
              Register Device
            </button>
          </form>
        </div>
      )}

      {/* ROLES & RBAC TAB */}
      {tab === "roles" && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
          <h3 className="text-sm font-semibold text-slate-50">RBAC Role-Permission Matrix</h3>
          <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
            {roles.map((role) => (
              <div
                key={role.id}
                className="rounded-lg border border-slate-800 bg-slate-950/70 p-4 space-y-3"
              >
                <div>
                  <h4 className="text-sm font-bold text-cyan-400 uppercase">{role.name}</h4>
                  <p className="text-xs text-slate-500">{role.description}</p>
                </div>
                <div className="space-y-1.5">
                  {allPerms.map((p) => {
                    const checked = role.permissions.includes(p.code);
                    return (
                      <label
                        key={p.code}
                        className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => handleToggleRolePerm(role, p.code)}
                          className="rounded border-slate-700 bg-slate-900 text-cyan-500"
                        />
                        <code className="text-[11px]">{p.code}</code>
                      </label>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* POLICIES & THRESHOLDS TAB */}
      {tab === "policies" && (
        <div className="space-y-6">
          {/* Trust Score Formula Spec */}
          {trustFormula && (
            <div className="rounded-xl border border-cyan-500/30 bg-slate-900/80 p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-50 flex items-center gap-2">
                  <Calculator className="w-4 h-4 text-cyan-400" />
                  How Trust Score Is Calculated (0–100)
                </h3>
                <code className="px-3 py-1 rounded bg-slate-950 border border-cyan-500/30 text-cyan-300 text-xs font-mono">
                  {trustFormula.formula}
                </code>
              </div>
              <p className="text-xs text-slate-400">
                Every user starts at <strong className="text-slate-200">100</strong>. Suspicious
                activity reduces the trust score and triggers a <strong className="text-rose-400">red notification alert</strong> for
                the Admin. If a user&apos;s score falls below their role&apos;s <strong className="text-rose-400">Stop Limit</strong>,
                their session is immediately terminated and the Admin is notified.
              </p>
              <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-2 text-xs">
                {(trustFormula.factors || []).map((f: any) => (
                  <div
                    key={f.key}
                    className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-200 text-[11px]">{f.label}</span>
                      <span className="font-mono font-bold text-rose-400">{f.penalty}</span>
                    </div>
                    <p className="text-[10px] text-slate-400 leading-snug">{f.trigger}</p>
                    <p className="text-[10px] text-slate-500 font-mono">Max penalty: {f.cap}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Per-Role Policies & Stop Limits */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
            <h3 className="text-sm font-semibold text-slate-50 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Per-Role Policies & Auto-Stop Trust Limits
            </h3>
            <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
              {PRIMARY_ROLES.filter((r) => rolePolicies[r]).map((roleName) => {
                const cfg = rolePolicies[roleName];
                return (
                  <div
                    key={roleName}
                    className="rounded-lg border border-slate-800 bg-slate-950/70 p-4 space-y-3 text-xs"
                  >
                    <div>
                      <div className="flex items-center justify-between">
                        <h4 className="text-sm font-bold text-cyan-400 uppercase">
                          {cfg.label || roleName}
                        </h4>
                        <span className="px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300 font-mono text-[10px]">
                          Stop &lt; {cfg.stop_threshold}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 mt-0.5">{cfg.description}</p>
                    </div>

                    <div className="grid grid-cols-3 gap-2">
                      <div>
                        <label className="block text-[10px] text-emerald-400 mb-1">Allow Min</label>
                        <input
                          type="number"
                          min={0}
                          max={100}
                          value={cfg.allow_threshold}
                          onChange={(e) =>
                            setRolePolicies((prev) => ({
                              ...prev,
                              [roleName]: { ...cfg, allow_threshold: Number(e.target.value) },
                            }))
                          }
                          className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-50 font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-[10px] text-amber-400 mb-1">Step-Up</label>
                        <input
                          type="number"
                          min={0}
                          max={100}
                          value={cfg.step_up_threshold}
                          onChange={(e) =>
                            setRolePolicies((prev) => ({
                              ...prev,
                              [roleName]: { ...cfg, step_up_threshold: Number(e.target.value) },
                            }))
                          }
                          className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-50 font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-[10px] text-rose-400 mb-1">Stop Limit</label>
                        <input
                          type="number"
                          min={0}
                          max={100}
                          value={cfg.stop_threshold}
                          onChange={(e) =>
                            setRolePolicies((prev) => ({
                              ...prev,
                              [roleName]: { ...cfg, stop_threshold: Number(e.target.value) },
                            }))
                          }
                          className="w-full px-2 py-1.5 rounded bg-slate-900 border border-rose-500/50 text-rose-200 font-mono"
                        />
                      </div>
                    </div>

                    <div className="flex items-center justify-between text-[11px] text-slate-400">
                      <span>
                        Hours: {cfg.allowed_hours?.[0] ?? 8}:00–{cfg.allowed_hours?.[1] ?? 20}:00
                      </span>
                      <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-300">
                        <input
                          type="checkbox"
                          checked={!!cfg.require_trusted_device}
                          onChange={(e) =>
                            setRolePolicies((prev) => ({
                              ...prev,
                              [roleName]: { ...cfg, require_trusted_device: e.target.checked },
                            }))
                          }
                          className="rounded border-slate-700 bg-slate-900 text-cyan-500"
                        />
                        Trusted Device
                      </label>
                    </div>

                    <button
                      type="button"
                      onClick={() => handleSaveRolePolicy(roleName)}
                      className="w-full py-1.5 rounded bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-300 font-semibold"
                    >
                      Save {cfg.label || roleName} Policy
                    </button>
                  </div>
                );
              })}
            </div>
          </div>

          <form
            onSubmit={handleSaveThresholds}
            className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4"
          >
            <h3 className="text-sm font-semibold text-slate-50 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Global Adaptive Decision Thresholds (0–100)
            </h3>
            <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-4 text-xs">
              {[
                ["allow_threshold", "Allow Min Score"],
                ["step_up_threshold", "Step-Up Floor"],
                ["terminate_threshold", "Auto-Terminate Score"],
                ["step_up_freshness_seconds", "Step-Up Freshness (s)"],
                ["session_idle_terminate_seconds", "Idle Timeout (s)"],
              ].map(([key, label]) => (
                <div key={key}>
                  <label className="block text-slate-400 mb-1">{label}</label>
                  <input
                    type="number"
                    value={thresholds[key] ?? 0}
                    onChange={(e) =>
                      setThresholds({ ...thresholds, [key]: Number(e.target.value) })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-50 font-mono"
                  />
                </div>
              ))}
            </div>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs"
            >
              Save Thresholds
            </button>
          </form>

          <div className="grid lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-50">
                Pluggable JSON Security Policies (OPA-Compatible)
              </h3>
              {policies.map((pol) => (
                <div
                  key={pol.id}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 p-4 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-sm text-slate-50">{pol.name}</span>
                      <StatusBadge value={pol.effect} />
                      <span className="text-xs text-slate-500">priority={pol.priority}</span>
                    </div>
                    <div className="flex items-center gap-2 text-xs">
                      <button
                        onClick={() => handleTogglePolicy(pol)}
                        className={`px-2.5 py-1 rounded border ${
                          pol.is_active
                            ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                            : "bg-slate-800 text-slate-400 border-slate-700"
                        }`}
                      >
                        {pol.is_active ? "Active" : "Disabled"}
                      </button>
                      <button
                        onClick={() => handleDeletePolicy(pol.id)}
                        className="p-1.5 rounded text-rose-400 hover:bg-rose-950/50"
                        aria-label="Delete policy"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                  <p className="text-xs text-slate-400">{pol.description}</p>
                  <pre className="text-[11px] font-mono text-cyan-300 bg-slate-900 rounded p-2.5 overflow-x-auto">
                    {JSON.stringify(pol.rules_json, null, 2)}
                  </pre>
                </div>
              ))}
            </div>

            <form
              onSubmit={handleCreatePolicy}
              className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3 h-fit"
            >
              <h3 className="text-sm font-semibold text-slate-50">Add Security Policy</h3>
              <input
                type="text"
                required
                placeholder="Policy Name (slug)"
                value={newPolicy.name}
                onChange={(e) => setNewPolicy({ ...newPolicy, name: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
              />
              <input
                type="text"
                placeholder="Description"
                value={newPolicy.description}
                onChange={(e) =>
                  setNewPolicy({ ...newPolicy, description: e.target.value })
                }
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
              />
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={newPolicy.effect}
                  onChange={(e) => setNewPolicy({ ...newPolicy, effect: e.target.value })}
                  className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
                >
                  <option value="ALLOW">ALLOW</option>
                  <option value="DENY">DENY</option>
                </select>
                <input
                  type="number"
                  value={newPolicy.priority}
                  onChange={(e) =>
                    setNewPolicy({ ...newPolicy, priority: Number(e.target.value) })
                  }
                  className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-50"
                />
              </div>
              <textarea
                rows={6}
                value={newPolicy.rulesText}
                onChange={(e) =>
                  setNewPolicy({ ...newPolicy, rulesText: e.target.value })
                }
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-cyan-300 font-mono"
              />
              <button
                type="submit"
                className="w-full py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs"
              >
                Create Policy
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
