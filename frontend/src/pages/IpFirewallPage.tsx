import React, { useEffect, useState } from "react";
import {
  Ban,
  CheckCircle2,
  Network,
  Plus,
  Search,
  Shield,
  Trash2,
} from "lucide-react";
import { ApiError, apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { StatusBadge } from "../components/StatusBadge";

export const IpFirewallPage: React.FC = () => {
  const { token, simContext } = useAuth();
  const [tab, setTab] = useState<"inspector" | "threats" | "rules">("inspector");

  // Inspector state
  const [query, setQuery] = useState("185.220.101.4");
  const [analysis, setAnalysis] = useState<any>(null);
  const [inspectErr, setInspectErr] = useState<string | null>(null);

  // Threats state
  const [threats, setThreats] = useState<any[]>([]);
  const [newIp, setNewIp] = useState({ ip_address: "", classification: "SCANNER", risk_score: 85, country: "XX", notes: "" });

  // Firewall rules state
  const [rules, setRules] = useState<any[]>([]);
  const [newRule, setNewRule] = useState({
    name: "",
    cidr: "203.0.113.0/24",
    direction: "INBOUND",
    protocol: "TCP",
    port_range: "443",
    action: "DENY",
    zone: "UNTRUSTED",
    priority: 60,
    description: "",
  });
  const [msg, setMsg] = useState<string | null>(null);

  const loadData = async () => {
    if (!token) return;
    const [tRes, rRes] = await Promise.all([
      apiRequest("/api/network/threats", { token, simContext }),
      apiRequest("/api/network/rules", { token, simContext }),
    ]);
    setThreats(tRes.threats || []);
    setRules(rRes.rules || []);
  };

  const runAnalyze = async (targetOverride?: string) => {
    if (!token) return;
    const target = (targetOverride ?? query).trim();
    if (!target) return;
    setInspectErr(null);
    try {
      const res = await apiRequest("/api/network/ip/analyze", {
        method: "POST",
        token,
        simContext,
        body: { target },
      });
      setAnalysis(res);
    } catch (e: any) {
      setInspectErr(e instanceof ApiError ? e.message : "Failed to analyze IP/CIDR.");
      setAnalysis(null);
    }
  };

  useEffect(() => {
    loadData();
    runAnalyze("185.220.101.4");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);

  const toggleBlock = async (id: number) => {
    if (!token) return;
    await apiRequest(`/api/network/threats/${id}/toggle-block`, { method: "POST", token, simContext });
    loadData();
  };

  const deleteThreat = async (id: number) => {
    if (!token) return;
    await apiRequest(`/api/network/threats/${id}`, { method: "DELETE", token, simContext });
    loadData();
  };

  const addThreat = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token) return;
    setMsg(null);
    try {
      await apiRequest("/api/network/threats", { method: "POST", token, simContext, body: newIp });
      setNewIp({ ip_address: "", classification: "SCANNER", risk_score: 85, country: "XX", notes: "" });
      setMsg("IP added to Threat Intelligence watchlist.");
      loadData();
    } catch (err: any) {
      setMsg(err?.message || "Failed to add IP.");
    }
  };

  const addRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token) return;
    setMsg(null);
    try {
      await apiRequest("/api/network/rules", { method: "POST", token, simContext, body: newRule });
      setNewRule({ ...newRule, name: "", description: "" });
      setMsg("Firewall CIDR rule created.");
      loadData();
    } catch (err: any) {
      setMsg(err?.message || "Failed to create rule.");
    }
  };

  const toggleRule = async (rule: any) => {
    if (!token) return;
    await apiRequest(`/api/network/rules/${rule.id}`, {
      method: "PATCH",
      token,
      simContext,
      body: { is_active: !rule.is_active },
    });
    loadData();
  };

  const deleteRule = async (id: number) => {
    if (!token) return;
    await apiRequest(`/api/network/rules/${id}`, { method: "DELETE", token, simContext });
    loadData();
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-slate-50 flex items-center gap-2">
            <Network className="w-6 h-6 text-cyan-400" />
            IP Intelligence, Threat Watchlist & CIDR Firewall
          </h2>
          <p className="text-xs text-slate-400">
            Subnet/CIDR math, RFC scope classification, ASN reputation, live IP blocking & micro-segmentation firewall rules
          </p>
        </div>

        <div className="flex bg-slate-900 border border-slate-800 rounded-lg p-1 text-xs">
          {[
            { id: "inspector", label: "IP / CIDR Inspector" },
            { id: "threats", label: `Threat Intel (${threats.length})` },
            { id: "rules", label: `CIDR Firewall (${rules.length})` },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id as any)}
              className={`px-3 py-1.5 rounded-md font-medium transition ${
                tab === t.id ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/35" : "text-slate-400 hover:text-slate-50"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {msg && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-950/30 px-4 py-2 text-xs text-cyan-200 flex justify-between">
          <span>{msg}</span>
          <button onClick={() => setMsg(null)}>×</button>
        </div>
      )}

      {/* TAB 1: IP / CIDR INSPECTOR */}
      {tab === "inspector" && (
        <div className="space-y-4">
          <div className="soc-panel p-4 space-y-3">
            <div className="flex flex-wrap gap-2">
              <div className="relative flex-1 min-w-[240px]">
                <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && runAnalyze()}
                  placeholder="Enter IPv4, IPv6, or CIDR (e.g. 185.220.101.4, 10.20.0.0/24, 8.8.8.8)"
                  className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-50 font-mono focus:outline-none focus:border-cyan-500"
                />
              </div>
              <button
                onClick={() => runAnalyze()}
                className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition"
              >
                Analyze Target
              </button>
            </div>
            <div className="flex flex-wrap gap-1.5 text-[11px] font-mono">
              <span className="text-slate-500 py-1">Quick targets:</span>
              {["185.220.101.4", "91.240.118.172", "45.142.212.61", "10.20.4.0/24", "192.168.1.0/24", "104.244.72.115"].map((ip) => (
                <button
                  key={ip}
                  onClick={() => {
                    setQuery(ip);
                    runAnalyze(ip);
                  }}
                  className="px-2 py-0.5 rounded bg-slate-950 hover:bg-slate-800 border border-slate-800 text-cyan-300"
                >
                  {ip}
                </button>
              ))}
            </div>
            {inspectErr && <p className="text-xs text-rose-400">{inspectErr}</p>}
          </div>

          {analysis && (
            <div className="grid lg:grid-cols-3 gap-4">
              <div className="lg:col-span-2 soc-panel p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                  <div>
                    <p className="text-[11px] text-slate-500 uppercase tracking-wider">Target Intelligence</p>
                    <h3 className="text-xl font-bold font-mono text-slate-50">{analysis.cidr_normalized}</h3>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusBadge value={analysis.reputation} />
                    <StatusBadge value={analysis.classification} />
                    {analysis.is_blocked && <StatusBadge value="BLOCKED" />}
                  </div>
                </div>

                <div className="grid sm:grid-cols-2 md:grid-cols-3 gap-3 text-xs font-mono">
                  {[
                    ["IP Version", analysis.version],
                    ["Scope", analysis.scope],
                    ["Risk Score", `${analysis.risk_score} / 100`],
                    ["Network Addr", analysis.network_address],
                    ["Broadcast Addr", analysis.broadcast_address],
                    ["Netmask", analysis.netmask],
                    ["Wildcard Mask", analysis.wildcard_mask],
                    ["Host Range", `${analysis.first_host} – ${analysis.last_host}`],
                    ["Usable Hosts", analysis.usable_hosts],
                    ["ASN", analysis.asn],
                    ["Organization", analysis.org_name],
                    ["Geo Location", `${analysis.city}, ${analysis.country}`],
                    ["Reverse DNS", analysis.reverse_dns],
                  ].map(([k, v]) => (
                    <div key={String(k)} className="rounded-lg bg-slate-950/70 border border-slate-800/90 p-2.5">
                      <p className="text-[10px] text-slate-500">{k}</p>
                      <p className="text-slate-100 mt-0.5 truncate" title={String(v)}>{v}</p>
                    </div>
                  ))}
                </div>

                <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-[11px] font-mono">
                  <p className="text-slate-500 mb-1">Binary Representation</p>
                  <p className="text-emerald-400 break-all tracking-wider">{analysis.binary_representation}</p>
                </div>
              </div>

              <div className="space-y-4">
                <div className="soc-panel p-4 space-y-2.5">
                  <h4 className="text-xs font-semibold text-slate-50 uppercase tracking-wider flex items-center gap-1.5">
                    <Shield className="w-3.5 h-3.5 text-cyan-400" />
                    Matching Firewall Rules ({analysis.matched_rules.length})
                  </h4>
                  <div className="space-y-2 max-h-52 overflow-y-auto">
                    {analysis.matched_rules.map((r: any) => (
                      <div key={r.id} className="rounded bg-slate-950 border border-slate-800 p-2 text-[11px] font-mono space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-slate-50 truncate">{r.name}</span>
                          <StatusBadge value={r.action} />
                        </div>
                        <p className="text-slate-500">
                          Prio {r.priority} • {r.cidr} • {r.protocol}:{r.port_range}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="soc-panel p-4 space-y-2.5">
                  <h4 className="text-xs font-semibold text-slate-50 uppercase tracking-wider">
                    Recent Flows ({analysis.recent_flows.length})
                  </h4>
                  <div className="space-y-1.5 max-h-52 overflow-y-auto">
                    {analysis.recent_flows.map((f: any) => (
                      <div key={f.id} className="rounded bg-slate-950 border border-slate-800 p-2 text-[10px] font-mono flex items-center justify-between">
                        <div>
                          <p className="text-slate-200">{f.src_ip} → :{f.dst_port}</p>
                          <p className="text-slate-500">{f.protocol} • {f.timestamp.slice(11, 19)}</p>
                        </div>
                        <StatusBadge value={f.action} />
                      </div>
                    ))}
                    {analysis.recent_flows.length === 0 && (
                      <p className="text-xs text-slate-500 py-3 text-center">No flows recorded for this target.</p>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: THREAT INTELLIGENCE WATCHLIST */}
      {tab === "threats" && (
        <div className="space-y-4">
          <form onSubmit={addThreat} className="soc-panel p-4 grid sm:grid-cols-2 lg:grid-cols-6 gap-2.5 text-xs items-end">
            <div>
              <label className="block text-slate-400 mb-1">IP Address</label>
              <input required value={newIp.ip_address} onChange={(e) => setNewIp({ ...newIp, ip_address: e.target.value })} placeholder="203.0.113.42" className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-50 font-mono" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Classification</label>
              <select value={newIp.classification} onChange={(e) => setNewIp({ ...newIp, classification: e.target.value })} className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-50">
                {["SCANNER", "TOR_EXIT", "C2_NODE", "BOTNET", "BRUTE_FORCE", "PROXY", "KNOWN_SAFE"].map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Risk (0–100)</label>
              <input type="number" min={0} max={100} value={newIp.risk_score} onChange={(e) => setNewIp({ ...newIp, risk_score: Number(e.target.value) })} className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-50 font-mono" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Country</label>
              <input value={newIp.country} maxLength={4} onChange={(e) => setNewIp({ ...newIp, country: e.target.value.toUpperCase() })} className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-50 font-mono" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Notes</label>
              <input value={newIp.notes} onChange={(e) => setNewIp({ ...newIp, notes: e.target.value })} placeholder="Reason" className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-50" />
            </div>
            <button type="submit" className="inline-flex items-center justify-center gap-1.5 py-1.5 px-3 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold">
              <Plus className="w-3.5 h-3.5" /> Add IP
            </button>
          </form>

          <div className="soc-panel overflow-x-auto">
            <table className="w-full text-left text-[11px] font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 bg-slate-950/60">
                  <th className="py-2.5 px-3">IP Address</th>
                  <th className="py-2.5 px-3">Classification</th>
                  <th className="py-2.5 px-3">ASN / Org</th>
                  <th className="py-2.5 px-3">Geo</th>
                  <th className="py-2.5 px-3">Risk</th>
                  <th className="py-2.5 px-3">Hits</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {threats.map((t) => (
                  <tr key={t.id} className="hover:bg-slate-800/40">
                    <td className="py-2.5 px-3 text-cyan-300 font-semibold">{t.ip_address}</td>
                    <td className="py-2.5 px-3"><StatusBadge value={t.classification} /></td>
                    <td className="py-2.5 px-3 text-slate-300">{t.asn} • {t.org_name}</td>
                    <td className="py-2.5 px-3 text-slate-400">{t.city}, {t.country}</td>
                    <td className="py-2.5 px-3">
                      <div className="flex items-center gap-2">
                        <div className="w-14 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                          <div className={`h-full ${t.risk_score >= 70 ? "bg-rose-500" : t.risk_score >= 40 ? "bg-amber-400" : "bg-emerald-400"}`} style={{ width: `${t.risk_score}%` }} />
                        </div>
                        <span className="text-slate-50">{t.risk_score}</span>
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300">{t.hit_count}</td>
                    <td className="py-2.5 px-3"><StatusBadge value={t.is_blocked ? "BLOCKED" : "MONITORED"} /></td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap space-x-1.5">
                      <button
                        onClick={() => toggleBlock(t.id)}
                        className={`inline-flex items-center gap-1 px-2 py-1 rounded border text-[10px] ${
                          t.is_blocked
                            ? "border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/20"
                            : "border-rose-500/40 text-rose-300 hover:bg-rose-500/20"
                        }`}
                      >
                        {t.is_blocked ? <><CheckCircle2 className="w-3 h-3" /> Unblock</> : <><Ban className="w-3 h-3" /> Block</>}
                      </button>
                      <button onClick={() => deleteThreat(t.id)} className="p-1 text-slate-500 hover:text-rose-400">
                        <Trash2 className="w-3.5 h-3.5 inline" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: CIDR FIREWALL RULES */}
      {tab === "rules" && (
        <div className="space-y-4">
          <form onSubmit={addRule} className="soc-panel p-4 grid sm:grid-cols-2 lg:grid-cols-4 gap-2.5 text-xs items-end">
            <div>
              <label className="block text-slate-400 mb-1">Rule Name</label>
              <input required value={newRule.name} onChange={(e) => setNewRule({ ...newRule, name: e.target.value })} placeholder="DENY-Bad-Partner" className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-50" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">CIDR Block</label>
              <input required value={newRule.cidr} onChange={(e) => setNewRule({ ...newRule, cidr: e.target.value })} placeholder="203.0.113.0/24" className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-50 font-mono" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Protocol / Ports</label>
              <div className="flex gap-1.5">
                <select value={newRule.protocol} onChange={(e) => setNewRule({ ...newRule, protocol: e.target.value })} className="w-1/2 px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-50 font-mono">
                  {["ANY", "TCP", "UDP", "HTTPS", "DNS", "SSH", "gRPC"].map((p) => <option key={p} value={p}>{p}</option>)}
                </select>
                <input value={newRule.port_range} onChange={(e) => setNewRule({ ...newRule, port_range: e.target.value })} placeholder="443" className="w-1/2 px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-50 font-mono" />
              </div>
            </div>
            <div className="flex gap-1.5">
              <div className="flex-1">
                <label className="block text-slate-400 mb-1">Action</label>
                <select value={newRule.action} onChange={(e) => setNewRule({ ...newRule, action: e.target.value })} className="w-full px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-50">
                  {["ALLOW", "INSPECT", "DENY", "QUARANTINE"].map((a) => <option key={a} value={a}>{a}</option>)}
                </select>
              </div>
              <div className="flex-1">
                <label className="block text-slate-400 mb-1">Zone</label>
                <select value={newRule.zone} onChange={(e) => setNewRule({ ...newRule, zone: e.target.value })} className="w-full px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-50">
                  {["TRUSTED", "DMZ", "CORP", "DATA", "RESTRICTED", "UNTRUSTED"].map((z) => <option key={z} value={z}>{z}</option>)}
                </select>
              </div>
              <button type="submit" className="self-end px-3 py-1.5 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold">
                Add
              </button>
            </div>
          </form>

          <div className="soc-panel overflow-x-auto">
            <table className="w-full text-left text-[11px] font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 bg-slate-950/60">
                  <th className="py-2.5 px-3">Prio</th>
                  <th className="py-2.5 px-3">Rule Name</th>
                  <th className="py-2.5 px-3">CIDR</th>
                  <th className="py-2.5 px-3">Dir</th>
                  <th className="py-2.5 px-3">Proto:Ports</th>
                  <th className="py-2.5 px-3">Zone</th>
                  <th className="py-2.5 px-3">Action</th>
                  <th className="py-2.5 px-3">Hits</th>
                  <th className="py-2.5 px-3 text-right">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {rules.map((r) => (
                  <tr key={r.id} className={`hover:bg-slate-800/40 ${r.is_active ? "" : "opacity-50"}`}>
                    <td className="py-2.5 px-3 text-slate-400">{r.priority}</td>
                    <td className="py-2.5 px-3">
                      <p className="text-slate-50 font-semibold">{r.name}</p>
                      <p className="text-[10px] text-slate-500 font-sans">{r.description}</p>
                    </td>
                    <td className="py-2.5 px-3 text-cyan-300">{r.cidr}</td>
                    <td className="py-2.5 px-3 text-slate-400">{r.direction}</td>
                    <td className="py-2.5 px-3 text-slate-200">{r.protocol}:{r.port_range}</td>
                    <td className="py-2.5 px-3"><StatusBadge value={r.zone} /></td>
                    <td className="py-2.5 px-3"><StatusBadge value={r.action} /></td>
                    <td className="py-2.5 px-3 text-slate-300">{r.hit_count.toLocaleString()}</td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap space-x-1.5">
                      <button
                        onClick={() => toggleRule(r)}
                        className={`px-2 py-1 rounded border text-[10px] ${r.is_active ? "border-emerald-500/40 text-emerald-300" : "border-slate-700 text-slate-400"}`}
                      >
                        {r.is_active ? "ON" : "OFF"}
                      </button>
                      <button onClick={() => deleteRule(r.id)} className="p-1 text-slate-500 hover:text-rose-400">
                        <Trash2 className="w-3.5 h-3.5 inline" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
