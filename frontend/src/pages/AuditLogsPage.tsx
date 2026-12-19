import React, { useEffect, useState } from "react";
import { Download, FileSearch, Search } from "lucide-react";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { StatusBadge } from "../components/StatusBadge";

export const AuditLogsPage: React.FC = () => {
  const { token, simContext } = useAuth();
  const [logs, setLogs] = useState<any[]>([]);
  const [search, setSearch] = useState("");
  const [decision, setDecision] = useState("");
  const [eventType, setEventType] = useState("");

  const loadLogs = async () => {
    if (!token) return;
    const params = new URLSearchParams();
    if (search.trim()) params.set("search", search.trim());
    if (decision) params.set("decision", decision);
    if (eventType) params.set("event_type", eventType);
    const res = await apiRequest<{ logs: any[] }>(
      `/api/audit/logs?${params.toString()}`,
      { token, simContext }
    );
    setLogs(res.logs || []);
  };

  useEffect(() => {
    loadLogs();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, decision, eventType]);

  const handleExport = async (format: "csv" | "json") => {
    if (!token) return;
    const params = new URLSearchParams({ format });
    if (search.trim()) params.set("search", search.trim());
    if (decision) params.set("decision", decision);
    if (eventType) params.set("event_type", eventType);

    const res = await fetch(`/api/audit/export?${params.toString()}`, {
      headers: {
        Authorization: `Bearer ${token}`,
        "X-Device-Fingerprint": simContext.device_fingerprint,
      },
    });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `ztna_audit_logs.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-slate-50 flex items-center gap-2">
            <FileSearch className="w-6 h-6 text-cyan-400" />
            Centralized Audit Log Viewer
          </h2>
          <p className="text-sm text-slate-400">
            Sanitized telemetry — passwords, TOTP secrets, and tokens are strictly redacted.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => handleExport("csv")}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
          >
            <Download className="w-3.5 h-3.5" /> Export CSV
          </button>
          <button
            onClick={() => handleExport("json")}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
          >
            <Download className="w-3.5 h-3.5" /> Export JSON
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-wrap items-center gap-3 text-xs">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            placeholder="Search username, resource, reason..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && loadLogs()}
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
          />
        </div>
        <select
          value={decision}
          onChange={(e) => setDecision(e.target.value)}
          className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
        >
          <option value="">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="STEP-UP">STEP-UP</option>
          <option value="DENY">DENY</option>
        </select>
        <select
          value={eventType}
          onChange={(e) => setEventType(e.target.value)}
          className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
        >
          <option value="">All Events</option>
          <option value="LOGIN_SUCCESS">LOGIN_SUCCESS</option>
          <option value="LOGIN_FAILED">LOGIN_FAILED</option>
          <option value="TOTP_FAILED">TOTP_FAILED</option>
          <option value="RESOURCE_ACCESS">RESOURCE_ACCESS</option>
          <option value="PRIVILEGE_MISUSE">PRIVILEGE_MISUSE</option>
          <option value="STEP_UP_VERIFIED">STEP_UP_VERIFIED</option>
          <option value="SESSION_RESTRICTED">SESSION_RESTRICTED</option>
          <option value="SESSION_TERMINATED">SESSION_TERMINATED</option>
        </select>
        <button
          onClick={loadLogs}
          className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold"
        >
          Filter
        </button>
      </div>

      {/* Audit Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400 bg-slate-900">
              <th className="py-3 px-4">Timestamp</th>
              <th className="py-3 px-4">User</th>
              <th className="py-3 px-4">Event Type</th>
              <th className="py-3 px-4">Resource</th>
              <th className="py-3 px-4">Decision</th>
              <th className="py-3 px-4">Trust Delta</th>
              <th className="py-3 px-4">Reason</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {logs.map((row) => (
              <tr key={row.id} className="hover:bg-slate-800/30">
                <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                  {new Date(row.timestamp).toLocaleString()}
                </td>
                <td className="py-2.5 px-4 font-semibold text-slate-50">
                  {row.username}
                </td>
                <td className="py-2.5 px-4 font-mono text-cyan-300">
                  {row.event_type}
                </td>
                <td className="py-2.5 px-4 font-mono text-slate-300">
                  {row.resource_slug || "—"}
                </td>
                <td className="py-2.5 px-4">
                  <StatusBadge value={row.decision} />
                </td>
                <td className="py-2.5 px-4 font-mono whitespace-nowrap">
                  {row.trust_score_after !== null && row.trust_score_after !== undefined ? (
                    <span>
                      {row.trust_score_before} → {row.trust_score_after}{" "}
                      <span
                        className={
                          row.trust_delta < 0
                            ? "text-rose-400"
                            : row.trust_delta > 0
                            ? "text-emerald-400"
                            : "text-slate-500"
                        }
                      >
                        ({row.trust_delta >= 0 ? `+${row.trust_delta}` : row.trust_delta})
                      </span>
                    </span>
                  ) : (
                    "—"
                  )}
                </td>
                <td className="py-2.5 px-4 text-slate-300 max-w-md">{row.reason}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
