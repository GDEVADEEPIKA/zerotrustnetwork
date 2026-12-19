import React, { useState } from "react";
import { CheckCircle2, Play, ShieldAlert, Swords, XCircle } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { StatusBadge } from "../components/StatusBadge";

const ALL_SCENARIOS = [
  { id: "brute_force", label: "1. Brute-Force Login" },
  { id: "totp_replay", label: "2. TOTP Replay / Guessing" },
  { id: "stolen_session", label: "3. Stolen Session (New Device/IP)" },
  { id: "privilege_escalation", label: "4. Privilege Escalation" },
  { id: "request_flood", label: "5. Request Flood Anomaly" },
  { id: "impossible_travel", label: "6. Impossible Travel" },
];

export const SimulationPage: React.FC = () => {
  const { token, simContext } = useAuth();
  const [selected, setSelected] = useState<string[]>(ALL_SCENARIOS.map((s) => s.id));
  const [report, setReport] = useState<any>(null);
  const [running, setRunning] = useState(false);

  const toggleScenario = (id: string) => {
    setSelected((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleRun = async () => {
    if (!token || selected.length === 0) return;
    setRunning(true);
    try {
      const res = await apiRequest("/api/simulation/run", {
        method: "POST",
        token,
        simContext,
        body: { scenarios: selected },
      });
      setReport(res);
    } finally {
      setRunning(false);
    }
  };

  const ztna = report?.summary?.ztna_on;
  const trad = report?.summary?.traditional_login_only;

  const chartData = report
    ? [
        {
          metric: "Detection Rate (%)",
          "ZTNA ON": ztna.detection_rate_pct,
          "Traditional Login-Only": trad.detection_rate_pct,
        },
        {
          metric: "Blocking Rate (%)",
          "ZTNA ON": ztna.blocking_rate_pct,
          "Traditional Login-Only": trad.blocking_rate_pct,
        },
        {
          metric: "False Positives (%)",
          "ZTNA ON": ztna.false_positive_rate_pct,
          "Traditional Login-Only": trad.false_positive_rate_pct,
        },
      ]
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-slate-50 flex items-center gap-2">
            <Swords className="w-6 h-6 text-cyan-400" />
            Controlled Attack Simulation & Evaluation
          </h2>
          <p className="text-sm text-slate-400">
            Executes isolated adversarial tests against this ZTNA engine and compares
            against Traditional Login-Only authentication.
          </p>
        </div>

        <button
          onClick={handleRun}
          disabled={running || selected.length === 0}
          className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg text-sm font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 disabled:opacity-50"
        >
          <Play className="w-4 h-4" />
          {running ? "Running Harness..." : "Run Attack Simulation"}
        </button>
      </div>

      {/* Scenario Selector */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <p className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
          Select Test Scenarios (Sandboxed Execution)
        </p>
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-xs">
          {ALL_SCENARIOS.map((sc) => (
            <label
              key={sc.id}
              className={`flex items-center gap-2.5 p-2.5 rounded-lg border cursor-pointer ${
                selected.includes(sc.id)
                  ? "bg-cyan-500/10 border-cyan-500/40 text-slate-50"
                  : "bg-slate-950/60 border-slate-800 text-slate-400"
              }`}
            >
              <input
                type="checkbox"
                checked={selected.includes(sc.id)}
                onChange={() => toggleScenario(sc.id)}
                className="rounded border-slate-700 bg-slate-900 text-cyan-500"
              />
              {sc.label}
            </label>
          ))}
        </div>
      </div>

      {report && (
        <>
          {/* KPIs */}
          <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-4">
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <p className="text-xs text-slate-400">Detection Rate (ZTNA)</p>
              <p className="text-2xl font-bold text-emerald-400 mt-1">
                {ztna.detection_rate_pct}%
              </p>
              <p className="text-[11px] text-slate-500">
                vs {trad.detection_rate_pct}% Login-Only
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <p className="text-xs text-slate-400">Blocking Rate (ZTNA)</p>
              <p className="text-2xl font-bold text-cyan-400 mt-1">
                {ztna.blocking_rate_pct}%
              </p>
              <p className="text-[11px] text-slate-500">
                vs {trad.blocking_rate_pct}% Login-Only
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <p className="text-xs text-slate-400">Avg Decision Time</p>
              <p className="text-2xl font-bold text-slate-50 mt-1">
                {ztna.avg_decision_time_ms} ms
              </p>
              <p className="text-[11px] text-slate-500">Per PEP/PDP check</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <p className="text-xs text-slate-400">False Positives</p>
              <p className="text-2xl font-bold text-emerald-400 mt-1">
                {ztna.false_positive_rate_pct}%
              </p>
              <p className="text-[11px] text-slate-500">
                Benign control ({report.benign_control.requests_tested} reqs)
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <p className="text-xs text-slate-400">Time-to-Terminate</p>
              <p className="text-2xl font-bold text-amber-400 mt-1">
                {ztna.avg_time_to_terminate_ms !== null
                  ? `${ztna.avg_time_to_terminate_ms} ms`
                  : "N/A"}
              </p>
              <p className="text-[11px] text-slate-500">Hijacked/abused sessions</p>
            </div>
          </div>

          {/* Comparison Chart */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h3 className="text-sm font-semibold text-slate-50 mb-4">
              ZTNA ON vs Traditional Login-Only Comparison
            </h3>
            <div className="h-72">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e5e5e5" />
                  <XAxis dataKey="metric" stroke="#737373" fontSize={12} />
                  <YAxis domain={[0, 100]} stroke="#737373" fontSize={12} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#f5f5f5",
                      borderColor: "#d4d4d4",
                      fontSize: "12px",
                    }}
                  />
                  <Legend />
                  <Bar dataKey="ZTNA ON" fill="#171717" radius={[6, 6, 0, 0]} />
                  <Bar
                    dataKey="Traditional Login-Only"
                    fill="#a3a3a3"
                    radius={[6, 6, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Scenario Results Table */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 bg-slate-900">
                  <th className="py-3 px-4">Scenario</th>
                  <th className="py-3 px-4">ZTNA ON Outcome</th>
                  <th className="py-3 px-4">Latency</th>
                  <th className="py-3 px-4">Traditional Login-Only</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {report.scenarios.map((sc: any) => (
                  <tr key={sc.id} className="align-top">
                    <td className="py-3 px-4">
                      <p className="font-semibold text-slate-50">{sc.name}</p>
                      <p className="text-slate-400 mt-0.5">{sc.description}</p>
                    </td>
                    <td className="py-3 px-4 space-y-1">
                      <div className="flex items-center gap-2">
                        {sc.ztna.blocked ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                            <CheckCircle2 className="w-3.5 h-3.5" /> Blocked
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-amber-400 font-semibold">
                            <ShieldAlert className="w-3.5 h-3.5" /> Alerted
                          </span>
                        )}
                        <StatusBadge value={sc.ztna.detected ? "ALLOW" : "DENY"} />
                      </div>
                      <p className="text-slate-300">{sc.ztna.outcome}</p>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-200 whitespace-nowrap">
                      <div>{sc.ztna.decision_time_ms} ms</div>
                      {sc.ztna.time_to_terminate_ms !== null && (
                        <div className="text-[11px] text-amber-400">
                          Term: {sc.ztna.time_to_terminate_ms} ms
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4 space-y-1">
                      <span className="inline-flex items-center gap-1 text-rose-400 font-semibold">
                        <XCircle className="w-3.5 h-3.5" />{" "}
                        {sc.traditional.blocked ? "Static RBAC Only" : "Unblocked"}
                      </span>
                      <p className="text-slate-400">{sc.traditional.outcome}</p>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
};
