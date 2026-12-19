import React from "react";

const STYLES: Record<string, string> = {
  ALLOW: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
  ACTIVE: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
  HEALTHY: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
  TRUSTED: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
  KNOWN_SAFE: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
  INTERNAL: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
  UP: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
  LOW: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
  LISTENING: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
  ESTABLISHED: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  INSPECT: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  MONITORED: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  "STEP-UP": "bg-amber-500/15 text-amber-400 border-amber-500/40",
  STEP_UP_REQUIRED: "bg-amber-500/15 text-amber-400 border-amber-500/40",
  RESTRICTED: "bg-amber-500/15 text-amber-400 border-amber-500/40",
  DEGRADED: "bg-amber-500/15 text-amber-400 border-amber-500/40",
  SUSPICIOUS: "bg-amber-500/15 text-amber-400 border-amber-500/40",
  EXPOSED: "bg-amber-500/15 text-amber-400 border-amber-500/40",
  MEDIUM: "bg-sky-500/15 text-sky-400 border-sky-500/40",
  HIGH: "bg-amber-500/15 text-amber-400 border-amber-500/40",
  CRITICAL: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  DENY: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  BLOCK: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  BLOCKED: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  DROP: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  QUARANTINE: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  ISOLATED: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  MALICIOUS: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  TERMINATED: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  TOR_EXIT: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  C2_NODE: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  BOTNET: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  SCANNER: "bg-amber-500/15 text-amber-400 border-amber-500/40",
  BRUTE_FORCE: "bg-rose-500/15 text-rose-400 border-rose-500/40",
  PROXY: "bg-purple-500/15 text-purple-300 border-purple-500/40",
  UNTRUSTED: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  DMZ: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
  CORP: "bg-indigo-500/15 text-indigo-300 border-indigo-500/40",
  DATA: "bg-purple-500/15 text-purple-300 border-purple-500/40",
};

export const StatusBadge: React.FC<{ value: string; className?: string }> = ({
  value,
  className = "",
}) => {
  const key = (value || "").toUpperCase();
  const style = STYLES[key] || "bg-slate-800/70 text-slate-300 border-slate-700";
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold border tracking-wide whitespace-nowrap ${style} ${className}`}
    >
      {key}
    </span>
  );
};
