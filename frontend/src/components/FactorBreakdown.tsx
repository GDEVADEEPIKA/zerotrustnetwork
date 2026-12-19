import React from "react";
import { AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";
import { TrustFactor } from "../types";

export const FactorBreakdown: React.FC<{ factors: TrustFactor[] }> = ({ factors }) => {
  return (
    <div className="space-y-2.5">
      {factors.map((f) => {
        const isPenalty = f.active && f.penalty < 0;
        return (
          <div
            key={f.key}
            className={`flex items-start justify-between gap-3 p-3 rounded-lg border ${
              isPenalty
                ? f.penalty <= -25
                  ? "bg-rose-950/30 border-rose-500/30"
                  : "bg-amber-950/25 border-amber-500/30"
                : "bg-slate-900/70 border-slate-800"
            }`}
          >
            <div className="flex items-start gap-2.5">
              {isPenalty ? (
                f.penalty <= -25 ? (
                  <ShieldAlert className="w-4 h-4 text-rose-400 mt-0.5 shrink-0" />
                ) : (
                  <AlertTriangle className="w-4 h-4 text-amber-400 mt-0.5 shrink-0" />
                )
              ) : (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" />
              )}
              <div>
                <p className="text-sm font-medium text-slate-100">{f.label}</p>
                <p className="text-xs text-slate-400 mt-0.5">{f.detail}</p>
              </div>
            </div>
            <span
              className={`text-sm font-mono font-semibold shrink-0 ${
                isPenalty
                  ? f.penalty <= -25
                    ? "text-rose-400"
                    : "text-amber-400"
                  : "text-emerald-400"
              }`}
            >
              {f.penalty < 0 ? f.penalty : "0"}
            </span>
          </div>
        );
      })}
    </div>
  );
};
