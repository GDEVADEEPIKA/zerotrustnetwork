import React from "react";
import { PolarAngleAxis, RadialBar, RadialBarChart, ResponsiveContainer } from "recharts";
import { StatusBadge } from "./StatusBadge";

interface TrustGaugeProps {
  score: number;
  decision: string;
}

export const TrustGauge: React.FC<TrustGaugeProps> = ({ score, decision }) => {
  const clamped = Math.max(0, Math.min(100, score));
  const fill =
    clamped >= 70 ? "#171717" : clamped >= 40 ? "#525252" : "#a3a3a3";

  const data = [{ name: "Trust", value: clamped, fill }];

  return (
    <div className="flex flex-col items-center justify-center">
      <div className="relative w-52 h-44">
        <ResponsiveContainer width="100%" height="100%">
          <RadialBarChart
            cx="50%"
            cy="58%"
            innerRadius="70%"
            outerRadius="100%"
            barSize={16}
            data={data}
            startAngle={210}
            endAngle={-30}
          >
            <PolarAngleAxis type="number" domain={[0, 100]} angleAxisId={0} tick={false} />
            <RadialBar
              background={{ fill: "#e5e5e5" }}
              dataKey="value"
              cornerRadius={10}
            />
          </RadialBarChart>
        </ResponsiveContainer>
        <div className="absolute inset-0 flex flex-col items-center justify-center pt-4 pointer-events-none">
          <span className="text-4xl font-bold tracking-tight text-slate-50">{clamped}</span>
          <span className="text-xs uppercase tracking-widest text-slate-400">
            Trust / 100
          </span>
        </div>
      </div>
      <div className="flex items-center gap-2 -mt-2">
        <StatusBadge value={decision} />
        <span className="text-xs text-slate-400">
          {clamped >= 70
            ? "Trusted Posture"
            : clamped >= 40
            ? "Step-Up Required"
            : "Access Denied"}
        </span>
      </div>
    </div>
  );
};
