import React from "react";
import { Check } from "lucide-react";

/** Red tick: this user's trust is below a resource minimum. */
export const LowTrustMark: React.FC = () => (
  <span title="Trust score is below a resource minimum" className="inline-flex items-center gap-0.5 text-[#dc2626] font-semibold">
    <Check className="w-4 h-4" strokeWidth={3} />
    Low trust
  </span>
);
