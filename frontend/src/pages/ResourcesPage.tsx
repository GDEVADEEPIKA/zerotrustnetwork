import React, { useCallback, useEffect, useState } from "react";
import { ApiError, apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { roleName } from "../labels";

const BOX = "rounded-xl border border-slate-800 bg-slate-900/70 p-5";
const DEMO_OTHER_IP = "203.0.113.9";

export const ResourcesPage: React.FC = () => {
  const { token, simContext, openStepUp, refreshMe, verifiedCount } = useAuth();
  const [resources, setResources] = useState<any[]>([]);
  const [result, setResult] = useState<any>(null);
  const [otherIp, setOtherIp] = useState(false);
  const [resourceId, setResourceId] = useState("");

  const load = useCallback(async () => {
    try {
      const res = await apiRequest("/api/resources", { token, simContext });
      setResources(res.resources);
    } catch {
      // a code request opens its own box
    }
  }, [token, simContext]);

  useEffect(() => {
    load();
  }, [load, verifiedCount]);

  const open = async (slug: string) => {
    // The pretend IP is used for this one request only
    const context = otherIp ? { ...simContext, ip_address: DEMO_OTHER_IP } : simContext;
    try {
      setResult(await apiRequest(`/api/resources/${slug}/access`, { method: "POST", token, simContext: context }));
    } catch (err) {
      if (!(err instanceof ApiError)) return;
      setResult(err.data?.decision ? err.data : { decision: "DENY", reason: err.message });
      if (err.data?.reason_code === "UNUSUAL_ACTIVITY") openStepUp(err.data.reason);
    }
    await refreshMe();
    await load();
  };

  return (
    <div className="space-y-5">
      <h2 className="text-2xl font-bold text-slate-50">Resources</h2>

      {result && (
        <div className={`${BOX} ${result.decision === "ALLOW" ? "" : "border-[#dc2626]"}`}>
          <p className={`font-bold ${result.decision === "ALLOW" ? "text-slate-50" : "text-[#dc2626]"}`}>
            {result.decision === "ALLOW" ? "Allowed" : result.decision === "STEP_UP" ? "Code needed" : "Blocked"}
            {result.resource ? `: ${result.resource.name}` : ""}
          </p>
          <p className="text-sm text-slate-400">{result.reason || result.error}</p>
          {result.resource?.content_preview && <p className="mt-2 text-sm font-mono">{result.resource.content_preview}</p>}
        </div>
      )}

      <div className="grid md:grid-cols-3 gap-3">
        {resources.map((r) => (
          <div key={r.slug} className={`${BOX} flex flex-col gap-3`}>
            <div className="flex-1">
              <p className="font-semibold text-slate-50">{r.name}</p>
              <p className="text-xs text-slate-500">{roleName(r.department)} · needs trust {r.required_trust_score}</p>
            </div>
            <button onClick={() => open(r.slug)} className="py-2 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold">Open</button>
          </div>
        ))}
      </div>

      <div className={`${BOX} space-y-3 text-xs`}>
        <p className="font-semibold text-slate-50">Demo tests</p>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={otherIp} onChange={(e) => setOtherIp(e.target.checked)} />
          Pretend I am on a different IP address (costs 10 trust points)
        </label>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (resourceId.trim()) open(resourceId.trim());
          }}
          className="flex flex-wrap gap-2"
        >
          <input value={resourceId} onChange={(e) => setResourceId(e.target.value)} placeholder="Open by resource ID" className="px-2 py-1 rounded bg-slate-950 border border-slate-700" />
          <button type="submit" className="px-3 py-1 rounded border border-slate-700">Try to open</button>
        </form>
      </div>
    </div>
  );
};
