import React, { useEffect, useState } from "react";
import { CheckCircle2, FolderLock, Lock, ShieldAlert, XCircle } from "lucide-react";
import { ApiError, apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { FactorBreakdown } from "../components/FactorBreakdown";
import { StatusBadge } from "../components/StatusBadge";
import { ResourceItem, TrustResult } from "../types";

interface AccessResponse {
  decision: "ALLOW" | "STEP-UP" | "DENY";
  access_granted: boolean;
  reason: string;
  effective_threshold: number;
  resource: ResourceItem;
  trust: TrustResult;
  matched_policies: string[];
}

export const ResourcesPage: React.FC = () => {
  const { token, simContext, openStepUp, refreshHeartbeat } = useAuth();
  const [resources, setResources] = useState<ResourceItem[]>([]);
  const [lastResult, setLastResult] = useState<AccessResponse | null>(null);
  const [requestingSlug, setRequestingSlug] = useState<string | null>(null);

  const loadResources = async () => {
    if (!token) return;
    const res = await apiRequest<{ resources: ResourceItem[] }>("/api/resources", {
      token,
      simContext,
    });
    setResources(res.resources);
  };

  useEffect(() => {
    loadResources();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, simContext]);

  const handleRequestAccess = async (slug: string) => {
    if (!token) return;
    setRequestingSlug(slug);
    try {
      const res = await apiRequest<AccessResponse>(`/api/resources/${slug}/access`, {
        method: "POST",
        token,
        simContext,
      });
      setLastResult(res);
      await refreshHeartbeat();
    } catch (err) {
      if (err instanceof ApiError) {
        const data = err.data as AccessResponse;
        if (data?.decision) {
          setLastResult(data);
          if (data.decision === "STEP-UP") {
            openStepUp(data.reason, () => {
              handleRequestAccess(slug);
            });
          }
        }
      }
    } finally {
      setRequestingSlug(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-50 flex items-center gap-2">
          <FolderLock className="w-6 h-6 text-cyan-400" />
          Protected Resource Access
        </h2>
        <p className="text-sm text-slate-400">
          Every resource request passes through PEP → PDP (RBAC + JSON policies) →
          Trust Engine → Resource Access Controller.
        </p>
      </div>

      {/* Decision Inspector */}
      {lastResult && (
        <div
          className={`rounded-xl border p-5 space-y-4 ${
            lastResult.decision === "ALLOW"
              ? "border-emerald-500/40 bg-emerald-950/20"
              : lastResult.decision === "STEP-UP"
              ? "border-amber-500/40 bg-amber-950/20"
              : "border-rose-500/40 bg-rose-950/20"
          }`}
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-3">
              {lastResult.decision === "ALLOW" ? (
                <CheckCircle2 className="w-6 h-6 text-emerald-400 mt-0.5" />
              ) : lastResult.decision === "STEP-UP" ? (
                <ShieldAlert className="w-6 h-6 text-amber-400 mt-0.5" />
              ) : (
                <XCircle className="w-6 h-6 text-rose-400 mt-0.5" />
              )}
              <div>
                <div className="flex items-center gap-2 flex-wrap">
                  <h3 className="text-base font-bold text-slate-50">
                    {lastResult.resource.name}
                  </h3>
                  <StatusBadge value={lastResult.decision} />
                  <StatusBadge value={lastResult.resource.sensitivity_level} />
                </div>
                <p className="text-sm text-slate-300 mt-1">{lastResult.reason}</p>
                <p className="text-xs text-slate-400 mt-1">
                  Trust Score:{" "}
                  <span className="font-mono font-bold text-slate-50">
                    {lastResult.trust?.score}
                  </span>{" "}
                  / Required Threshold:{" "}
                  <span className="font-mono font-bold text-slate-50">
                    {lastResult.effective_threshold}
                  </span>
                </p>
              </div>
            </div>
          </div>

          {lastResult.access_granted && lastResult.resource.content_preview && (
            <div className="rounded-lg bg-slate-950/80 border border-emerald-500/30 p-4">
              <p className="text-[11px] uppercase tracking-wider text-emerald-400 font-semibold mb-1">
                Decrypted Protected Resource Payload
              </p>
              <p className="text-sm text-slate-100 font-mono">
                {lastResult.resource.content_preview}
              </p>
            </div>
          )}

          {lastResult.trust?.factors && (
            <details className="text-xs">
              <summary className="cursor-pointer text-slate-300 hover:text-slate-50 font-medium">
                View Trust Engine Factor Breakdown
              </summary>
              <div className="mt-3">
                <FactorBreakdown factors={lastResult.trust.factors} />
              </div>
            </details>
          )}
        </div>
      )}

      {/* Resource Cards */}
      <div className="grid md:grid-cols-2 gap-4">
        {resources.map((res) => (
          <div
            key={res.slug}
            className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col justify-between gap-4"
          >
            <div>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h3 className="text-base font-semibold text-slate-50">{res.name}</h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Category: <span className="text-slate-200">{res.category}</span> •
                    Perm: <code className="text-cyan-400">{res.required_permission}</code>
                  </p>
                </div>
                <StatusBadge value={res.sensitivity_level} />
              </div>
              <p className="text-sm text-slate-300 mt-3">{res.description}</p>
            </div>

            <div className="flex items-center justify-between pt-3 border-t border-slate-800">
              <div className="text-xs text-slate-400">
                Required Trust:{" "}
                <span className="font-mono font-bold text-slate-200">
                  {res.effective_threshold}
                </span>
                {!res.rbac_allowed && (
                  <span className="ml-2 text-rose-400 inline-flex items-center gap-1">
                    <Lock className="w-3 h-3" /> RBAC Restricted
                  </span>
                )}
              </div>
              <button
                onClick={() => handleRequestAccess(res.slug)}
                disabled={requestingSlug === res.slug}
                className="px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition disabled:opacity-50"
              >
                {requestingSlug === res.slug ? "Evaluating..." : "Request Access"}
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
