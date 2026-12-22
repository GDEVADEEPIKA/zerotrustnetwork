import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { ApiError, apiRequest } from "../api/client";
import { SessionInfo, SimContext, TrustResult, UserProfile } from "../types";

export function defaultFingerprintForUser(username: string): string {
  if (username === "admin") return "fp-admin-workstation";
  return `fp-${username}-laptop`;
}

const DEFAULT_SIM_CONTEXT: SimContext = {
  device_fingerprint: "fp-alice-laptop",
  ip_address: "", // empty = use the real network address
  geo_country: "IN",
  geo_lat: 12.9716,
  geo_lon: 77.5946,
  hour: null,
};

interface AuthContextValue {
  token: string | null;
  user: UserProfile | null;
  session: SessionInfo | null;
  trust: TrustResult | null;
  simContext: SimContext;
  setSimContext: React.Dispatch<React.SetStateAction<SimContext>>;
  stepUpOpen: boolean;
  stepUpReason: string;
  openStepUp: (reason: string, onSuccess?: () => void) => void;
  closeStepUp: () => void;
  completeStepUp: (code: string) => Promise<void>;
  setAuthenticatedSession: (payload: {
    access_token: string;
    user: UserProfile;
    session: SessionInfo;
    trust: TrustResult;
  }) => void;
  logout: () => Promise<void>;
  refreshHeartbeat: () => Promise<void>;
  lastHeartbeatAt: string | null;
  terminatedBanner: string | null;
  clearTerminatedBanner: () => void;
  refreshMe: () => Promise<void>;
  verifiedCount: number; // goes up after each new code, so screens can reload
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem("ztna_token"));
  const [user, setUser] = useState<UserProfile | null>(() => {
    const raw = localStorage.getItem("ztna_user");
    return raw ? JSON.parse(raw) : null;
  });
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [trust, setTrust] = useState<TrustResult | null>(null);
  const [simContext, setSimContext] = useState<SimContext>(() => {
    const rawUser = localStorage.getItem("ztna_user");
    if (rawUser) {
      const parsed = JSON.parse(rawUser);
      return {
        ...DEFAULT_SIM_CONTEXT,
        device_fingerprint: defaultFingerprintForUser(parsed.username),
      };
    }
    return DEFAULT_SIM_CONTEXT;
  });

  const [stepUpOpen, setStepUpOpen] = useState(false);
  const [stepUpReason, setStepUpReason] = useState("");
  const stepUpCallbackRef = useRef<(() => void) | undefined>(undefined);
  const [lastHeartbeatAt, setLastHeartbeatAt] = useState<string | null>(null);
  const [terminatedBanner, setTerminatedBanner] = useState<string | null>(null);

  const [verifiedCount, setVerifiedCount] = useState(0);

  const clearLocalAuth = useCallback((reason?: string) => {
    localStorage.removeItem("ztna_token");
    localStorage.removeItem("ztna_user");
    setToken(null);
    setUser(null);
    setSession(null);
    setTrust(null);
    setStepUpOpen(false);
    if (reason) setTerminatedBanner(reason);
  }, []);

  const openStepUp = useCallback((reason: string, onSuccess?: () => void) => {
    stepUpCallbackRef.current = onSuccess;
    setStepUpReason(reason);
    setStepUpOpen(true);
  }, []);

  const closeStepUp = useCallback(() => {
    setStepUpOpen(false);
    stepUpCallbackRef.current = undefined;
  }, []);

  const setAuthenticatedSession = useCallback(
    (payload: {
      access_token: string;
      user: UserProfile;
      session: SessionInfo;
      trust: TrustResult;
    }) => {
      localStorage.setItem("ztna_token", payload.access_token);
      localStorage.setItem("ztna_user", JSON.stringify(payload.user));
      setToken(payload.access_token);
      setUser(payload.user);
      setSession(payload.session);
      setTrust(payload.trust);
      setTerminatedBanner(null);
    },
    []
  );

  const refreshMe = useCallback(async () => {
    if (!token) return;
    try {
      const res = await apiRequest<{ user: UserProfile }>("/api/auth/me", { token });
      setUser(res.user);
    } catch {
      // the heartbeat handles signed-out sessions
    }
  }, [token]);

  useEffect(() => {
    const onStepUp = (event: Event) => {
      setStepUpReason((event as CustomEvent<string>).detail);
      setStepUpOpen(true);
    };
    window.addEventListener("ztna-step-up", onStepUp);
    return () => window.removeEventListener("ztna-step-up", onStepUp);
  }, []);

  const refreshHeartbeat = useCallback(async () => {
    if (!token) return;
    try {
      const res = await apiRequest<{
        session_status: SessionInfo["status"];
        action_required: string;
        reason: string;
        trust: TrustResult;
      }>("/api/session/heartbeat", {
        method: "POST",
        token,
        simContext,
      });

      setLastHeartbeatAt(new Date().toLocaleTimeString());
      setTrust(res.trust);
      setSession((prev) =>
        prev
          ? {
              ...prev,
              status: res.session_status,
              trust_score: res.trust.score,
            }
          : {
              id: "active",
              status: res.session_status,
              trust_score: res.trust.score,
              ip_address: simContext.ip_address,
              device_fingerprint: simContext.device_fingerprint,
            }
      );

      refreshMe();
      if (res.session_status === "TERMINATED") {
        clearLocalAuth(res.reason || "Session terminated by Continuous Session Manager.");
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        clearLocalAuth(
          err.data?.error || err.data?.reason || "Session terminated or expired."
        );
      }
    }
  }, [token, simContext, clearLocalAuth, refreshMe]);

  const completeStepUp = useCallback(
    async (code: string) => {
      if (!token) return;
      await apiRequest("/api/auth/step-up", {
        method: "POST",
        token,
        simContext,
        body: { code },
      });
      setStepUpOpen(false);
      setVerifiedCount((n) => n + 1);
      await refreshHeartbeat();
      if (stepUpCallbackRef.current) {
        const cb = stepUpCallbackRef.current;
        stepUpCallbackRef.current = undefined;
        cb();
      }
    },
    [token, simContext, refreshHeartbeat]
  );

  const logout = useCallback(async () => {
    if (token) {
      try {
        await apiRequest("/api/auth/logout", { method: "POST", token, simContext });
      } catch {
        // ignore errors on logout
      }
    }
    clearLocalAuth();
  }, [token, simContext, clearLocalAuth]);

  // Hydrate session on mount if token exists
  useEffect(() => {
    if (!token) return;
    apiRequest<{ user: UserProfile; session: SessionInfo }>("/api/auth/me", {
      token,
      simContext,
    })
      .then((res) => {
        setUser(res.user);
        setSession(res.session);
      })
      .catch(() => {
        clearLocalAuth();
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);

  // Continuous Authentication Heartbeat every 15 seconds
  useEffect(() => {
    if (!token) return;
    const timer = setInterval(() => {
      refreshHeartbeat();
    }, 15000);
    return () => clearInterval(timer);
  }, [token, refreshHeartbeat]);

  return (
    <AuthContext.Provider
      value={{
        token,
        user,
        session,
        trust,
        simContext,
        setSimContext,
        stepUpOpen,
        stepUpReason,
        openStepUp,
        closeStepUp,
        completeStepUp,
        setAuthenticatedSession,
        logout,
        refreshHeartbeat,
        lastHeartbeatAt,
        terminatedBanner,
        clearTerminatedBanner: () => setTerminatedBanner(null),
        refreshMe,
        verifiedCount,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
