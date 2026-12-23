import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Mail,
  QrCode,
  ShieldCheck,
  User,
  UserPlus,
} from "lucide-react";
import { ApiError, apiRequest } from "../api/client";
import { defaultFingerprintForUser, useAuth } from "../context/AuthContext";

interface EnrollmentData {
  already_enrolled: boolean;
  qr_code_data_uri?: string;
  provisioning_uri?: string;
  manual_key?: string;
}

interface RegisterRoleOption {
  id: number;
  name: string;
  label: string;
  description: string;
}

export const LoginPage: React.FC = () => {
  const navigate = useNavigate();
  const {
    setAuthenticatedSession,
    simContext,
    setSimContext,
    terminatedBanner,
    clearTerminatedBanner,
  } = useAuth();

  const [mode, setMode] = useState<"login" | "register">("login");
  const [step, setStep] = useState<"credentials" | "totp">("credentials");
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("Demo@1234");
  const [showPassword, setShowPassword] = useState(false);
  const [useTrustedDevice, setUseTrustedDevice] = useState(true);

  const [preAuthToken, setPreAuthToken] = useState("");
  const [mfaEnrolled, setMfaEnrolled] = useState(true);
  const [enrollment, setEnrollment] = useState<EnrollmentData | null>(null);
  const [totpCode, setTotpCode] = useState("");

  // Request Access (self-registration) state
  const [roleOptions, setRoleOptions] = useState<RegisterRoleOption[]>([
    { id: 0, name: "it_developer", label: "IT Developer", description: "" },
    { id: 0, name: "technical_support", label: "Technical Support", description: "" },
    { id: 0, name: "developer", label: "Developer", description: "" },
    { id: 0, name: "test", label: "Test", description: "" },
  ]);
  const [regForm, setRegForm] = useState({
    full_name: "",
    username: "",
    email: "",
    requested_role: "developer",
    password: "",
    confirm_password: "",
  });
  const [regSuccess, setRegSuccess] = useState<string | null>(null);

  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    apiRequest<{ roles: RegisterRoleOption[] }>("/api/auth/roles")
      .then((res) => {
        if (res.roles?.length) setRoleOptions(res.roles);
      })
      .catch(() => {
        // Fallback options already populated
      });
  }, []);

  const activeContext = {
    ...simContext,
    device_fingerprint: useTrustedDevice
      ? defaultFingerprintForUser(username.trim())
      : "unregistered-byod-device",
  };

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    clearTerminatedBanner();
    setLoading(true);
    try {
      setSimContext(activeContext);
      const res = await apiRequest<{
        status: string;
        pre_auth_token: string;
        mfa_enrolled: boolean;
        enrollment?: EnrollmentData;
      }>("/api/auth/login", {
        method: "POST",
        simContext: activeContext,
        body: { username: username.trim(), password },
      });

      setPreAuthToken(res.pre_auth_token);
      setMfaEnrolled(res.mfa_enrolled);
      setEnrollment(res.enrollment || null);
      setStep("totp");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Login failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleRegisterSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setRegSuccess(null);
    if (regForm.password !== regForm.confirm_password) {
      setError("Password and confirm password do not match.");
      return;
    }
    setLoading(true);
    try {
      const res = await apiRequest<{ message: string; status: string }>(
        "/api/auth/register",
        {
          method: "POST",
          simContext: activeContext,
          body: regForm,
        }
      );
      setRegSuccess(res.message);
      setRegForm({
        full_name: "",
        username: "",
        email: "",
        requested_role: "developer",
        password: "",
        confirm_password: "",
      });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Access request failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleTotpSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<{
        access_token: string;
        user: any;
        session: any;
        trust: any;
      }>("/api/auth/totp/verify", {
        method: "POST",
        simContext: activeContext,
        body: { pre_auth_token: preAuthToken, code: totpCode.trim() },
      });
      setAuthenticatedSession(res);
      navigate(res.user.role === "admin" ? "/network" : "/dashboard");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "TOTP verification failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
      <div className="w-full max-w-4xl grid md:grid-cols-5 gap-6 items-stretch">
        {/* Left Info Panel */}
        <div className="md:col-span-2 rounded-2xl border border-slate-800 bg-gradient-to-br from-slate-900 to-slate-950 p-6 flex flex-col justify-between">
          <div>
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 text-xs font-semibold mb-4">
              <ShieldCheck className="w-4 h-4" />
              Policy-Driven ZTNA
            </div>
            <h1 className="text-2xl font-bold text-slate-50 leading-tight">
              Zero Trust Network Access Console
            </h1>
            <p className="mt-2 text-sm text-slate-400">
              “Never Trust, Always Verify.” Every request and active session is
              evaluated continuously via RBAC, dynamic trust scoring, and RFC 6238
              TOTP step-up authentication.
            </p>
          </div>

          <div className="mt-6 rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs space-y-2">
            <p className="font-semibold text-slate-200 uppercase tracking-wider text-[11px]">
              Demo Accounts (Password: <code className="text-cyan-400">Demo@1234</code>)
            </p>
            <div className="grid grid-cols-2 gap-1.5 text-slate-400">
              {["admin", "alice", "bob", "carol", "dave"].map((u) => (
                <button
                  key={u}
                  type="button"
                  onClick={() => {
                    setUsername(u);
                    setPassword("Demo@1234");
                    setStep("credentials");
                    setError(null);
                  }}
                  className="text-left px-2 py-1 rounded bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300"
                >
                  <span className="font-semibold text-slate-50">{u}</span>{" "}
                  <span className="text-slate-500">
                    ({u === "alice" ? "emp" : u === "bob" ? "fin" : u === "dave" ? "eng" : u})
                  </span>
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Right Auth Form */}
        <div className="md:col-span-3 rounded-2xl border border-slate-800 bg-slate-900/80 p-6 sm:p-8 flex flex-col justify-center">
          {terminatedBanner && (
            <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-rose-500/40 bg-rose-950/40 p-3 text-xs text-rose-300">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
              <div>
                <p className="font-semibold">Session Terminated</p>
                <p>{terminatedBanner}</p>
              </div>
            </div>
          )}

          {step === "credentials" && (
            <div className="mb-5 grid grid-cols-2 gap-1 rounded-lg bg-slate-950 p-1 border border-slate-800">
              <button
                type="button"
                onClick={() => {
                  setMode("login");
                  setError(null);
                  setRegSuccess(null);
                }}
                className={`py-2 rounded-md text-xs font-semibold transition ${
                  mode === "login"
                    ? "bg-cyan-500 text-slate-950"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode("register");
                  setError(null);
                  setRegSuccess(null);
                }}
                className={`py-2 rounded-md text-xs font-semibold transition inline-flex items-center justify-center gap-1.5 ${
                  mode === "register"
                    ? "bg-cyan-500 text-slate-950"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <UserPlus className="w-3.5 h-3.5" />
                Request Access
              </button>
            </div>
          )}

          {step === "credentials" && mode === "register" ? (
            <form onSubmit={handleRegisterSubmit} className="space-y-3">
              <div>
                <h2 className="text-xl font-bold text-slate-50">Request Access</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  New accounts start as <code className="text-amber-400">PENDING</code> until an Admin approves your request.
                </p>
              </div>

              <div className="grid sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-400 mb-1">
                    Full Name
                  </label>
                  <input
                    type="text"
                    required
                    placeholder="e.g. Priya Sharma"
                    value={regForm.full_name}
                    onChange={(e) => setRegForm({ ...regForm, full_name: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-50 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-400 mb-1">
                    Username
                  </label>
                  <input
                    type="text"
                    required
                    placeholder="e.g. priya.s"
                    value={regForm.username}
                    onChange={(e) => setRegForm({ ...regForm, username: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-50 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              <div className="grid sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-400 mb-1">
                    Email
                  </label>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
                    <input
                      type="email"
                      required
                      placeholder="name@company.com"
                      value={regForm.email}
                      onChange={(e) => setRegForm({ ...regForm, email: e.target.value })}
                      className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-50 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-400 mb-1">
                    Requested Role
                  </label>
                  <select
                    value={regForm.requested_role}
                    onChange={(e) => setRegForm({ ...regForm, requested_role: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-50 focus:outline-none focus:border-cyan-500"
                  >
                    {roleOptions.map((r) => (
                      <option key={r.name} value={r.name}>
                        {r.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="grid sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-400 mb-1">
                    Password
                  </label>
                  <input
                    type={showPassword ? "text" : "password"}
                    required
                    placeholder="Abc@1234"
                    value={regForm.password}
                    onChange={(e) => setRegForm({ ...regForm, password: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-50 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-400 mb-1">
                    Confirm Password
                  </label>
                  <input
                    type={showPassword ? "text" : "password"}
                    required
                    placeholder="Repeat password"
                    value={regForm.confirm_password}
                    onChange={(e) => setRegForm({ ...regForm, confirm_password: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-50 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              <p className="text-[11px] text-slate-500">
                Password must be 8+ chars with uppercase, lowercase, number, and symbol.
              </p>

              {error && (
                <div className="text-xs text-rose-300 bg-rose-950/40 border border-rose-500/30 rounded-lg p-3">
                  {error}
                </div>
              )}

              {regSuccess && (
                <div className="flex items-start gap-2 text-xs text-emerald-300 bg-emerald-950/40 border border-emerald-500/30 rounded-lg p-3">
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
                  <span>{regSuccess}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition disabled:opacity-50"
              >
                {loading ? "Submitting Request..." : "Submit Access Request"}
              </button>
            </form>
          ) : step === "credentials" ? (
            <form onSubmit={handlePasswordSubmit} className="space-y-4">
              <div>
                <h2 className="text-xl font-bold text-slate-50">Sign In</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Step 1 of 2: Verify primary identity credentials
                </p>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1">
                  Username
                </label>
                <div className="relative">
                  <User className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                  <input
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-50 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1">
                  Password
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                  <input
                    type={showPassword ? "text" : "password"}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full pl-9 pr-10 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-50 focus:outline-none focus:border-cyan-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    className="absolute right-3 top-3 text-slate-500 hover:text-slate-300"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <label className="flex items-center gap-2 text-xs text-slate-300 pt-1 cursor-pointer">
                <input
                  type="checkbox"
                  checked={useTrustedDevice}
                  onChange={(e) => setUseTrustedDevice(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-950 text-cyan-500"
                />
                Sign in from registered corporate device (
                <code className="text-cyan-400">
                  {defaultFingerprintForUser(username.trim())}
                </code>
                )
              </label>

              {error && (
                <div className="text-xs text-rose-300 bg-rose-950/40 border border-rose-500/30 rounded-lg p-3">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition disabled:opacity-50"
              >
                {loading ? "Verifying..." : "Continue to TOTP MFA"}
              </button>
            </form>
          ) : (
            <form onSubmit={handleTotpSubmit} className="space-y-4">
              <div>
                <h2 className="text-xl font-bold text-slate-50 flex items-center gap-2">
                  <QrCode className="w-5 h-5 text-cyan-400" />
                  {mfaEnrolled ? "TOTP Verification" : "First-Time TOTP Enrollment"}
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Step 2 of 2: {mfaEnrolled
                    ? "Scan the QR code below (or use the key) in Google Authenticator / Authy, then enter the 6-digit code."
                    : "Scan the QR code below in Google Authenticator / Authy, then enter your first 6-digit code."}
                </p>
              </div>

              {enrollment?.qr_code_data_uri && (
                <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 flex flex-col sm:flex-row items-center gap-4">
                  <img
                    src={enrollment.qr_code_data_uri}
                    alt="TOTP Enrollment QR Code"
                    className="w-36 h-36 rounded-lg bg-white p-1.5 shrink-0"
                  />
                  <div className="text-xs space-y-2 min-w-0">
                    <p className="text-slate-300 font-medium">
                      Manual Authenticator Key:
                    </p>
                    <code className="block break-all bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-cyan-400 font-mono">
                      {enrollment.manual_key}
                    </code>
                    <p className="text-slate-500">
                      RFC 6238 SHA-1, 30s period, ±1 step window with replay protection.
                    </p>
                  </div>
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1">
                  6-Digit TOTP Code
                </label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                  <input
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    required
                    autoFocus
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ""))}
                    placeholder="000000"
                    className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-50 font-mono tracking-widest focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              {error && (
                <div className="text-xs text-rose-300 bg-rose-950/40 border border-rose-500/30 rounded-lg p-3">
                  {error}
                </div>
              )}

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setStep("credentials");
                    setTotpCode("");
                    setError(null);
                  }}
                  className="px-4 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-300"
                >
                  Back
                </button>
                <button
                  type="submit"
                  disabled={loading || totpCode.length !== 6}
                  className="flex-1 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition disabled:opacity-50"
                >
                  {loading ? "Verifying Code..." : "Verify & Start ZTNA Session"}
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
};
