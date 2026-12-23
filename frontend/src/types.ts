export type Decision = "ALLOW" | "STEP-UP" | "DENY";
export type SessionStatus = "ACTIVE" | "STEP_UP_REQUIRED" | "RESTRICTED" | "TERMINATED";
export type SensitivityLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface TrustFactor {
  key: string;
  label: string;
  penalty: number;
  active: boolean;
  detail: string;
}

export interface TrustResult {
  score: number;
  previous_score: number;
  decision: Decision;
  device_trusted: boolean;
  impossible_travel: boolean;
  token_reused: boolean;
  factors: TrustFactor[];
}

export type UserApprovalStatus = "PENDING" | "APPROVED" | "REJECTED" | "REVOKED";

export interface UserProfile {
  id: number;
  username: string;
  full_name?: string;
  email: string;
  role: string;
  requested_role?: string | null;
  status?: UserApprovalStatus;
  registered_ip?: string | null;
  reviewed_at?: string | null;
  rejection_reason?: string | null;
  permissions: string[];
  is_active: boolean;
  is_locked: boolean;
  normal_hours_start: number;
  normal_hours_end: number;
  baseline_ip: string;
  baseline_country: string;
}

export interface SessionInfo {
  id: string;
  status: SessionStatus;
  trust_score: number;
  ip_address: string;
  geo_country?: string;
  device_fingerprint: string;
  last_activity_at?: string;
  expires_at?: string;
}

export interface SimContext {
  device_fingerprint: string;
  ip_address: string;
  geo_country: string;
  geo_lat: number;
  geo_lon: number;
  hour: number | null;
}

export interface ResourceItem {
  id: number;
  name: string;
  slug: string;
  category: string;
  sensitivity_level: SensitivityLevel;
  required_permission: string;
  min_trust_offset: number;
  effective_threshold: number;
  description: string;
  rbac_allowed: boolean;
  policy_allowed: boolean;
  policy_reason: string;
  content_preview?: string;
}
