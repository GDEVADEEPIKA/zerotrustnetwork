import { SimContext } from "../types";

const API_BASE = import.meta.env.VITE_API_BASE || "";

export class ApiError extends Error {
  status: number;
  data: any;
  constructor(message: string, status: number, data: any) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

export async function apiRequest<T = any>(
  path: string,
  options: {
    method?: string;
    body?: any;
    token?: string | null;
    simContext?: SimContext;
  } = {}
): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (options.token) {
    headers["Authorization"] = `Bearer ${options.token}`;
  }
  if (options.simContext) {
    headers["X-Device-Fingerprint"] = options.simContext.device_fingerprint;
    if (options.simContext.ip_address) {
      headers["X-Simulated-IP"] = options.simContext.ip_address;
    }
    headers["X-Simulated-Country"] = options.simContext.geo_country;
    headers["X-Simulated-Lat"] = String(options.simContext.geo_lat);
    headers["X-Simulated-Lon"] = String(options.simContext.geo_lon);
    if (options.simContext.hour !== null && options.simContext.hour !== undefined) {
      headers["X-Simulated-Hour"] = String(options.simContext.hour);
    }
  }

  const res = await fetch(`${API_BASE}${path}`, {
    method: options.method || "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const text = await res.text();
  let data: any = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }

  if (!res.ok) {
    if (data.step_up_required) {
      // Any screen can hit this; AuthContext opens the code box
      window.dispatchEvent(new CustomEvent("ztna-step-up", { detail: data.error || data.reason }));
    }
    throw new ApiError(
      data.error || data.reason || `Request failed (${res.status})`,
      res.status,
      data
    );
  }
  return data as T;
}
