/** Names shown on screen, in one place. */
export const DEPARTMENTS: Record<string, string> = {
  it_support: "IT Support",
  financial_support: "Financial Support",
  technical_support: "Technical Support",
};

export const roleName = (role?: string | null) =>
  role === "admin" ? "Admin" : DEPARTMENTS[role || ""] || role || "";

export const time = (iso?: string | null) => (iso ? new Date(iso).toLocaleString() : "—");
