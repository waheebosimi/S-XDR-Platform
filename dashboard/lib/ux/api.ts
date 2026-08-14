export const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";

export const LOCAL_OVERVIEW = {
  home: "/api/overview/home",
  endpoints: "/api/overview/endpoints",
  response: "/api/overview/response",
  cases: "/api/overview/cases",
  asset: (agent: string) => `/api/overview/assets/${encodeURIComponent(agent)}`,
  caseById: (id: string) => `/api/overview/cases/${encodeURIComponent(id)}`,
  auditIntent: "/api/audit/action-intent",
};