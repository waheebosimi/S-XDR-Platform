import { json, maybeCoreGet, nowIso } from "../../_lib/core";
import { ensureAssetSeed, listAssetStates } from "../../_lib/security-state";

function pickList(res: any, keys: string[]) {
  for (const key of keys) {
    if (Array.isArray(res?.[key])) return res[key];
  }
  return [];
}

function endpointNameOf(item: any): string {
  return String(item?.agent || item?.agent_name || item?.name || item?.id || item?.hostname || "").trim();
}

function endpointIpOf(item: any): string {
  return String(item?.ip || item?.ip_address || item?.address || item?.agent_ip || "").trim();
}

function computeHealthScore(maxSeverity: number, openCases: number, containmentStatus: string) {
  let score = 100;
  score -= Math.min(55, Math.max(0, Number(maxSeverity || 0) * 6));
  score -= Math.min(25, Number(openCases || 0) * 8);
  if (containmentStatus === "isolated") score -= 12;
  if (containmentStatus === "restricted") score -= 8;
  return Math.max(5, Math.min(100, score));
}

export async function GET() {
  const [agentsRes, casesRes, alertsRes] = await Promise.all([
    maybeCoreGet("/wazuh/agents"),
    maybeCoreGet("/cases/latest?limit=300"),
    maybeCoreGet("/wazuh/alerts/latest?view=summary&limit=300"),
  ]);

  const agents = pickList(agentsRes, ["items", "agents", "data"]);
  const cases = pickList(casesRes, ["cases", "items", "data"]);
  const alerts = pickList(alertsRes, ["alerts", "items", "data"]);
  const persisted = await listAssetStates();

  const rows = [];
  for (const item of agents) {
    const agent = endpointNameOf(item);
    if (!agent) continue;

    const ip = endpointIpOf(item);
    const openCases = cases.filter((x: any) => String(x?.target_value || "").toLowerCase() === agent.toLowerCase());
    const relatedAlerts = alerts.filter((x: any) => String(x?.agent || x?.agent_name || "").toLowerCase() === agent.toLowerCase());
    const maxSeverity = relatedAlerts.reduce((m: number, x: any) => Math.max(m, Number(x?.severity || x?.level || 0)), 0);

    const state = persisted[agent] || (await ensureAssetSeed(agent));
    const health_score = computeHealthScore(maxSeverity, openCases.length, state.containment_status);
    const normalizedState = {
      ...state,
      agent,
      health_score,
      shield_status:
        state.containment_status === "isolated"
          ? "quarantined"
          : openCases.length > 0
            ? "watch"
            : maxSeverity >= 8
              ? "degraded"
              : state.shield_status || "protected",
      response_posture:
        state.containment_status === "isolated"
          ? "containing"
          : openCases.length > 0
            ? "investigating"
            : state.response_posture || "passive",
    };

    rows.push({
      agent,
      ip,
      status: item?.status || "unknown",
      last_seen: item?.last_seen || item?.dateAdd || null,
      hostname: item?.hostname || item?.name || agent,
      max_severity: maxSeverity,
      open_cases: openCases.length,
      policy_version: normalizedState.policy_version,
      security_state: normalizedState,
      active_containment: ["isolated", "restricted"].includes(String(normalizedState.containment_status || "")),
    });
  }

  return json({
    serverNowIso: nowIso(),
    items: rows.sort((a: any, b: any) => Number(a.security_state?.health_score || 100) - Number(b.security_state?.health_score || 100)),
  });
}
