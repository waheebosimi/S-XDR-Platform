import { json, maybeCoreGet, nowIso } from "../../_lib/core";

function pickList(res: any, keys: string[]) {
  for (const key of keys) {
    if (Array.isArray(res?.[key])) return res[key];
  }
  return [];
}

function normalizeAgent(item: any) {
  return {
    ...item,
    agent:
      item?.agent ||
      item?.agent_name ||
      item?.name ||
      item?.id ||
      item?.hostname ||
      "",
    ip:
      item?.ip ||
      item?.ip_address ||
      item?.address ||
      item?.agent_ip ||
      "",
    open_cases:
      item?.open_cases ??
      item?.openCases ??
      0,
    max_severity:
      item?.max_severity ??
      item?.severity ??
      0,
  };
}

export async function GET() {
  const [agentsRes, casesRes, alertsRes, actionsRes, watchRes] = await Promise.all([
    maybeCoreGet("/wazuh/agents"),
    maybeCoreGet("/cases/latest?limit=200"),
    maybeCoreGet("/wazuh/alerts/latest?view=summary&limit=200"),
    maybeCoreGet("/response/actions?limit=200"),
    maybeCoreGet("/watchlist"),
  ]);

  const rawAgents = pickList(agentsRes, ["items", "agents", "data"]).map(normalizeAgent);
  const cases = pickList(casesRes, ["cases", "items", "data"]);
  const alerts = pickList(alertsRes, ["alerts", "items", "data"]);
  const actions = pickList(actionsRes, ["actions", "items", "data"]);

  const watchAgents =
    pickList(watchRes, ["agents", "watch_agents", "items", "data"])
      .map((x: any) => String(x?.agent || x?.name || x))
      .filter(Boolean);

  const rows = rawAgents.map((agent: any) => {
    const name = String(agent.agent || "");
    const agentCases = cases.filter(
      (x: any) => String(x?.target_value || "").toLowerCase() === name.toLowerCase()
    );
    const latestAlert =
      alerts.find(
        (x: any) => String(x?.agent || x?.agent_name || "").toLowerCase() === name.toLowerCase()
      ) || null;
    const latestAction =
      actions.find(
        (x: any) => String(x?.target || x?.target_value || "").toLowerCase() === name.toLowerCase()
      ) || null;

    return {
      ...agent,
      open_cases: agentCases.length,
      last_pattern_title: latestAlert?.title_ar || latestAlert?.title || null,
      last_rule: latestAlert?.rule || null,
      last_action_kind: latestAction?.kind || latestAction?.action || null,
      last_action_at: latestAction?.created_at || null,
      watched: watchAgents.includes(name),
    };
  });

  return json({
    serverNowIso: nowIso(),
    items: rows,
    watchAgents,
  });
}
