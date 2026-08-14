import { json, maybeCoreGet, nowIso } from "../../_lib/core";
function pickList(res: any, keys: string[]) {
  for (const key of keys) {
    if (Array.isArray(res?.[key])) return res[key];
  }
  return [];
}

function normalizeAgent(item: any) {
  const lastSeen =
    item?.last_seen ||
    item?.lastKeepAlive ||
    item?.last_keep_alive ||
    item?.lastSeen ||
    null;

  return {
    ...item,
    id: String(item?.id ?? item?.agent_id ?? item?.name ?? ""),
    name: item?.name ?? item?.agent_name ?? item?.hostname ?? item?.id ?? "-",
    ip:
      item?.ip ??
      item?.registerIP ??
      item?.register_ip ??
      item?.host_ip ??
      item?.manager ??
      "-",
    status: item?.status ?? item?.state ?? item?.connection_status ?? "unknown",
    last_seen: lastSeen,
    lastKeepAlive: lastSeen,
  };
}

export async function GET() {
  const [
    agentsRes,
    alertsRes,
    actionsRes,
    casesRes,
    pendingRes,
    recsRes,
    watchRes,
    demoRes,
  ] = await Promise.all([
    maybeCoreGet("/wazuh/agents"),
    maybeCoreGet("/wazuh/alerts/latest?limit=160&view=summary"),
    maybeCoreGet("/response/actions?limit=20"),
    maybeCoreGet("/cases/latest?limit=100"),
    maybeCoreGet("/decision/جاهز للتنفيذ?limit=100"),
    maybeCoreGet("/recommendations/latest?limit=100"),
    maybeCoreGet("/watchlist/agents"),
    maybeCoreGet("/demo/scenarios"),
  ]);

  const agents = pickList(agentsRes, ["agents", "items", "data"]).map(normalizeAgent);
  const alerts = pickList(alertsRes, ["alerts", "items", "data"]);
  const actions = pickList(actionsRes, ["actions", "items", "data"]);
  const cases = pickList(casesRes, ["cases", "items", "data"]);
  const pending = pickList(pendingRes, ["items", "جاهز للتنفيذ", "data"]);
  const recommendations = pickList(recsRes, ["recommendations", "items", "data"]);
  const watchAgents = pickList(watchRes, ["agents", "items", "data"]);
  const demoItems = pickList(demoRes, ["items", "data"]);

  const demoCases = demoItems.map((x: any) => x.case).filter(Boolean);
  const demoPending = demoItems.map((x: any) => x.pending).filter(Boolean);
  const demoRecs = demoItems.map((x: any) => x.recommendation).filter(Boolean);

  const syntheticAgents = demoCases
    .filter(
      (c: any) =>
        !agents.some(
          (a: any) =>
            String(a.name || "").toLowerCase() ===
            String(c.target_value || "").toLowerCase()
        )
    )
    .map((c: any) =>
      normalizeAgent({
        id: `demo-agent-${c.target_value}`,
        name: c.target_value,
        ip: "-",
        status: "active",
        last_seen: nowIso(),
        is_demo: true,
      })
    );

  return json({
    serverNowIso: nowIso(),
    agents: [...syntheticAgents, ...agents],
    alerts,
    actions,
    cases: [...demoCases, ...cases],
    "جاهز للتنفيذ": [...demoPending, ...pending],
    recommendations: [...demoRecs, ...recommendations],
    watchAgents,
    demoScenarios: demoItems,
  });
}