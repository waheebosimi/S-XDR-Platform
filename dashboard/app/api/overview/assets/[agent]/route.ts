import { json, maybeCoreGet, nowIso } from "../../../_lib/core";
import { normalizeTruth } from "@/lib/ux/response";

function pickList(res: any, keys: string[]) {
  for (const key of keys) {
    if (Array.isArray(res?.[key])) return res[key];
  }
  return [];
}

export async function GET(
  _request: Request,
  { params }: { params: { agent: string } }
) {
  const agent = decodeURIComponent(params.agent);

  const [
    profileRes,
    runtimeRes,
    casesRes,
    recsRes,
    pendingRes,
    actionsRes,
    alertsRes,
    summaryRes,
    demoRes,
  ] = await Promise.all([
    maybeCoreGet(`/wazuh/agents/${encodeURIComponent(agent)}/live-profile`),
    maybeCoreGet(`/agents/${encodeURIComponent(agent)}/runtime-snapshot`),
    maybeCoreGet("/cases/latest?limit=100"),
    maybeCoreGet("/recommendations/latest?limit=100"),
    maybeCoreGet("/decision/جاهز للتنفيذ?limit=100"),
    maybeCoreGet("/response/actions?limit=200"),
    maybeCoreGet(`/wazuh/alerts/history?agent=${encodeURIComponent(agent)}&limit=120&offset=0`),
    maybeCoreGet(`/wazuh/alerts/latest?agent=${encodeURIComponent(agent)}&view=summary&limit=30`),
    maybeCoreGet("/demo/scenarios"),
  ]);

  const demoItems = pickList(demoRes, ["items", "data"]).filter(
    (x: any) =>
      String(x?.case?.target_value || "").toLowerCase() === agent.toLowerCase()
  );

  const demoCases = demoItems.map((x: any) => x.case).filter(Boolean);
  const demoRecs = demoItems.map((x: any) => x.recommendation).filter(Boolean);
  const demoPending = demoItems.map((x: any) => x.pending).filter(Boolean);

  const demoEvidenceAlerts = demoItems.flatMap((x: any) => {
    const evidence = x?.case?.evidence || [];
    return evidence.flatMap((ev: any) =>
      (ev.events || []).map((event: any) => ({
        title_ar: ev.title_ar || event.title_ar,
        rule: event.rule || ev.rule,
        severity: ev.max_severity || event.severity || 0,
        event_timestamp: event.event_timestamp || ev.last_seen,
        agent,
        source: event.source,
        source_type: event.source_type,
        raw: event.raw || {},
      }))
    );
  });

  const realCases = pickList(casesRes, ["cases", "items", "data"]).filter(
    (x: any) => String(x.target_value || "").toLowerCase() === agent.toLowerCase()
  );

  const realRecs = pickList(recsRes, ["recommendations", "items", "data"]).filter(
    (x: any) => String(x.target_value || "").toLowerCase() === agent.toLowerCase()
  );

  const realPending = pickList(pendingRes, ["items", "جاهز للتنفيذ", "data"]).filter(
    (x: any) => String(x.target_value || "").toLowerCase() === agent.toLowerCase()
  );

  const actions = pickList(actionsRes, ["actions", "items", "data"])
    .filter((x: any) => String(x.target || "").toLowerCase() === agent.toLowerCase())
    .map((x: any) => ({
      ...x,
      truth: normalizeTruth(x.truth || x.status || x.result),
    }));

  const alerts = pickList(alertsRes, ["alerts", "items", "data"]);
  const summaryAlerts = pickList(summaryRes, ["alerts", "items", "data"]);

  return json({
    serverNowIso: nowIso(),
    profile: profileRes || null,
    runtime: runtimeRes?.data || demoItems[0]?.runtime || {},
    cases: [...demoCases, ...realCases],
    recommendations: [...demoRecs, ...realRecs],
    "جاهز للتنفيذ": [...demoPending, ...realPending],
    actions,
    alerts: [...demoEvidenceAlerts, ...alerts],
    summaryAlerts: [...demoEvidenceAlerts, ...summaryAlerts],
  });
}
