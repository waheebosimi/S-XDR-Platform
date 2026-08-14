import { json, maybeCoreGet, nowIso } from "../../../_lib/core";
import { normalizeTruth } from "@/lib/ux/response";

function pickList(res: any, keys: string[]) {
  for (const key of keys) {
    if (Array.isArray(res?.[key])) return res[key];
  }
  return [];
}

function actionBelongsToCase(action: any, caseId: string, target: string) {
  const metadata = action?.metadata || {};
  if (String(metadata?.case_id || "") === String(caseId)) return true;
  if (String(action?.case_id || "") === String(caseId)) return true;
  if (String(action?.incident_id || "") === String(caseId)) return true;

  const reason = String(action?.reason || "").toLowerCase();
  if (reason.includes(String(caseId).toLowerCase())) return true;

  return String(action?.target || "").toLowerCase() === String(target).toLowerCase();
}

export async function GET(
  _request: Request,
  { params }: { params: { id: string } }
) {
  const caseId = decodeURIComponent(params.id);

  if (caseId.startsWith("demo-")) {
    const demo = await maybeCoreGet(`/demo/scenarios/${encodeURIComponent(caseId)}`);
    const item = demo?.item || null;

    return json({
      serverNowIso: nowIso(),
      caseItem: item?.case || null,
      recommendation: item?.recommendation || null,
      "جاهز للتنفيذ": item?.pending ? [item.pending] : [],
      actions: [],
      runtime: item?.runtime || {},
      alerts: [],
      summaryAlerts: [],
      isDemo: true,
    });
  }

  const caseRes = await maybeCoreGet(`/cases/${encodeURIComponent(caseId)}`);
  let caseItem = caseRes?.case || null;

  if (!caseItem) {
    const latest = await maybeCoreGet("/cases/latest?limit=200");
    caseItem =
      pickList(latest, ["cases", "items", "data"]).find(
        (x: any) => String(x.id) === String(caseId)
      ) || null;
  }

  if (!caseItem) {
    return json({
      serverNowIso: nowIso(),
      caseItem: null,
      recommendation: null,
      "جاهز للتنفيذ": [],
      actions: [],
      runtime: {},
      alerts: [],
      summaryAlerts: [],
      isDemo: false,
    });
  }

  const target = caseItem?.target_value || "";

  const [recsRes, pendingRes, actionsRes, runtimeRes, alertsRes, summaryRes] =
    await Promise.all([
      maybeCoreGet("/recommendations/latest?limit=100"),
      maybeCoreGet("/decision/جاهز للتنفيذ?limit=100"),
      maybeCoreGet("/response/actions?limit=200"),
      target
        ? maybeCoreGet(`/agents/${encodeURIComponent(target)}/runtime-snapshot`)
        : Promise.resolve(null),
      target
        ? maybeCoreGet(`/wazuh/alerts/history?agent=${encodeURIComponent(target)}&limit=120&offset=0`)
        : Promise.resolve(null),
      target
        ? maybeCoreGet(`/wazuh/alerts/latest?agent=${encodeURIComponent(target)}&view=summary&limit=30`)
        : Promise.resolve(null),
    ]);

  const recommendations = pickList(recsRes, ["recommendations", "items", "data"]);
  const pending = pickList(pendingRes, ["items", "جاهز للتنفيذ", "data"]);
  const actions = pickList(actionsRes, ["actions", "items", "data"]);
  const alerts = pickList(alertsRes, ["alerts", "items", "data"]);
  const summaryAlerts = pickList(summaryRes, ["alerts", "items", "data"]);

  const directRecommendation =
    recommendations.find((x: any) => x.case_id === caseId) || null;

  const targetRecommendations = recommendations.filter(
    (x: any) =>
      String(x.target_value || "").toLowerCase() === String(target).toLowerCase()
  );

  const finalRecommendation =
    directRecommendation ||
    (targetRecommendations.length === 1 ? targetRecommendations[0] : null);

  const directPending = pending.filter(
    (x: any) =>
      x.incident_id === caseId ||
      (finalRecommendation?.id && x.recommendation_id === finalRecommendation.id)
  );

  const finalPending =
    directPending.length
      ? directPending
      : pending.filter(
          (x: any) =>
            String(x.target_value || "").toLowerCase() === String(target).toLowerCase()
        );

  const finalActions = actions
    .filter((x: any) => actionBelongsToCase(x, caseId, target))
    .map((x: any) => ({
      ...x,
      truth: normalizeTruth(x.truth || x.status || x.result),
    }));

  return json({
    serverNowIso: nowIso(),
    caseItem,
    recommendation: finalRecommendation,
    "جاهز للتنفيذ": finalPending,
    actions: finalActions,
    runtime: runtimeRes?.data || {},
    alerts,
    summaryAlerts,
    isDemo: false,
  });
}
