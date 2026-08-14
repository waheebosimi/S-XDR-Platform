import { json, maybeCoreGet, nowIso } from "../../_lib/core";
function pickList(res: any, keys: string[]) {
  for (const key of keys) {
    if (Array.isArray(res?.[key])) return res[key];
  }
  return [];
}

export async function GET() {
  const [casesRes, recsRes, pendingRes, demoRes] = await Promise.all([
    maybeCoreGet("/cases/latest?limit=100"),
    maybeCoreGet("/recommendations/latest?limit=100"),
    maybeCoreGet("/decision/جاهز للتنفيذ?limit=100"),
    maybeCoreGet("/demo/scenarios"),
  ]);

  const cases = pickList(casesRes, ["cases", "items", "data"]);
  const recommendations = pickList(recsRes, ["recommendations", "items", "data"]);
  const pending = pickList(pendingRes, ["items", "جاهز للتنفيذ", "data"]);
  const demoItems = pickList(demoRes, ["items", "data"]);

  const demoCases = demoItems.map((x: any) => x.case).filter(Boolean);
  const demoRecs = demoItems.map((x: any) => x.recommendation).filter(Boolean);
  const demoPending = demoItems.map((x: any) => x.pending).filter(Boolean);

  return json({
    serverNowIso: nowIso(),
    cases: [...demoCases, ...cases],
    recommendations: [...demoRecs, ...recommendations],
    "جاهز للتنفيذ": [...demoPending, ...pending],
    demoScenarios: demoItems,
  });
}