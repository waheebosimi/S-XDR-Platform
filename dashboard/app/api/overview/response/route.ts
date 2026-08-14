import { json, maybeCoreGet, nowIso } from "../../_lib/core";
function pickList(res: any, keys: string[]) {
    for (const key of keys) {
        if (Array.isArray(res?.[key])) return res[key];
    }
    return [];
}

export async function GET() {
    const [casesRes, pendingRes, recsRes, actionsRes, watchRes, demoRes] =
        await Promise.all([
            maybeCoreGet("/cases/latest?limit=100"),
            maybeCoreGet("/decision/جاهز للتنفيذ?limit=100"),
            maybeCoreGet("/recommendations/latest?limit=100"),
            maybeCoreGet("/response/actions?limit=100"),
            maybeCoreGet("/watchlist/agents"),
            maybeCoreGet("/demo/scenarios"),
        ]);

    const cases = pickList(casesRes, ["cases", "items", "data"]);
    const pending = pickList(pendingRes, ["items", "جاهز للتنفيذ", "data"]);
    const recommendations = pickList(recsRes, ["recommendations", "items", "data"]);
    const actions = pickList(actionsRes, ["actions", "items", "data"]);
    const watchAgents = pickList(watchRes, ["agents", "items", "data"]);
    const demoItems = pickList(demoRes, ["items", "data"]);

    const demoCases = demoItems.map((x: any) => x.case).filter(Boolean);
    const demoPending = demoItems.map((x: any) => x.pending).filter(Boolean);
    const demoRecs = demoItems.map((x: any) => x.recommendation).filter(Boolean);

    return json({
        serverNowIso: nowIso(),
        cases: [...demoCases, ...cases],
        "جاهز للتنفيذ": [...demoPending, ...pending],
        recommendations: [...demoRecs, ...recommendations],
        actions,
        watchAgents,
        demoScenarios: demoItems,
    });
}