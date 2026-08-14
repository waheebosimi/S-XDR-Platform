import { json } from "../../_lib/core";
import {
    addTimelineEvent,
    listAssetStates,
    upsertAssetState,
} from "../../_lib/security-state";

export async function POST(req: Request) {
    const body = await req.json().catch(() => ({}));

    const actor = String(body?.actor || "analyst").trim();
    const reason = String(body?.reason || "").trim();
    const scope = String(body?.scope || "all").trim();

    if (!reason) {
        return json({ ok: false, error: "reason_required" });
    }

    const assets = await listAssetStates();
    const allAgents = Object.keys(assets || {});
    let targets = [...allAgents];

    if (scope === "watched") {
        targets = allAgents.filter((agent) => {
            const s = assets[agent];
            return (
                s?.shield_status === "watch" ||
                s?.monitoring_level === "high" ||
                s?.monitoring_level === "critical" ||
                s?.containment_status === "monitored"
            );
        });
    }

    if (scope === "high_risk") {
        targets = allAgents.filter((agent) => {
            const s = assets[agent];
            return Number(s?.health_score || 100) < 60;
        });
    }

    if (scope === "isolatable_only") {
        targets = allAgents.filter((agent) => {
            const s = assets[agent];
            return s?.containment_status !== "isolated";
        });
    }

    const updated: string[] = [];

    for (const agent of targets) {
        await upsertAssetState(
            agent,
            {
                containment_status: "isolated",
                monitoring_level: "critical",
                response_posture: "containing",
                shield_status: "quarantined",
                last_containment_change_at: new Date().toISOString(),
                last_response_action: "global_quarantine",
            },
            {
                actor,
                type: "state_change",
                title: "عزل جماعي للأصل",
                reason,
                previous_state: "normal",
                new_state: "isolated",
                metadata: {
                    scope,
                    action: "global_quarantine",
                },
            }
        );
        updated.push(agent);
    }

    await addTimelineEvent("GLOBAL", {
        actor,
        type: "approved",
        title: "تنفيذ Global Quarantine",
        reason,
        previous_state: scope,
        new_state: `${updated.length}_isolated`,
        metadata: {
            scope,
            affected_assets: updated,
            count: updated.length,
        },
    });

    return json({
        ok: true,
        truth: "success",
        scope,
        count: updated.length,
        assets: updated,
    });
}