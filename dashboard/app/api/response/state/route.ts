import { json } from "../../_lib/core";
import { upsertAssetState } from "../../_lib/security-state";

export async function POST(req: Request) {
  const body = await req.json().catch(() => ({}));
  const agent = String(body?.agent || body?.target_value || "").trim();
  const action = String(body?.action || "").trim();
  const actor = String(body?.actor || "analyst").trim();
  const reason = String(body?.reason || "").trim();

  if (!agent) return json({ ok: false, error: "agent_required" });

  if (action === "isolate") {
    const next = await upsertAssetState(
      agent,
      {
        containment_status: "isolated",
        monitoring_level: "critical",
        response_posture: "containing",
        shield_status: "quarantined",
        last_containment_change_at: new Date().toISOString(),
        last_response_action: "isolate",
      },
      {
        actor,
        type: "state_change",
        title: "تم عزل الأصل",
        reason,
        previous_state: "normal",
        new_state: "isolated",
        metadata: body?.metadata || {},
      }
    );
    return json({ ok: true, truth: "success", state: next });
  }

  if (action === "unisolate") {
    const next = await upsertAssetState(
      agent,
      {
        containment_status: "recovering",
        monitoring_level: "high",
        response_posture: "remediating",
        shield_status: "watch",
        last_containment_change_at: new Date().toISOString(),
        last_response_action: "unisolate",
      },
      {
        actor,
        type: "state_change",
        title: "تم رفع العزل عن الأصل",
        reason,
        previous_state: "isolated",
        new_state: "recovering",
        metadata: body?.metadata || {},
      }
    );
    return json({ ok: true, truth: "success", state: next });
  }

  if (action === "watch") {
    const next = await upsertAssetState(
      agent,
      {
        containment_status: "monitored",
        monitoring_level: "high",
        response_posture: "investigating",
        shield_status: "watch",
        last_response_action: "watch",
      },
      {
        actor,
        type: "recommended",
        title: "تم رفع مستوى المراقبة",
        reason,
        previous_state: "standard",
        new_state: "high_monitoring",
        metadata: body?.metadata || {},
      }
    );
    return json({ ok: true, truth: "success", state: next });
  }

  return json({ ok: false, error: "unsupported_action" });
}