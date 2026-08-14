function firstString(values: any[]) {
  for (const value of values) {
    const s = String(value || "").trim();
    if (s) return s;
  }
  return "";
}

export function humanActionKind(locale: string, kind?: string | null) {
  const key = String(kind || "").toLowerCase();

  if (locale !== "ar") return key || "-";

  if (["apply_recommendation", "manual_apply"].includes(key)) return "تنفيذ توصية أساسية";
  if (["stop_service"].includes(key)) return "إيقاف خدمة";
  if (["kill_process"].includes(key)) return "قتل عملية";
  if (["عزل الأصل"].includes(key)) return "عزل الجهاز";
  if (["unعزل الأصل"].includes(key)) return "فك عزل الجهاز";
  if (["إضافة للمراقبة", "إضافة للمراقبة_agent", "manual_ui_add"].includes(key)) return "إضافة إلى قائمة المراقبة";
  if (["إزالة من المراقبة_agent", "manual_remove"].includes(key)) return "إزالة من قائمة المراقبة";
  if (["حظر عنوان"].includes(key)) return "حظر IP";
  if (["unblock_ip"].includes(key)) return "فك حظر IP";
  if (["queue_execute"].includes(key)) return "تنفيذ من الطابور";
  return key || "-";
}

export function humanActionReason(locale: string, item: any) {
  const reason = String(item?.reason || "").trim();
  const metadata = item?.metadata || {};
  const service = firstString([metadata?.service_name, metadata?.service]);
  const process = firstString([metadata?.process_name, metadata?.process]);
  const pid = firstString([metadata?.pid]);
  const target = firstString([item?.target, item?.target_value]);

  const reasonLooksRaw =
    !reason ||
    reason.length < 22 ||
    reason.includes("_") ||
    ["manual_apply", "manual_remove", "manual_ui_add"].includes(reason.toLowerCase());

  if (!reasonLooksRaw) return reason;

  if (locale === "ar") {
    if (service) return `الخدمة: ${service}`;
    if (process) return pid ? `العملية: ${process} / PID ${pid}` : `العملية: ${process}`;
    if (target) return `الهدف: ${target}`;
    return humanActionKind(locale, item?.kind || item?.action);
  }

  if (service) return `Service: ${service}`;
  if (process) return pid ? `Process: ${process} / PID ${pid}` : `Process: ${process}`;
  if (target) return `Target: ${target}`;
  return humanActionKind(locale, item?.kind || item?.action);
}

function inferActionFromText(text: string) {
  const t = text.toLowerCase();

  if (t.includes("عزل") || t.includes("isolate")) return "عزل الأصل";
  if (t.includes("فك عزل") || t.includes("unisolate")) return "unعزل الأصل";
  if (t.includes("watchlist") || t.includes("قائمة المراقبة") || t.includes("المراقبة")) {
    return "إضافة للمراقبة_agent";
  }
  if (t.includes("حظر ip") || t.includes("block ip")) return "حظر عنوان";
  if (t.includes("فك حظر") || t.includes("unblock ip")) return "unblock_ip";
  return "";
}

function inferTargetType(targetValue: string) {
  const looksIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(targetValue);
  return looksIp ? "ip" : "agent";
}

export function normalizeRecommendationPayload(input: any) {
  const title = firstString([input?.title_ar, input?.title, input?.summary_ar]);
  const rationale = firstString([input?.rationale_ar, input?.reason, input?.description]);
  const targetValue = firstString([
    input?.target_value,
    input?.target,
    input?.agent,
    input?.hostname,
    input?.ip,
  ]);

  const action =
    firstString([
      input?.action,
      input?.response_action,
      input?.kind,
      input?.action_key,
      input?.command,
    ]) || inferActionFromText(`${title} ${rationale}`);

  const targetType =
    firstString([input?.target_type, input?.scope_type]) ||
    (targetValue ? inferTargetType(targetValue) : "");

  const metadata = {
    ...(input?.metadata || {}),
    recommendation_id: input?.id || input?.recommendation_id || undefined,
  };

  return {
    action,
    target_type: targetType,
    target_value: targetValue,
    reason: rationale || title || "manual_execute",
    metadata,
    case_id: input?.case_id || null,
  };
}

export function payloadLooksExecutable(body: any) {
  return Boolean(body?.action && body?.target_type && body?.target_value);
}
