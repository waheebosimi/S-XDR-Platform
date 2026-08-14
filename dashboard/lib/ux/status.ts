export type DeviceFreshness = "online" | "stale" | "offline" | "unknown";

export function minutesSince(
  value?: string | null,
  serverNowIso?: string | null
) {
  if (!value) return null;

  const nowMs = serverNowIso ? new Date(serverNowIso).getTime() : Date.now();
  const targetMs = new Date(value).getTime();

  if (Number.isNaN(nowMs) || Number.isNaN(targetMs)) return null;

  const ms = nowMs - targetMs;
  return Math.max(0, Math.round(ms / 60000));
}

export function deriveDeviceFreshness(
  lastSeen?: string | null,
  rawStatus?: string | null,
  serverNowIso?: string | null
): DeviceFreshness {
  const raw = String(rawStatus || "").toLowerCase();

  if (raw === "disconnected" || raw === "never_connected") {
    return "offline";
  }

  const mins = minutesSince(lastSeen, serverNowIso);

  if (mins === null) return "unknown";
  if (mins <= 3) return "online";
  if (mins <= 15) return "stale";
  return "offline";
}

export function deviceStatusLabel(
  locale: string,
  lastSeen?: string | null,
  rawStatus?: string | null,
  serverNowIso?: string | null
) {
  const state = deriveDeviceFreshness(lastSeen, rawStatus, serverNowIso);

  if (locale !== "ar") return state;

  if (state === "online") return "متصل";
  if (state === "stale") return "خامل";
  if (state === "offline") return "غير متصل";
  return "غير واضح";
}

export function caseStatusLabel(locale: string, value?: string | null) {
  const key = String(value || "").toLowerCase();

  if (locale !== "ar") return key || "-";
  if (key === "in_review") return "قيد المراجعة";
  if (key === "resolved") return "محلولة";
  if (key === "suppressed") return "مخفية";
  return "مفتوحة";
}

export function severityLabel(locale: string, value?: number | string | null) {
  const key = String(value || "").toLowerCase();
  const num = Number(value || 0);

  if (key === "critical" || num >= 10) {
    return locale === "ar" ? "حرج" : "critical";
  }

  if (key === "high" || num >= 7) {
    return locale === "ar" ? "مرتفع" : "high";
  }

  if (key === "medium" || num >= 4) {
    return locale === "ar" ? "متوسط" : "medium";
  }

  return locale === "ar" ? "منخفض" : "low";
}

export function executionTruthLabel(locale: string, value?: string | null) {
  const key = String(value || "").toLowerCase();

  if (locale !== "ar") return key || "-";

  if (["success", "تم التنفيذ", "done"].includes(key)) return "تم التنفيذ";
  if (["queued", "queued_for_review", "جاهز للتنفيذ_review"].includes(key)) {
    return "بانتظار المراجعة";
  }
  if (["blocked_by_guardrail", "blocked"].includes(key)) {
    return "محجوب بحاجز أمان";
  }
  if (["failed", "error", "request_failed"].includes(key)) return "قيد التحقق التنفيذ";

  return key || "-";
}