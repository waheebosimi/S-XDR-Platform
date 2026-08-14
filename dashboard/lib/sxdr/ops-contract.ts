export type ResponseStatusKey = "ready" | "pending_approval" | "executed" | "approved" | "failed" | "rejected" | "unknown";
export type ResponseSafetyKey = "safe" | "guarded" | "dangerous" | "unknown";
export type TargetTypeKey = "agent" | "managed_endpoint" | "registered_endpoint" | "internal_asset" | "internal_ip" | "internal_ip_unmapped" | "external_ip" | "external_observable" | "network_observable" | "domain" | "external_domain" | "case" | "custom" | "system_component" | "unknown";

export type AnyObj = Record<string, any>;

export function sxdrText(value: unknown, fallback = "—") {
  if (value === null || value === undefined || value === "") return fallback;
  return String(value);
}

export function sxdrNum(value: unknown) {
  const n = Number(value);
  return Number.isFinite(n) ? n : 0;
}

export function sxdrArabicNumber(value: unknown) {
  return new Intl.NumberFormat("ar").format(sxdrNum(value));
}

export function normalizeResponseStatus(value?: unknown): ResponseStatusKey {
  const key = String(value || "ready").trim().toLowerCase();
  if (["executed", "done", "verified", "تم التنفيذ", "منفذ", "تم_التنفيذ"].includes(key)) return "executed";
  if (["pending_approval", "needs_approval", "approval_required", "requires_approval", "awaiting_approval", "جاهز للتنفيذ_approval", "جاهز_للاعتماد", "يحتاج اعتماد", "يتطلب اعتمادًا"].includes(key)) return "pending_approval";
  if (["approved", "معتمد"].includes(key)) return "approved";
  if (["failed", "error", "قيد التحقق", "فشل"].includes(key)) return "failed";
  if (["rejected", "رفض", "مرفوض"].includes(key)) return "rejected";
  if (["ready", "pending", "queued", "جاهز", "جاهز للتنفيذ", "جاهزة"].includes(key) || !key) return "ready";
  return "unknown";
}

export function responseStatusLabel(value?: unknown) {
  const key = normalizeResponseStatus(value);
  const labels: Record<ResponseStatusKey, string> = {
    ready: "جاهز",
    pending_approval: "يحتاج اعتماد",
    executed: "منفذ",
    approved: "معتمد",
    failed: "فشل / تحقق",
    rejected: "مرفوض",
    unknown: "غير معروف",
  };
  return labels[key];
}

export function responseStatusTone(value?: unknown) {
  const key = normalizeResponseStatus(value);
  if (key === "executed") return "border-emerald-400/35 bg-emerald-500/15 text-emerald-100";
  if (key === "pending_approval" || key === "approved") return "border-amber-400/35 bg-amber-500/15 text-amber-100";
  if (key === "failed" || key === "rejected") return "border-rose-400/35 bg-rose-500/15 text-rose-100";
  if (key === "ready") return "border-cyan-400/30 bg-cyan-500/10 text-cyan-100";
  return "border-white/10 bg-white/[0.04] text-slate-300";
}

export function normalizeResponseSafety(value?: unknown): ResponseSafetyKey {
  const key = String(value || "safe").trim().toLowerCase();
  if (["dangerous", "critical", "خطير"].includes(key)) return "dangerous";
  if (["guarded", "protected", "requires_approval", "محمي", "محميّة"].includes(key)) return "guarded";
  if (["safe", "low", "آمن", "امان"].includes(key) || !key) return "safe";
  return "unknown";
}

export function responseSafetyLabel(value?: unknown) {
  const key = normalizeResponseSafety(value);
  const labels: Record<ResponseSafetyKey, string> = {
    safe: "آمن",
    guarded: "محمي",
    dangerous: "خطير",
    unknown: "غير معروف",
  };
  return labels[key];
}

export function responseSafetyTone(value?: unknown) {
  const key = normalizeResponseSafety(value);
  if (key === "dangerous") return "border-rose-400/35 bg-rose-500/15 text-rose-100";
  if (key === "guarded") return "border-amber-400/35 bg-amber-500/15 text-amber-100";
  if (key === "safe") return "border-emerald-400/35 bg-emerald-500/15 text-emerald-100";
  return "border-white/10 bg-white/[0.04] text-slate-300";
}

export function responseActionLabel(action?: unknown, fallback = "إجراء") {
  const raw = String(action || "").trim();
  const key = raw.toLowerCase();
  const labels: Record<string, string> = {
    check_agent: "فحص حالة الوكيل",
    "فحص حالة الوكيل": "فحص حالة الوكيل",
    collect_evidence: "جمع أدلة",
    "جمع الأدلة": "جمع أدلة",
    "جمع أدلة": "جمع أدلة",
    add_watchlist: "إضافة للمراقبة",
    watchlist_add: "إضافة للمراقبة",
    "إضافة للمراقبة": "إضافة للمراقبة",
    remove_watchlist: "إزالة من المراقبة",
    watchlist_remove: "إزالة من المراقبة",
    run_full_scan: "تشغيل فحص كامل",
    full_scan: "تشغيل فحص كامل",
    block_ip: "حظر IP",
    isolate_endpoint: "عزل الأصل",
    isolate_asset: "عزل الأصل",
    "عزل الأصل": "عزل الأصل",
  };
  return labels[key] || labels[raw] || raw || fallback;
}

export function isProbablyIp(value?: unknown) {
  const s = String(value || "").trim();
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(s);
}

export function isPrivateIp(value?: unknown) {
  const s = String(value || "").trim();
  const p = s.split(".").map((x) => Number(x));
  if (p.length !== 4 || p.some((x) => !Number.isFinite(x) || x < 0 || x > 255)) return false;
  if (p[0] === 10) return true;
  if (p[0] === 127) return true;
  if (p[0] === 192 && p[1] === 168) return true;
  if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
  if (p[0] === 169 && p[1] === 254) return true;
  return false;
}

export function detectTargetType(itemOrValue?: unknown): TargetTypeKey {
  const item = itemOrValue && typeof itemOrValue === "object" ? (itemOrValue as AnyObj) : {};
  const group = String(item.entity_group || "").toLowerCase();
  if (group === "system_component" || item.is_system_component) return "system_component";
  if (group === "managed_endpoint") return "managed_endpoint";
  if (group === "registered_endpoint") return "registered_endpoint";
  if (group === "internal_ip_unmapped") return "internal_ip_unmapped";
  if (group === "external_observable") return "external_observable";
  const explicit = String(item.asset_kind || item.target_type || item.entity_type || item.type || "").toLowerCase();
  if (["agent", "endpoint"].includes(explicit)) return "agent";
  if (["managed_endpoint"].includes(explicit)) return "managed_endpoint";
  if (["registered_endpoint"].includes(explicit)) return "registered_endpoint";
  if (["system_component"].includes(explicit)) return "system_component";
  if (["asset", "internal_asset", "host"].includes(explicit)) return "internal_asset";
  if (["internal_ip_unmapped"].includes(explicit)) return "internal_ip_unmapped";
  if (["external_observable", "observable"].includes(explicit)) {
    const value = String(item.external_observable || item.asset || item.target || item.value || item.target_value || itemOrValue || "").trim();
    if (isProbablyIp(value)) return isPrivateIp(value) ? "internal_ip" : "external_observable";
    if (value && value.includes(".")) return "external_domain";
    return "network_observable";
  }
  if (["external_ip"].includes(explicit)) return "external_ip";
  if (["internal_ip"].includes(explicit)) return "internal_ip";
  if (["network_observable"].includes(explicit)) return "network_observable";
  if (["ip"].includes(explicit)) {
    const value = String(item.asset || item.target || item.value || item.target_value || itemOrValue || "").trim();
    return isPrivateIp(value) ? "internal_ip" : "external_observable";
  }
  if (["domain", "external_domain"].includes(explicit)) return explicit === "external_domain" ? "external_domain" : "domain";
  if (["case"].includes(explicit)) return "case";
  if (["custom", "user", "rule"].includes(explicit)) return "custom";

  const value = String(item.asset_display || item.internal_asset || item.external_observable || item.asset || item.target || item.value || item.target_value || itemOrValue || "").trim();
  if (isProbablyIp(value)) return isPrivateIp(value) ? "internal_ip" : "external_observable";
  if (value && value.includes(".")) return "external_domain";
  if (value) return "agent";
  return "unknown";
}

export function targetTypeTone(value?: unknown): "cyan" | "amber" | "violet" | "slate" {
  const key = detectTargetType(value);
  if (key === "internal_asset" || key === "agent" || key === "managed_endpoint" || key === "registered_endpoint" || key === "internal_ip") return "cyan";
  if (key === "internal_ip_unmapped" || key === "external_ip" || key === "external_observable" || key === "network_observable") return "amber";
  if (key === "domain" || key === "external_domain") return "violet";
  return "slate";
}

export function targetDisplayValue(value?: unknown, fallback = "غير معروف") {
  const item = value && typeof value === "object" ? (value as AnyObj) : {};
  return sxdrText(item.asset_display || item.external_observable || item.internal_ip || item.internal_asset || item.asset || item.target || item.value || item.target_value || value, fallback);
}

export function targetTypeLabel(value?: unknown) {
  const key = detectTargetType(value);
  const labels: Record<TargetTypeKey, string> = {
    agent: "وكيل / جهاز",
    managed_endpoint: "جهاز مدار",
    registered_endpoint: "جهاز داخلي مسجل",
    internal_asset: "أصل داخلي",
    internal_ip: "عنوان داخلي",
    internal_ip_unmapped: "عنوان داخلي يحتاج ربط",
    external_ip: "مؤشر شبكة خارجي",
    external_observable: "مؤشر خارجي",
    network_observable: "مؤشر شبكة",
    domain: "نطاق",
    external_domain: "نطاق خارجي",
    case: "قضية",
    custom: "عنصر مخصص",
    system_component: "مكوّن داخلي",
    unknown: "غير معروف",
  };
  return labels[key];
}

export function isActionCompatibleWithTarget(action?: unknown, target?: unknown) {
  const a = String(action || "").toLowerCase();
  const t = detectTargetType(target);
  const item = target && typeof target === "object" ? (target as AnyObj) : {};
  if (item.is_compatible === false || t === "system_component") return false;
  if (t === "internal_ip_unmapped" && !item.agent_id) {
    return !(a.includes("check_agent") || a.includes("run_full_scan") || a.includes("isolate") || a.includes("agent"));
  }
  if (t === "external_ip" || t === "external_observable" || t === "network_observable") {
    return !(a.includes("check_agent") || a.includes("run_full_scan") || a.includes("isolate") || a.includes("agent"));
  }
  return true;
}

export function shouldShowExecutionProof(item: AnyObj) {
  if (typeof item?.can_show_proof === "boolean") return item.can_show_proof;
  return normalizeResponseStatus(item?.status_key || item?.status) === "executed";
}

export function canExecuteDecision(item: AnyObj) {
  if (typeof item?.can_execute === "boolean") return item.can_execute;
  return normalizeResponseStatus(item?.status_key || item?.status) === "ready" && normalizeResponseSafety(item?.safety_key || item?.safety_level) === "safe" && isActionCompatibleWithTarget(item?.action, item);
}

export function responseSortScore(item: AnyObj) {
  const st = normalizeResponseStatus(item?.status_key || item?.status);
  const statusScore = st === "pending_approval" ? 500 : st === "ready" ? 400 : st === "failed" ? 300 : st === "approved" ? 250 : st === "executed" ? 100 : 0;
  return statusScore + sxdrNum(item?.risk || item?.risk_score);
}

export function responseNotReadyReason(item: AnyObj) {
  const st = normalizeResponseStatus(item?.status_key || item?.status);
  if (!isActionCompatibleWithTarget(item?.action, item)) return "غير متاح لهذا الهدف.";
  if (st === "pending_approval") return "بانتظار الاعتماد.";
  if (st === "executed") return "منفذ.";
  if (st === "failed") return "يحتاج مراجعة.";
  if (normalizeResponseSafety(item?.safety_key || item?.safety_level) !== "safe") return "يتطلب اعتمادًا.";
  return "جاهز.";
}


export function evidenceClassificationLabel(valueOrItem?: unknown) {
  const item = valueOrItem && typeof valueOrItem === "object" ? (valueOrItem as AnyObj) : {};
  const key = String(
    item.classification_label_ar ||
    item.classification_ar ||
    item.classification_key ||
    item.classification ||
    item.event_category ||
    valueOrItem ||
    ""
  ).trim();

  const normalized = key.toLowerCase();
  const labels: Record<string, string> = {
    critical_signal: "إشارة حرجة",
    security_signal: "إشارة أمنية",
    operational_signal: "إشارة تشغيلية",
    security_context: "سياق أمني",
    compliance_baseline: "معيار امتثال",
    network_stream: "سلوك اتصال",
    protocol_anomaly: "شذوذ بروتوكول",
    security_signature: "توقيع أمني",
    network_context: "سياق شبكة",
    hybrid_signal: "إشارة هجينة",
    endpoint_signal: "إشارة جهاز",
    critical: "حرج",
    high: "عالٍ",
    medium: "متوسط",
    low: "منخفض",
    unknown: "غير مصنف",
  };

  return labels[normalized] || key || "غير مصنف";
}

export function riskLevelLabel(score?: unknown) {
  const value = sxdrNum(score);
  if (value >= 85) return "حرج";
  if (value >= 70) return "عالٍ";
  if (value >= 50) return "متوسط";
  if (value > 0) return "منخفض";
  return "غير محدد";
}

export function actionabilityLabel(valueOrItem?: unknown) {
  const item = valueOrItem && typeof valueOrItem === "object" ? (valueOrItem as AnyObj) : {};
  const key = String(item.actionability || item.actionability_key || valueOrItem || "").toLowerCase();
  if (item.actionability_label_ar) return String(item.actionability_label_ar);
  if (key.includes("case") || key.includes("escalate")) return "قابل للتصعيد";
  if (key.includes("follow")) return "متابعة";
  if (key.includes("observe") || key.includes("monitor")) return "مراقبة";
  if (key.includes("ignore") || key.includes("noise")) return "ضجيج منخفض الأولوية";
  return "تقييم تشغيلي";
}
