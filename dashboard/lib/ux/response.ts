export type ResponseTruth =
  | "تم التنفيذ"
  | "queued_for_review"
  | "blocked_by_guardrail"
  | "failed";

export type RuntimeSafety = "safe" | "risky" | "blocked";

const BLOCKED_SERVICE_NAMES = [
  "systemd",
  "systemd-journald",
  "systemd-logind",
  "dbus",
  "dbus-daemon",
  "networkmanager",
  "wazuh-agent",
  "wazuh-modulesd",
  "wazuh-logcollector",
  "wazuh-execd",
  "suricata",
  "sshd",
];

const RISKY_SERVICE_NAMES = [
  "dockerd",
  "docker-proxy",
  "containerd",
  "containerd-shim",
  "cupsd",
  "cups-browsed",
  "avahi-daemon",
  "brave",
  "python",
  "redis-server",
];

const BLOCKED_PROCESS_NAMES = [
  "systemd",
  "systemd-udevd",
  "dbus-daemon",
  "NetworkManager",
  "wazuh-modulesd",
  "wazuh-agentd",
  "suricata",
  "sshd",
];

const RISKY_PROCESS_NAMES = [
  "dockerd",
  "docker-proxy",
  "containerd",
  "containerd-shim",
  "python",
  "redis-server",
  "cupsd",
];

function includesName(name: string, list: string[]) {
  const value = String(name || "").toLowerCase();
  return list.some((x) => value.includes(x.toLowerCase()));
}

export function classifyServiceSafety(name?: string | null): RuntimeSafety {
  const value = String(name || "");
  if (!value) return "risky";
  if (includesName(value, BLOCKED_SERVICE_NAMES)) return "blocked";
  if (includesName(value, RISKY_SERVICE_NAMES)) return "risky";
  return "safe";
}

export function classifyProcessSafety(proc: {
  name?: string | null;
  pid?: number | null;
  user?: string | null;
}): RuntimeSafety {
  const name = String(proc?.name || "");
  const user = String(proc?.user || "").toLowerCase();
  const pid = Number(proc?.pid || 0);

  if (pid <= 1) return "blocked";
  if (user === "root" && pid > 0 && includesName(name, BLOCKED_PROCESS_NAMES)) {
    return "blocked";
  }
  if (includesName(name, BLOCKED_PROCESS_NAMES)) return "blocked";
  if (includesName(name, RISKY_PROCESS_NAMES)) return "risky";
  return "safe";
}

export function safetyLabel(locale: string, safety: RuntimeSafety) {
  if (locale !== "ar") return safety;
  if (safety === "safe") return "آمن نسبيًا";
  if (safety === "risky") return "حساس";
  return "محجوب";
}

export function safetyHelp(locale: string, safety: RuntimeSafety) {
  if (locale !== "ar") {
    if (safety === "safe") return "Low operational impact.";
    if (safety === "risky") return "May affect the endpoint or containers.";
    return "Blocked to protect critical services.";
  }
  if (safety === "safe") return "الأثر التشغيلي منخفض نسبيًا.";
  if (safety === "risky") return "قد يؤثر على تشغيل الجهاز أو الحاويات.";
  return "ممنوع لحماية خدمة أو عملية حرجة.";
}

export function normalizeTruth(value?: string | null): ResponseTruth {
  const key = String(value || "").toLowerCase();
  if (["تم التنفيذ", "success", "done"].includes(key)) return "تم التنفيذ";
  if (["queued_for_review", "queued", "جاهز للتنفيذ_review"].includes(key)) return "queued_for_review";
  if (["blocked_by_guardrail", "blocked"].includes(key)) return "blocked_by_guardrail";
  return "failed";
}

export function truthLabel(locale: string, truth: ResponseTruth) {
  if (locale !== "ar") return truth;
  if (truth === "تم التنفيذ") return "تم التنفيذ";
  if (truth === "queued_for_review") return "سُجل كخطة إجراء";
  if (truth === "blocked_by_guardrail") return "محجوب بحاجز أمان";
  return "قيد التحقق التنفيذ";
}

export function truthClass(truth: ResponseTruth) {
  if (truth === "تم التنفيذ") return "border-emerald-400/14 bg-emerald-500/10 text-emerald-100";
  if (truth === "queued_for_review") return "border-amber-400/14 bg-amber-500/10 text-amber-100";
  if (truth === "blocked_by_guardrail") return "border-fuchsia-400/14 bg-fuchsia-500/10 text-fuchsia-100";
  return "border-red-400/14 bg-red-500/10 text-red-100";
}

export function outcomeMessage(locale: string, truth: ResponseTruth, actionLabel: string) {
  if (locale !== "ar") {
    if (truth === "تم التنفيذ") return `Executed: ${actionLabel}`;
    if (truth === "queued_for_review") return `Saved as an analyst plan: ${actionLabel}`;
    if (truth === "blocked_by_guardrail") return `Blocked by guardrail: ${actionLabel}`;
    return `Failed: ${actionLabel}`;
  }

  if (truth === "تم التنفيذ") return `تم تنفيذ الإجراء بنجاح: ${actionLabel}`;
  if (truth === "queued_for_review") return `تم حفظ هذا الإجراء كخطة تنفيذ للمحلل ولم يُنفذ تلقائيًا: ${actionLabel}`;
  if (truth === "blocked_by_guardrail") return `تم حجب الإجراء بواسطة حاجز أمان: ${actionLabel}`;
  return `تعذر تنفيذ الإجراء الآن: ${actionLabel}`;
}

export function guardrailReason(locale: string, _kind: string, target?: string) {
  const item = target ? ` (${target})` : "";
  if (locale !== "ar") {
    return `Action blocked by guardrail for a sensitive runtime item${item}.`;
  }
  return `تم حجب الإجراء بواسطة حاجز أمان لأن العنصر حساس تشغيليًا${item}.`;
}

export function deriveActionImpact(locale: string, truth: ResponseTruth, action?: string | null) {
  const key = String(action || "").toLowerCase();

  if (locale !== "ar") {
    if (truth === "تم التنفيذ" && key.includes("isolate")) return "Initial containment";
    if (truth === "تم التنفيذ") return "Action taken";
    if (truth === "queued_for_review") return "Analyst plan recorded";
    if (truth === "blocked_by_guardrail") return "No state change";
    return "No confirmed change";
  }

  if (truth === "تم التنفيذ" && key.includes("isolate")) return "احتواء أولي";
  if (truth === "تم التنفيذ") return "تم اتخاذ إجراء";
  if (truth === "queued_for_review") return "سُجلت خطة إجراء";
  if (truth === "blocked_by_guardrail") return "لم تتغير الحالة";
  return "لا يوجد تغيير مؤكد";
}
