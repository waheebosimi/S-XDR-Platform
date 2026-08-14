"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";

type AnyObj = Record<string, any>;
type Tab = "account" | "users" | "response" | "protected" | "thresholds" | "rules" | "integrations" | "reports" | "performance" | "notifications";

const tabs: Array<{ id: Tab; label: string }> = [
  { id: "account", label: "الحساب والأمان" },
  { id: "users", label: "المستخدمون والصلاحيات" },
  { id: "response", label: "سياسة الاستجابة" },
  { id: "protected", label: "الأصول المحمية" },
  { id: "thresholds", label: "عتبات الخطر" },
  { id: "rules", label: "القواعد" },
  { id: "integrations", label: "حالة التكاملات" },
  { id: "reports", label: "التقارير والأدلة" },
  { id: "performance", label: "الأداء" },
  { id: "notifications", label: "الإشعارات" },
];

const permissionLabels: Record<string, string> = {
  view_alerts: "عرض التنبيهات",
  view_cases: "عرض القضايا",
  manage_cases: "إدارة القضايا",
  view_assets: "عرض الأصول",
  view_response: "عرض الاستجابة",
  approve_response: "اعتماد الاستجابة",
  execute_response: "تنفيذ الاستجابة",
  manage_watchlist: "إدارة المراقبة",
  manage_rules: "إدارة القواعد",
  manage_playbooks: "إدارة خطط العمل",
  view_reports: "عرض التقارير",
  manage_users: "إدارة المستخدمين",
  view_system: "عرض النظام",
};

const roleLabels: Record<string, string> = {
  admin: "مدير النظام",
  analyst: "محلل أمني",
  responder: "منفذ استجابة",
  auditor: "مدقق",
  viewer: "مشاهد",
};

const ruleSources = [
  { value: "wazuh", label: "Wazuh" },
  { value: "suricata", label: "Suricata" },
  { value: "both", label: "كلاهما" },
];

const ruleSeverities = [
  { value: "low", label: "منخفضة" },
  { value: "medium", label: "متوسطة" },
  { value: "high", label: "عالية" },
  { value: "critical", label: "حرجة" },
];

const ruleCategories = [
  "authentication",
  "file_integrity",
  "network",
  "malware",
  "compliance",
  "endpoint",
  "custom",
];

const conditionTypes = [
  { value: "contains", label: "يحتوي" },
  { value: "equals", label: "يساوي" },
  { value: "regex", label: "تعبير نمطي" },
  { value: "severity_at_least", label: "الشدة على الأقل" },
  { value: "source_is", label: "المصدر هو" },
  { value: "asset_is", label: "الأصل هو" },
];

const conditionFields = ["rule.description", "rule.id", "src_ip", "dest_ip", "agent.name", "signature", "classification"];

const responseActions = [
  { value: "none", label: "بدون إجراء", tone: "slate" },
  { value: "check_agent", label: "فحص الوكيل", tone: "green" },
  { value: "collect_evidence", label: "جمع الأدلة", tone: "green" },
  { value: "add_watchlist", label: "إضافة للمراقبة", tone: "green" },
  { value: "run_full_scan", label: "فحص كامل", tone: "amber" },
  { value: "block_ip", label: "حظر IP - محمي", tone: "amber" },
  { value: "isolate_endpoint", label: "عزل الأصل - خطير ويتطلب اعتماد", tone: "red" },
];

function text(v: any, fallback = "—") {
  if (v === null || v === undefined || v === "") return fallback;
  return String(v);
}

function n(v: any) {
  const x = Number(v);
  return Number.isFinite(x) ? x : 0;
}

function fmt(v: any) {
  if (!v) return "—";
  const d = new Date(String(v));
  if (Number.isNaN(d.getTime())) return String(v);
  return new Intl.DateTimeFormat("ar", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }).format(d);
}

function listFrom(payload: any): AnyObj[] {
  if (Array.isArray(payload)) return payload.filter((x) => x && typeof x === "object");
  for (const key of ["items", "users", "rules", "actions", "response", "data"]) {
    if (Array.isArray(payload?.[key])) return payload[key];
  }
  return [];
}

async function api(path: string, init?: RequestInit) {
  const res = await fetch(path, {
    cache: "no-store",
    ...init,
    headers: { ...(init?.body ? { "content-type": "application/json" } : {}), ...(init?.headers || {}) },
  });
  const raw = await res.text();
  let data: any = {};
  try {
    data = raw ? JSON.parse(raw) : {};
  } catch {
    data = { raw };
  }
  if (!res.ok) {
    const err = new Error(data?.message || data?.detail || `${res.status}`);
    (err as any).status = res.status;
    throw err;
  }
  return data;
}

function Box({ title, value, hint, tone = "cyan" }: { title: string; value: any; hint?: string; tone?: "cyan" | "green" | "amber" | "red" | "slate" }) {
  const cls = {
    cyan: "text-cyan-100",
    green: "text-emerald-100",
    amber: "text-amber-100",
    red: "text-rose-100",
    slate: "text-slate-100",
  }[tone];
  return (
    <div className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
      <div className="text-xs font-bold text-slate-500">{title}</div>
      <div className={`mt-2 text-2xl font-black ${cls}`}>{text(value)}</div>
      {hint ? <div className="mt-2 text-xs leading-6 text-slate-500">{hint}</div> : null}
    </div>
  );
}

function Pill({ children, tone = "slate" }: { children: any; tone?: "green" | "amber" | "red" | "cyan" | "slate" }) {
  const cls = {
    green: "border-emerald-400/30 bg-emerald-500/10 text-emerald-100",
    amber: "border-amber-400/30 bg-amber-500/10 text-amber-100",
    red: "border-rose-400/30 bg-rose-500/10 text-rose-100",
    cyan: "border-cyan-400/30 bg-cyan-500/10 text-cyan-100",
    slate: "border-white/10 bg-white/[0.04] text-slate-300",
  }[tone];
  return <span className={`inline-flex rounded-full border px-2.5 py-1 text-[11px] font-black ${cls}`}>{children}</span>;
}

function PermissionBlock({ status, text: body }: { status?: number; text: string }) {
  return (
    <div className="rounded-2xl border border-amber-400/30 bg-amber-500/10 p-4 text-sm leading-7 text-amber-100">
      {status === 403 ? "لا تملك صلاحية تنفيذ هذا الإجراء. " : null}
      {body}
    </div>
  );
}

export function AdminControlCenter({ locale }: { locale: string }) {
  const [tab, setTab] = useState<Tab>("users");
  const [me, setMe] = useState<AnyObj | null>(null);
  const [usersPayload, setUsersPayload] = useState<AnyObj | null>(null);
  const [rulesPayload, setRulesPayload] = useState<AnyObj | null>(null);
  const [health, setHealth] = useState<AnyObj | null>(null);
  const [fresh, setFresh] = useState<AnyObj | null>(null);
  const [identity, setIdentity] = useState<AnyObj | null>(null);
  const [watchlist, setWatchlist] = useState<AnyObj | null>(null);
  const [response, setResponse] = useState<AnyObj | null>(null);
  const [readiness, setReadiness] = useState<AnyObj | null>(null);
  const [activeAudit, setActiveAudit] = useState<AnyObj | null>(null);
  const [settings, setSettings] = useState<Record<string, AnyObj>>({});
  const [errors, setErrors] = useState<Record<string, { status?: number; message: string }>>({});
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [newUser, setNewUser] = useState({ username: "", display_name: "", password: "", role: "analyst", enabled: true, must_change_password: true });
  const [passwordForm, setPasswordForm] = useState({ old_password: "", new_password: "", confirm_password: "" });
  const [resetForms, setResetForms] = useState<Record<string, { password: string; must_change_password: boolean }>>({});
  const [editingRuleId, setEditingRuleId] = useState("");
  const [ruleDraft, setRuleDraft] = useState({
    name: "",
    description: "",
    enabled: true,
    severity: "medium",
    source: "wazuh",
    category: "custom",
    condition_type: "contains",
    condition_field: "rule.description",
    condition_value: "",
    recommendation: "",
    response_action: "none",
    risk_delta: 0,
    confidence_delta: 0,
  });

  const user = me?.user || {};
  const perms = new Set<string>(user.permissions || []);
  const isAdmin = String(user.role || "") === "admin" || perms.has("manage_users");
  const canManageRules = perms.has("manage_rules");
  const users = listFrom(usersPayload);
  const roles = (usersPayload?.roles || {}) as Record<string, string[]>;
  const rules = listFrom(rulesPayload);
  const assets = listFrom(identity);
  const watchItems = listFrom(watchlist);
  const responseItems = listFrom(response);
  const auditItems = listFrom(activeAudit);
  const protectedAssets = settings["protected-assets"]?.items || readiness?.config?.protected_agents?.map((asset: string) => ({ asset, reason: "من سياسة Active Response الحالية" })) || [];

  async function loadOne(key: string, path: string, setter: (v: any) => void) {
    try {
      setter(await api(path));
      setErrors((x) => {
        const next = { ...x };
        delete next[key];
        return next;
      });
    } catch (e: any) {
      setErrors((x) => ({ ...x, [key]: { status: e?.status, message: e?.message || "تعذر التحميل" } }));
    }
  }

  async function load() {
    await Promise.all([
      loadOne("me", "/api/auth/me", setMe),
      loadOne("users", "/api/users", setUsersPayload),
      loadOne("rules", "/api/rules", setRulesPayload),
      loadOne("health", "/api/system/health", setHealth),
      loadOne("fresh", "/api/operations/runtime/freshness?period=7d", setFresh),
      loadOne("identity", "/api/operations/assets/identity-map?period=7d", setIdentity),
      loadOne("watchlist", "/api/operations/watchlist", setWatchlist),
      loadOne("response", "/api/operations/response", setResponse),
      loadOne("readiness", "/api/operations/active-response/isolation/readiness?asset=my-computer", setReadiness),
      loadOne("activeAudit", "/api/operations/active-response/audit?limit=80", setActiveAudit),
      ...["response-policy", "protected-assets", "risk-thresholds", "reports-evidence", "performance", "notifications", "integrations-status"].map((name) =>
        loadOne(`settings-${name}`, `/api/settings/${name}`, (v) => setSettings((x) => ({ ...x, [name]: v.settings || v })))
      ),
    ]);
  }

  useEffect(() => {
    load();
  }, []);

  async function addUser(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setNotice("");
    try {
      await api("/api/users", { method: "POST", body: JSON.stringify(newUser) });
      setNotice("تم حفظ المستخدم.");
      setNewUser({ username: "", display_name: "", password: "", role: "analyst", enabled: true, must_change_password: true });
      await loadOne("users", "/api/users", setUsersPayload);
    } catch (e: any) {
      setErrors((x) => ({ ...x, users: { status: e?.status, message: e?.status === 403 ? "لا تملك صلاحية تنفيذ هذا الإجراء" : e?.message || "تعذر حفظ المستخدم" } }));
    } finally {
      setBusy(false);
    }
  }

  async function toggleUser(userId: string, enabled: boolean) {
    setBusy(true);
    setNotice("");
    try {
      await api(`/api/users/${encodeURIComponent(userId)}`, { method: "PATCH", body: JSON.stringify({ enabled }) });
      setNotice(enabled ? "تم تفعيل المستخدم." : "تم تعطيل المستخدم.");
      await loadOne("users", "/api/users", setUsersPayload);
    } catch (e: any) {
      setErrors((x) => ({ ...x, users: { status: e?.status, message: e?.status === 403 ? "لا تملك صلاحية تنفيذ هذا الإجراء" : e?.message || "تعذر تحديث المستخدم" } }));
    } finally {
      setBusy(false);
    }
  }

  async function resetUserPassword(userId: string) {
    const form = resetForms[userId] || { password: "", must_change_password: true };
    if (!form.password || form.password.length < 8) {
      setErrors((x) => ({ ...x, users: { message: "كلمة المرور المؤقتة يجب ألا تقل عن 8 أحرف." } }));
      return;
    }
    setBusy(true);
    setNotice("");
    try {
      await api(`/api/users/${encodeURIComponent(userId)}`, {
        method: "PATCH",
        body: JSON.stringify({ password: form.password, must_change_password: form.must_change_password }),
      });
      setResetForms((x) => ({ ...x, [userId]: { password: "", must_change_password: true } }));
      setNotice("تمت إعادة تعيين كلمة المرور.");
      await loadOne("users", "/api/users", setUsersPayload);
    } catch (e: any) {
      setErrors((x) => ({ ...x, users: { status: e?.status, message: e?.status === 403 ? "لا تملك صلاحية تنفيذ هذا الإجراء" : e?.message || "تعذر إعادة تعيين كلمة المرور" } }));
    } finally {
      setBusy(false);
    }
  }

  async function changePassword(e: React.FormEvent) {
    e.preventDefault();
    setNotice("");
    if (!passwordForm.old_password || !passwordForm.new_password || !passwordForm.confirm_password) {
      setErrors((x) => ({ ...x, account: { message: "كل حقول كلمة المرور مطلوبة." } }));
      return;
    }
    if (passwordForm.new_password.length < 8) {
      setErrors((x) => ({ ...x, account: { message: "كلمة المرور الجديدة يجب ألا تقل عن 8 أحرف." } }));
      return;
    }
    if (passwordForm.new_password !== passwordForm.confirm_password) {
      setErrors((x) => ({ ...x, account: { message: "تأكيد كلمة المرور غير مطابق." } }));
      return;
    }
    setBusy(true);
    try {
      await api("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ old_password: passwordForm.old_password, new_password: passwordForm.new_password }),
      });
      setPasswordForm({ old_password: "", new_password: "", confirm_password: "" });
      setNotice("تم تغيير كلمة المرور بنجاح.");
      await loadOne("me", "/api/auth/me", setMe);
    } catch (e: any) {
      setErrors((x) => ({ ...x, account: { status: e?.status, message: e?.message || "تعذر تغيير كلمة المرور" } }));
    } finally {
      setBusy(false);
    }
  }

  async function deleteUser(id: string) {
    setBusy(true);
    setNotice("");
    try {
      await api(`/api/users/${encodeURIComponent(id)}`, { method: "DELETE" });
      setNotice("تم حذف المستخدم.");
      await loadOne("users", "/api/users", setUsersPayload);
    } catch (e: any) {
      setErrors((x) => ({ ...x, users: { status: e?.status, message: e?.status === 403 ? "لا تملك صلاحية تنفيذ هذا الإجراء" : e?.message || "تعذر حذف المستخدم" } }));
    } finally {
      setBusy(false);
    }
  }

  async function saveSetting(name: string, value: AnyObj) {
    setBusy(true);
    setNotice("");
    try {
      const saved = await api(`/api/settings/${name}`, { method: "PATCH", body: JSON.stringify(value) });
      setSettings((x) => ({ ...x, [name]: saved.settings || value }));
      setNotice("تم حفظ الإعدادات في backend.");
    } catch (e: any) {
      setErrors((x) => ({ ...x, [`settings-${name}`]: { status: e?.status, message: e?.status === 403 ? "لا تملك صلاحية تنفيذ هذا الإجراء" : e?.message || "تعذر حفظ الإعدادات" } }));
    } finally {
      setBusy(false);
    }
  }

  function setSettingField(name: string, key: string, value: any) {
    setSettings((x) => ({ ...x, [name]: { ...(x[name] || {}), [key]: value } }));
  }

  async function addProtectedAsset(asset: string, reason: string) {
    if (!asset.trim()) return;
    const current = settings["protected-assets"] || { items: [] };
    const next = { ...current, items: [...(current.items || []), { asset: asset.trim(), reason: reason.trim() || "حماية يدوية" }], prevent_isolation: true };
    await saveSetting("protected-assets", next);
  }

  async function removeProtectedAsset(asset: string) {
    const current = settings["protected-assets"] || { items: [] };
    await saveSetting("protected-assets", { ...current, items: (current.items || []).filter((x: AnyObj) => text(x.asset) !== asset) });
  }

  async function createRule(e: React.FormEvent) {
    e.preventDefault();
    if (!ruleDraft.name.trim() || !ruleDraft.source || !ruleDraft.condition_value.trim()) {
      setErrors((x) => ({ ...x, rules: { message: "لا يمكن حفظ قاعدة بدون اسم ومصدر وشرط واحد على الأقل." } }));
      return;
    }
    setBusy(true);
    setNotice("");
    try {
      const payload = {
        name: ruleDraft.name.trim(),
        description: ruleDraft.description.trim(),
        enabled: ruleDraft.enabled,
        severity: ruleDraft.severity,
        source: ruleDraft.source,
        category: ruleDraft.category,
        conditions: [{ type: ruleDraft.condition_type, field: ruleDraft.condition_field, value: ruleDraft.condition_value.trim() }],
        recommendation: ruleDraft.recommendation.trim(),
        response_action: ruleDraft.response_action,
        risk_delta: ruleDraft.risk_delta,
        confidence_delta: ruleDraft.confidence_delta,
      };
      await api(editingRuleId ? `/api/rules/${encodeURIComponent(editingRuleId)}` : "/api/rules", {
        method: editingRuleId ? "PATCH" : "POST",
        body: JSON.stringify({
          ...(editingRuleId ? { rule: payload } : payload),
        }),
      });
      setNotice(editingRuleId ? "تم تعديل القاعدة." : "تم حفظ القاعدة.");
      setRuleDraft({ name: "", description: "", enabled: true, severity: "medium", source: "wazuh", category: "custom", condition_type: "contains", condition_field: "rule.description", condition_value: "", recommendation: "", response_action: "none", risk_delta: 0, confidence_delta: 0 });
      setEditingRuleId("");
      await loadOne("rules", "/api/rules", setRulesPayload);
    } catch (e: any) {
      setErrors((x) => ({ ...x, rules: { status: e?.status, message: e?.status === 403 ? "لا تملك صلاحية تنفيذ هذا الإجراء" : e?.message || "تعذر حفظ القاعدة" } }));
    } finally {
      setBusy(false);
    }
  }

  function editRule(rule: AnyObj) {
    const condition = Array.isArray(rule.conditions) && rule.conditions[0] ? rule.conditions[0] : {};
    setEditingRuleId(text(rule.id, ""));
    setRuleDraft({
      name: text(rule.name || rule.name_ar, ""),
      description: text(rule.description || rule.description_ar, ""),
      enabled: rule.enabled !== false,
      severity: ["low", "medium", "high", "critical"].includes(String(rule.severity)) ? String(rule.severity) : "medium",
      source: ["wazuh", "suricata", "both"].includes(String(rule.source)) ? String(rule.source) : "wazuh",
      category: ruleCategories.includes(String(rule.category)) ? String(rule.category) : "custom",
      condition_type: String(condition.type || "contains"),
      condition_field: String(condition.field || "rule.description"),
      condition_value: text(condition.value || condition.source || "", ""),
      recommendation: text(rule.recommendation, ""),
      response_action: responseActions.some((x) => x.value === rule.response_action) ? String(rule.response_action) : "none",
      risk_delta: n(rule.risk_delta),
      confidence_delta: n(rule.confidence_delta),
    });
    setTab("rules");
  }

  async function testRule() {
    if (!ruleDraft.name.trim() || !ruleDraft.source || !ruleDraft.condition_value.trim()) {
      setErrors((x) => ({ ...x, rules: { message: "اختبار القاعدة يحتاج اسمًا ومصدرًا وشرطًا واضحًا." } }));
      return;
    }
    setBusy(true);
    try {
      const result = await api("/api/rules/test", {
        method: "POST",
        body: JSON.stringify({
          rule: {
            name: ruleDraft.name.trim(),
            source: ruleDraft.source,
            severity: ruleDraft.severity,
            category: ruleDraft.category,
            conditions: [{ type: ruleDraft.condition_type, field: ruleDraft.condition_field, value: ruleDraft.condition_value.trim() }],
            response_action: ruleDraft.response_action,
          },
          sample_event: { source: ruleDraft.source, [ruleDraft.condition_field]: ruleDraft.condition_value },
        }),
      });
      setNotice(result?.matched ? "اختبار dry-run مطابق. لم يتم تنفيذ أي إجراء." : "اختبار dry-run اكتمل بدون تنفيذ إجراء.");
    } catch (e: any) {
      setErrors((x) => ({ ...x, rules: { status: e?.status, message: e?.message || "تعذر اختبار القاعدة" } }));
    } finally {
      setBusy(false);
    }
  }

  async function ruleAction(id: string, action: "enable" | "disable" | "clone" | "delete") {
    setBusy(true);
    try {
      const method = action === "delete" ? "DELETE" : "POST";
      const path = action === "delete" ? `/api/rules/${encodeURIComponent(id)}` : `/api/rules/${encodeURIComponent(id)}/${action}`;
      await api(path, { method });
      await loadOne("rules", "/api/rules", setRulesPayload);
      setNotice("تم تنفيذ إجراء القاعدة.");
    } catch (e: any) {
      setErrors((x) => ({ ...x, rules: { status: e?.status, message: e?.status === 403 ? "لا تملك صلاحية تنفيذ هذا الإجراء" : e?.message || "تعذر تنفيذ الإجراء" } }));
    } finally {
      setBusy(false);
    }
  }

  const integrationRows = [
    { name: "Core API", ok: health?.status === "healthy" || health?.status === "degraded", detail: text(health?.generated_at) },
    { name: "Core Worker", ok: Boolean(fresh?.summary || fresh?.status), detail: text(fresh?.status || "تظهر من بيانات الجاهزية") },
    { name: "Redis", ok: Boolean(health?.redis?.ok), detail: `prefix: ${text(health?.redis?.prefix)}` },
    { name: "Wazuh", ok: Boolean(health?.connectors?.wazuh?.ok), detail: `${n(health?.connectors?.wazuh?.cached_events)} حدث مخزن` },
    { name: "Suricata", ok: Boolean(health?.connectors?.suricata?.ok), detail: `${n(health?.connectors?.suricata?.security_alerts)} تنبيه أمني` },
  ];

  return (
    <main dir="rtl" className="min-h-screen bg-[#050713] p-5 text-slate-100">
      <section className="mb-4 border-b border-white/10 pb-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <div className="text-xs text-slate-500">الرئيسية / الإدارة</div>
            <h1 className="mt-1 text-3xl font-black">مركز إدارة النظام</h1>
          </div>
          <div className="flex flex-wrap gap-2">
            <Link href={`/${locale}/system`} className="rounded-xl border border-white/10 px-3 py-2 text-xs font-black text-slate-300 hover:bg-white/[0.04]">صحة النظام</Link>
            <Link href={`/${locale}/audit`} className="rounded-xl border border-white/10 px-3 py-2 text-xs font-black text-slate-300 hover:bg-white/[0.04]">سجل التدقيق</Link>
            <button onClick={load} className="rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-3 py-2 text-xs font-black text-cyan-100">تحديث</button>
          </div>
        </div>
        <div className="mt-4 flex flex-wrap gap-2">
          {tabs.map((t) => (
            <button key={t.id} onClick={() => setTab(t.id)} className={`rounded-xl border px-3 py-2 text-xs font-black ${tab === t.id ? "border-cyan-400/40 bg-cyan-500/10 text-cyan-100" : "border-white/10 text-slate-400 hover:bg-white/[0.04]"}`}>
              {t.label}
            </button>
          ))}
        </div>
        {notice ? <div className="mt-3 rounded-2xl border border-emerald-400/30 bg-emerald-500/10 p-3 text-sm text-emerald-100">{notice}</div> : null}
      </section>

      {tab === "account" ? (
        <section className="grid gap-4 xl:grid-cols-[390px_minmax(0,1fr)]">
          <div className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
            <div className="text-sm font-black">المستخدم الحالي</div>
            <div className="mt-3 text-2xl font-black text-cyan-100">{text(user.display_name || user.username)}</div>
            <div className="mt-2 flex flex-wrap gap-2">
              <Pill tone="cyan">{roleLabels[user.role] || text(user.role)}</Pill>
              {user.must_change_password ? <Pill tone="red">يجب تغيير كلمة المرور</Pill> : <Pill tone="green">الحساب جاهز</Pill>}
            </div>
            <div className="mt-3 text-xs leading-6 text-slate-500">تستخدم العمليات المحمية هوية هذا المستخدم من الجلسة، وليس من قيم يرسلها المتصفح.</div>
          </div>
          <form onSubmit={changePassword} className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
            <div className="mb-3 text-sm font-black">تغيير كلمة المرور</div>
            {errors.account ? <PermissionBlock status={errors.account.status} text={errors.account.message} /> : null}
            <div className="mt-3 grid gap-3 md:grid-cols-3">
              <input type="password" value={passwordForm.old_password} onChange={(e) => setPasswordForm({ ...passwordForm, old_password: e.target.value })} placeholder="كلمة المرور الحالية" className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
              <input type="password" value={passwordForm.new_password} onChange={(e) => setPasswordForm({ ...passwordForm, new_password: e.target.value })} placeholder="كلمة المرور الجديدة" className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
              <input type="password" value={passwordForm.confirm_password} onChange={(e) => setPasswordForm({ ...passwordForm, confirm_password: e.target.value })} placeholder="تأكيد كلمة المرور الجديدة" className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
            </div>
            <button disabled={busy} className="mt-3 rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-4 py-2 text-sm font-black text-cyan-100 disabled:opacity-50">تغيير كلمة المرور</button>
          </form>
        </section>
      ) : null}

      {tab === "users" ? (
        <section className="grid gap-4 xl:grid-cols-[390px_minmax(0,1fr)]">
          <div className="space-y-4">
            <div className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
              <div className="text-sm font-black">المستخدم الحالي</div>
              <div className="mt-3 text-2xl font-black text-cyan-100">{text(user.display_name || user.username)}</div>
              <div className="mt-2 flex flex-wrap gap-2">
                <Pill tone="cyan">{roleLabels[user.role] || text(user.role)}</Pill>
                {user.must_change_password ? <Pill tone="red">يجب تغيير كلمة المرور</Pill> : null}
              </div>
            </div>
            {isAdmin ? (
              <form onSubmit={addUser} className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
                <div className="text-sm font-black">إضافة مستخدم</div>
                <div className="mt-3 grid gap-2">
                  <input required value={newUser.username} onChange={(e) => setNewUser({ ...newUser, username: e.target.value })} placeholder="اسم المستخدم" className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
                  <input value={newUser.display_name} onChange={(e) => setNewUser({ ...newUser, display_name: e.target.value })} placeholder="الاسم الظاهر" className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
                  <input required type="password" value={newUser.password} onChange={(e) => setNewUser({ ...newUser, password: e.target.value })} placeholder="كلمة المرور" className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
                  <select value={newUser.role} onChange={(e) => setNewUser({ ...newUser, role: e.target.value })} className="rounded-xl border border-white/10 bg-[#090f1d] px-3 py-2 text-sm outline-none">
                    {Object.keys(roles).length ? Object.keys(roles).map((r) => <option key={r} value={r}>{roleLabels[r] || r}</option>) : ["admin", "analyst", "viewer"].map((r) => <option key={r} value={r}>{roleLabels[r]}</option>)}
                  </select>
                  <label className="flex items-center gap-2 rounded-xl border border-white/10 px-3 py-2 text-xs font-bold text-slate-300">
                    <input type="checkbox" checked={newUser.enabled} onChange={(e) => setNewUser({ ...newUser, enabled: e.target.checked })} />
                    مفعل
                  </label>
                  <label className="flex items-center gap-2 rounded-xl border border-white/10 px-3 py-2 text-xs font-bold text-slate-300">
                    <input type="checkbox" checked={newUser.must_change_password} onChange={(e) => setNewUser({ ...newUser, must_change_password: e.target.checked })} />
                    يطلب تغيير كلمة المرور عند الدخول
                  </label>
                  <button disabled={busy} className="rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-3 py-2 text-sm font-black text-cyan-100 disabled:opacity-50">حفظ المستخدم</button>
                </div>
              </form>
            ) : (
              <PermissionBlock status={403} text="هذه الصفحة تتطلب صلاحية مدير النظام لإدارة المستخدمين." />
            )}
          </div>

          <div className="space-y-4">
            {errors.users ? <PermissionBlock status={errors.users.status} text={errors.users.message} /> : null}
            <div className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
              <div className="mb-3 text-sm font-black">المستخدمون الحاليون</div>
              <div className="overflow-x-auto">
                <table className="w-full text-right text-xs">
                  <thead className="text-slate-500"><tr><th className="py-2">المستخدم</th><th>الدور</th><th>الصلاحيات</th><th>الحالة</th><th>إجراء</th></tr></thead>
                  <tbody>
                    {users.map((u, i) => {
                      const id = String(u.id || u.username || i);
                      return (
                        <tr key={id} className="border-t border-white/10">
                          <td className="py-3"><div className="font-black text-cyan-100">{text(u.display_name || u.username)}</div><div className="text-slate-500">{text(u.username)}</div></td>
                          <td>{roleLabels[u.role] || text(u.role)}</td>
                          <td><div className="flex max-w-[420px] flex-wrap gap-1">{(u.permissions || []).slice(0, 8).map((p: string) => <Pill key={p}>{permissionLabels[p] || p}</Pill>)}</div></td>
                          <td>{u.must_change_password ? <Pill tone="red">يجب تغيير كلمة المرور</Pill> : u.enabled === false ? <Pill tone="amber">معطل</Pill> : <Pill tone="green">مفعل</Pill>}</td>
                          <td className="py-3">
                            {isAdmin ? (
                              <div className="grid min-w-[260px] gap-2">
                                <div className="flex flex-wrap gap-1">
                                <button onClick={() => toggleUser(id, u.enabled === false)} disabled={busy || id === user.id} className="rounded-lg border border-white/10 px-2 py-1 text-slate-100 disabled:opacity-40">{u.enabled === false ? "تفعيل" : "تعطيل"}</button>
                                <button onClick={() => deleteUser(id)} disabled={busy || id === user.id} className="rounded-lg border border-rose-400/25 px-2 py-1 text-rose-100 disabled:opacity-40">حذف</button>
                                </div>
                                <div className="grid gap-1 sm:grid-cols-[1fr_auto]">
                                  <input
                                    type="password"
                                    value={resetForms[id]?.password || ""}
                                    onChange={(e) => setResetForms((x) => ({ ...x, [id]: { password: e.target.value, must_change_password: x[id]?.must_change_password ?? true } }))}
                                    placeholder="كلمة مرور مؤقتة"
                                    className="rounded-lg border border-white/10 bg-black/20 px-2 py-1 text-xs outline-none"
                                  />
                                  <button onClick={() => resetUserPassword(id)} disabled={busy || id === user.id || !(resetForms[id]?.password)} className="rounded-lg border border-cyan-400/25 px-2 py-1 text-cyan-100 disabled:opacity-40">إعادة تعيين</button>
                                </div>
                                <label className="flex items-center gap-2 text-[11px] text-slate-400">
                                  <input
                                    type="checkbox"
                                    checked={resetForms[id]?.must_change_password ?? true}
                                    onChange={(e) => setResetForms((x) => ({ ...x, [id]: { password: x[id]?.password || "", must_change_password: e.target.checked } }))}
                                  />
                                  فرض تغيير كلمة المرور
                                </label>
                              </div>
                            ) : <span className="text-slate-500">غير مصرح</span>}
                          </td>
                        </tr>
                      );
                    })}
                    {!users.length ? <tr><td colSpan={5} className="py-8 text-center text-slate-500">لا توجد بيانات مستخدمين متاحة.</td></tr> : null}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
              <div className="mb-3 text-sm font-black">صلاحيات الأدوار</div>
              <div className="grid gap-2 md:grid-cols-2">
                {Object.entries(roles).map(([role, ps]) => (
                  <div key={role} className="rounded-xl border border-white/10 p-3">
                    <div className="font-black text-cyan-100">{roleLabels[role] || role}</div>
                    <div className="mt-2 flex flex-wrap gap-1">{ps.map((p) => <Pill key={p}>{permissionLabels[p] || p}</Pill>)}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>
      ) : null}

      {tab === "response" ? (
        <section className="grid gap-4 lg:grid-cols-3">
          <PolicyCard title="إجراءات آمنة" items={["فحص حالة الوكيل", "جمع الأدلة", "إضافة إلى المراقبة"]} hint="تظهر كإجراءات منخفضة المخاطر، ولا تعزل الأصل تلقائيًا." />
          <PolicyCard title="إجراءات محمية" items={["فحص كامل", "حظر عنوان IP"]} hint="تتطلب صلاحية تنفيذ الاستجابة وتأكيدًا عند الحاجة." />
          <PolicyCard title="إجراءات خطيرة" items={["عزل الأصل"]} hint="لا تعمل تلقائيًا. العزل يتطلب جاهزية واعتمادًا وتأكيدًا كتابيًا، والأصول المحمية ممنوعة من العزل." tone="red" />
          <SettingsPanel
            className="lg:col-span-3"
            title="سياسة الاستجابة القابلة للحفظ"
            name="response-policy"
            data={settings["response-policy"] || {}}
            fields={[
              ["autopilot_enabled", "تفعيل التنفيذ الآلي العام", "bool"],
              ["safe_autopilot_enabled", "تفعيل التنفيذ الآلي الآمن فقط", "bool"],
              ["require_approval_for_guarded_actions", "طلب اعتماد للإجراءات المحمية", "bool"],
              ["require_confirmation_for_dangerous_actions", "طلب تأكيد للإجراءات الخطيرة", "bool"],
              ["default_response_actor_mode", "مصدر هوية المنفذ", "text"],
            ]}
            onField={setSettingField}
            onSave={() => saveSetting("response-policy", settings["response-policy"] || {})}
            busy={busy}
          />
          <div className="lg:col-span-3 rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
            <div className="text-sm font-black">قرارات الاستجابة الحالية</div>
            <div className="mt-3 grid gap-3 md:grid-cols-4">
              <Box title="الإجمالي" value={responseItems.length} />
              <Box title="جاهزة" value={responseItems.filter((x) => ["ready", "جاهز"].includes(String(x.status || "").toLowerCase())).length} tone="green" />
              <Box title="تحتاج اعتماد" value={responseItems.filter((x) => String(x.status || "").includes("approval")).length} tone="amber" />
              <Box title="منفذة" value={responseItems.filter((x) => ["executed", "تم التنفيذ"].includes(String(x.status || "").toLowerCase())).length} tone="cyan" />
            </div>
          </div>
        </section>
      ) : null}

      {tab === "protected" ? (
        <section className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_380px]">
          <div className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
            <div className="text-sm font-black">الأصول المحمية من العزل</div>
            <div className="mt-3 grid gap-2 md:grid-cols-3">
              {protectedAssets.map((a: AnyObj) => <div key={text(a.asset)} className="rounded-xl border border-rose-400/20 bg-rose-500/10 p-3"><div className="font-black text-rose-100">{text(a.asset)}</div><div className="mt-1 text-xs text-rose-100/70">{text(a.reason)}</div>{isAdmin ? <button onClick={() => removeProtectedAsset(text(a.asset))} className="mt-2 rounded-lg border border-rose-300/30 px-2 py-1 text-[11px] font-black">حذف</button> : null}</div>)}
            </div>
            {isAdmin ? <ProtectedAssetForm onAdd={addProtectedAsset} busy={busy} /> : <PermissionBlock status={403} text="تعديل الأصول المحمية يتطلب صلاحية إدارة الإعدادات." />}
            <div className="mt-3 rounded-xl border border-white/10 p-3 text-sm leading-7 text-slate-400">يتم حفظ هذه القائمة في backend وتستخدم كسياسة إدارية لمنع عزل الأصول المحمية من الواجهة.</div>
          </div>
          <div className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
            <div className="text-sm font-black">جاهزية العزل</div>
            <div className="mt-3"><Pill tone={readiness?.ready ? "green" : "amber"}>{readiness?.ready ? "جاهز" : "غير جاهز"}</Pill></div>
            <div className="mt-3 text-sm leading-7 text-slate-400">{text(readiness?.message_ar, "غير متوفر حاليًا")}</div>
          </div>
          <div className="lg:col-span-2 rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
            <div className="mb-3 text-sm font-black">الأصول المعروفة</div>
            <div className="grid gap-2 md:grid-cols-3">
              {assets.slice(0, 18).map((a) => <div key={text(a.asset)} className="rounded-xl border border-white/10 p-3"><div className="font-black text-cyan-100">{text(a.asset)}</div><div className="mt-1 text-xs text-slate-500">الخطر: {text(a.risk_max, "0")}، التنبيهات: {text(a.alert_groups, "0")}</div></div>)}
              {!assets.length ? <div className="text-sm text-slate-500">لا توجد أصول متاحة من API الهوية.</div> : null}
            </div>
          </div>
        </section>
      ) : null}

      {tab === "thresholds" ? (
        <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          <SettingsPanel
            className="md:col-span-2 xl:col-span-4"
            title="عتبات الخطر والثقة"
            name="risk-thresholds"
            data={settings["risk-thresholds"] || {}}
            fields={[
              ["case_open_threshold", "عتبة فتح القضية", "number"],
              ["high_risk_threshold", "عتبة الخطر العالي", "number"],
              ["critical_risk_threshold", "عتبة الخطر الحرج", "number"],
              ["hybrid_min_host_evidence", "أدلة الجهاز المطلوبة للهجين", "number"],
              ["hybrid_min_network_evidence", "أدلة الشبكة المطلوبة للهجين", "number"],
              ["confidence_minimum", "الحد الأدنى للثقة", "number"],
              ["external_observable_risk_cap", "سقف خطر المؤشر الخارجي", "number"],
            ]}
            onField={setSettingField}
            onSave={() => saveSetting("risk-thresholds", settings["risk-thresholds"] || {})}
            busy={busy}
          />
        </section>
      ) : null}

      {tab === "rules" ? (
        <section className="grid gap-4 xl:grid-cols-[380px_minmax(0,1fr)]">
          {canManageRules ? <form onSubmit={createRule} className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
            <div className="flex items-center justify-between gap-2">
              <div className="text-sm font-black">{editingRuleId ? "تعديل قاعدة" : "منشئ القواعد"}</div>
              {editingRuleId ? <button type="button" onClick={() => { setEditingRuleId(""); setRuleDraft({ name: "", description: "", enabled: true, severity: "medium", source: "wazuh", category: "custom", condition_type: "contains", condition_field: "rule.description", condition_value: "", recommendation: "", response_action: "none", risk_delta: 0, confidence_delta: 0 }); }} className="rounded-lg border border-white/10 px-2 py-1 text-[11px] text-slate-300">إلغاء</button> : null}
            </div>
            <div className="mt-3 grid gap-2">
              <input required value={ruleDraft.name} onChange={(e) => setRuleDraft({ ...ruleDraft, name: e.target.value })} placeholder="اسم القاعدة" className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
              <textarea value={ruleDraft.description} onChange={(e) => setRuleDraft({ ...ruleDraft, description: e.target.value })} placeholder="الوصف" className="min-h-20 rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
              <label className="flex items-center gap-2 rounded-xl border border-white/10 px-3 py-2 text-xs font-bold text-slate-300">
                <input type="checkbox" checked={ruleDraft.enabled} onChange={(e) => setRuleDraft({ ...ruleDraft, enabled: e.target.checked })} />
                مفعلة
              </label>
              <select value={ruleDraft.source} onChange={(e) => setRuleDraft({ ...ruleDraft, source: e.target.value })} className="rounded-xl border border-white/10 bg-[#090f1d] px-3 py-2 text-sm outline-none">
                {ruleSources.map((x) => <option key={x.value} value={x.value}>{x.label}</option>)}
              </select>
              <select value={ruleDraft.severity} onChange={(e) => setRuleDraft({ ...ruleDraft, severity: e.target.value })} className="rounded-xl border border-white/10 bg-[#090f1d] px-3 py-2 text-sm outline-none">
                {ruleSeverities.map((x) => <option key={x.value} value={x.value}>{x.label}</option>)}
              </select>
              <select value={ruleDraft.category} onChange={(e) => setRuleDraft({ ...ruleDraft, category: e.target.value })} className="rounded-xl border border-white/10 bg-[#090f1d] px-3 py-2 text-sm outline-none">
                {ruleCategories.map((x) => <option key={x} value={x}>{x}</option>)}
              </select>
              <div className="rounded-xl border border-white/10 p-3">
                <div className="mb-2 text-xs font-black text-slate-400">الشرط</div>
                <div className="grid gap-2">
                  <select value={ruleDraft.condition_type} onChange={(e) => setRuleDraft({ ...ruleDraft, condition_type: e.target.value })} className="rounded-xl border border-white/10 bg-[#090f1d] px-3 py-2 text-sm outline-none">
                    {conditionTypes.map((x) => <option key={x.value} value={x.value}>{x.label}</option>)}
                  </select>
                  <select value={ruleDraft.condition_field} onChange={(e) => setRuleDraft({ ...ruleDraft, condition_field: e.target.value })} className="rounded-xl border border-white/10 bg-[#090f1d] px-3 py-2 text-sm outline-none">
                    {conditionFields.map((x) => <option key={x} value={x}>{x}</option>)}
                  </select>
                  <input required value={ruleDraft.condition_value} onChange={(e) => setRuleDraft({ ...ruleDraft, condition_value: e.target.value })} placeholder="قيمة الشرط" className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
                </div>
              </div>
              <input value={ruleDraft.recommendation} onChange={(e) => setRuleDraft({ ...ruleDraft, recommendation: e.target.value })} placeholder="التوصية" className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
              <select value={ruleDraft.response_action} onChange={(e) => setRuleDraft({ ...ruleDraft, response_action: e.target.value })} className="rounded-xl border border-white/10 bg-[#090f1d] px-3 py-2 text-sm outline-none">
                {responseActions.map((x) => <option key={x.value} value={x.value}>{x.label}</option>)}
              </select>
              {ruleDraft.response_action === "isolate_endpoint" ? <Pill tone="red">إجراء خطير ويتطلب اعتمادًا وتأكيدًا</Pill> : null}
              {ruleDraft.response_action === "block_ip" || ruleDraft.response_action === "run_full_scan" ? <Pill tone="amber">إجراء محمي ويتطلب صلاحية تنفيذ الاستجابة</Pill> : null}
              <div className="grid gap-2 sm:grid-cols-2">
                <button type="button" onClick={testRule} disabled={busy} className="rounded-xl border border-white/10 px-3 py-2 text-sm font-black text-slate-200 disabled:opacity-50">اختبار dry-run</button>
                <button disabled={busy} className="rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-3 py-2 text-sm font-black text-cyan-100 disabled:opacity-50">{editingRuleId ? "تعديل القاعدة" : "حفظ القاعدة"}</button>
              </div>
            </div>
          </form> : <PermissionBlock status={403} text="إدارة القواعد تتطلب صلاحية إدارة القواعد." />}
          <div className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
            <div className="mb-3 text-sm font-black">القواعد الحالية</div>
            {errors.rules ? <PermissionBlock status={errors.rules.status} text={errors.rules.message} /> : null}
            <div className="overflow-x-auto">
              <table className="w-full text-right text-xs"><thead className="text-slate-500"><tr><th className="py-2">القاعدة</th><th>المصدر</th><th>الشدة</th><th>الحالة</th><th>إجراء</th></tr></thead><tbody>
                {rules.map((r) => <tr key={text(r.id)} className="border-t border-white/10"><td className="py-3"><div className="font-black text-cyan-100">{text(r.name || r.name_ar)}</div><div className="text-slate-500">{text(r.description || r.description_ar)}</div></td><td>{text(r.source, "any")}</td><td>{text(r.severity)}</td><td>{r.enabled ? <Pill tone="green">مفعلة</Pill> : <Pill tone="amber">معطلة</Pill>}</td><td><div className="flex flex-wrap gap-1">{canManageRules ? <><button onClick={() => editRule(r)} className="rounded-lg border border-white/10 px-2 py-1">تعديل</button><button onClick={() => ruleAction(text(r.id), r.enabled ? "disable" : "enable")} className="rounded-lg border border-white/10 px-2 py-1">{r.enabled ? "تعطيل" : "تفعيل"}</button><button onClick={() => ruleAction(text(r.id), "clone")} className="rounded-lg border border-cyan-400/20 px-2 py-1 text-cyan-100">نسخ</button><button onClick={() => ruleAction(text(r.id), "delete")} className="rounded-lg border border-rose-400/20 px-2 py-1 text-rose-100">حذف</button></> : <span className="text-slate-500">غير مصرح</span>}</div></td></tr>)}
              </tbody></table>
            </div>
          </div>
        </section>
      ) : null}

      {tab === "integrations" ? (
        <section className="space-y-4">
          <div className="grid gap-3 md:grid-cols-5">
            {integrationRows.map((row) => <Box key={row.name} title={row.name} value={row.ok ? "متصل" : "يحتاج فحص"} hint={row.detail} tone={row.ok ? "green" : "amber"} />)}
          </div>
          <div className="grid gap-3 md:grid-cols-3">
            <Box title="آخر تنبيه Wazuh" value={fmt(fresh?.sources?.wazuh?.latest_seen)} />
            <Box title="آخر تنبيه Suricata" value={fmt(fresh?.sources?.suricata?.latest_seen)} />
            <Box title="آخر حالة للكاش" value={fresh?.cache?.status || "غير متوفر حاليًا"} />
          </div>
        </section>
      ) : null}

      {tab === "reports" ? (
        <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          <Box title="القضايا في التقارير" value={fresh?.summary?.case_registry_cases || health?.intelligence?.cases || 0} />
          <Box title="إجراءات الاستجابة" value={responseItems.length} />
          <Box title="عناصر المراقبة" value={watchItems.length} />
          <Box title="سجلات Active Response" value={auditItems.length} />
          <SettingsPanel className="md:col-span-2 xl:col-span-4" title="إعدادات التقارير والأدلة" name="reports-evidence" data={settings["reports-evidence"] || {}} fields={[["evidence_zip_enabled", "تفعيل Evidence ZIP", "bool"], ["evidence_zip_requires_auth", "يتطلب تسجيل دخول", "bool"], ["evidence_zip_audit_enabled", "تسجيل تصدير الأدلة", "bool"], ["report_default_mode", "نمط التقرير الافتراضي", "text"], ["report_max_samples", "أقصى عدد عينات", "number"], ["include_raw_json_by_default", "إظهار الخام افتراضيًا", "bool"], ["print_mode_enabled", "تفعيل الطباعة", "bool"]]} onField={setSettingField} onSave={() => saveSetting("reports-evidence", settings["reports-evidence"] || {})} busy={busy} />
        </section>
      ) : null}

      {tab === "performance" ? (
        <SettingsPanel title="إعدادات الأداء" name="performance" data={settings.performance || {}} fields={[["alerts_default_limit", "حد التنبيهات الافتراضي", "number"], ["alerts_page_size", "حجم صفحة التنبيهات", "number"], ["alerts_max_scan_limit", "أقصى scan للتنبيهات", "number"], ["assets_page_size", "حجم صفحة الأصول", "number"], ["reports_compact_default", "تقارير مختصرة افتراضيًا", "bool"], ["cache_ttl_seconds", "مدة الكاش بالثواني", "number"], ["enable_cache_warmup", "تجهيز الكاش مسبقًا", "bool"]]} onField={setSettingField} onSave={() => saveSetting("performance", settings.performance || {})} busy={busy} />
      ) : null}

      {tab === "notifications" ? (
        <SettingsPanel title="إعدادات الإشعارات" name="notifications" data={settings.notifications || {}} fields={[["enable_in_app_notifications", "تفعيل إشعارات داخل النظام", "bool"], ["notify_on_high_risk_case", "إشعار عند قضية عالية", "bool"], ["notify_on_active_response", "إشعار عند استجابة نشطة", "bool"], ["notify_on_connector_down", "إشعار عند تعطل تكامل", "bool"], ["notify_on_evidence_export", "إشعار عند تصدير الأدلة", "bool"]]} onField={setSettingField} onSave={() => saveSetting("notifications", settings.notifications || {})} busy={busy} />
      ) : null}
    </main>
  );
}

function PolicyCard({ title, items, hint, tone = "cyan" }: { title: string; items: string[]; hint: string; tone?: "cyan" | "red" }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-4">
      <div className={`text-sm font-black ${tone === "red" ? "text-rose-100" : "text-cyan-100"}`}>{title}</div>
      <div className="mt-3 grid gap-2">{items.map((item) => <div key={item} className="rounded-xl border border-white/10 p-3 text-sm font-bold text-slate-200">{item}</div>)}</div>
      <div className="mt-3 text-xs leading-6 text-slate-500">{hint}</div>
    </div>
  );
}

function SettingsPanel({ title, name, data, fields, onField, onSave, busy, className = "" }: { title: string; name: string; data: AnyObj; fields: Array<[string, string, "bool" | "number" | "text"]>; onField: (name: string, key: string, value: any) => void; onSave: () => void; busy: boolean; className?: string }) {
  return (
    <div className={`rounded-2xl border border-white/10 bg-[#080b17]/80 p-4 ${className}`}>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="text-sm font-black">{title}</div>
        <button onClick={onSave} disabled={busy} className="rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-3 py-2 text-xs font-black text-cyan-100 disabled:opacity-50">حفظ في backend</button>
      </div>
      <div className="grid gap-3 md:grid-cols-2">
        {fields.map(([key, label, type]) => (
          <label key={key} className="rounded-xl border border-white/10 p-3">
            <div className="mb-2 text-xs font-bold text-slate-400">{label}</div>
            {type === "bool" ? (
              <select value={data[key] ? "true" : "false"} onChange={(e) => onField(name, key, e.target.value === "true")} className="w-full rounded-xl border border-white/10 bg-[#090f1d] px-3 py-2 text-sm outline-none">
                <option value="true">مفعل</option>
                <option value="false">معطل</option>
              </select>
            ) : (
              <input type={type === "number" ? "number" : "text"} value={text(data[key], type === "number" ? "0" : "")} onChange={(e) => onField(name, key, type === "number" ? Number(e.target.value) : e.target.value)} className="w-full rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
            )}
          </label>
        ))}
      </div>
      <div className="mt-3 text-xs leading-6 text-slate-500">هذه القيم محفوظة فعليًا في backend ضمن ملفات إعدادات النظام.</div>
    </div>
  );
}

function ProtectedAssetForm({ onAdd, busy }: { onAdd: (asset: string, reason: string) => void; busy: boolean }) {
  const [asset, setAsset] = useState("");
  const [reason, setReason] = useState("");
  return (
    <form className="mt-3 grid gap-2 md:grid-cols-[1fr_1.4fr_auto]" onSubmit={(e) => { e.preventDefault(); onAdd(asset, reason); setAsset(""); setReason(""); }}>
      <input value={asset} onChange={(e) => setAsset(e.target.value)} placeholder="اسم الأصل" className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
      <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="سبب الحماية" className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none" />
      <button disabled={busy} className="rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-3 py-2 text-xs font-black text-cyan-100 disabled:opacity-50">إضافة</button>
    </form>
  );
}
