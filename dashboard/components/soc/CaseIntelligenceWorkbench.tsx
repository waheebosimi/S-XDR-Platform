"use client";

function sxdrClassLabelAr(value: any, source?: any, title?: any) {
  const v = String(value || "").toLowerCase();
  const s = String(source || "").toLowerCase();
  const text = `${v} ${String(title || "").toLowerCase()}`;
  if (v === "critical_signal") return "إشارة حرجة";
  if (v === "security_signal") return "إشارة أمنية";
  if (v === "compliance_baseline") return "معيار امتثال";
  if (v === "operational") return "تشغيلي";
  if (v === "security_context") return "سياق أمني";
  if (v === "network_stream") return "سلوك اتصال";
  if (v === "security_signature") return "توقيع أمني";
  if ((v === "unknown" || !v) && (s.includes("suricata") || text.includes("gpl attack_response") || text.includes("signature"))) return "توقيع أمني";
  if (v === "unknown") return "غير مصنف";
  return String(value || "—");
}


import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import {
  normalizeResponseStatus as contractStatus,
  responseStatusLabel as contractStatusLabel,
  responseStatusTone as contractStatusTone,
  normalizeResponseSafety as contractSafety,
  responseSafetyLabel as contractSafetyLabel,
  responseSafetyTone as contractSafetyTone,
  responseActionLabel as contractActionLabel,
  canExecuteDecision,
  shouldShowExecutionProof,
  responseSortScore,
  responseNotReadyReason,
  targetTypeLabel,
  isActionCompatibleWithTarget,
} from "@/lib/sxdr/ops-contract";

type AnyObj = Record<string, any>;

type Decision = AnyObj & {
  id: string;
  action?: string;
  action_label_ar?: string;
  status?: string;
  safety_level?: string;
  requires_approval?: boolean;
  rollback_supported?: boolean;
  rollback_action?: string;
  result?: AnyObj;
  audit?: AnyObj[];
};

type TabKey = "story" | "sources" | "timeline" | "alerts" | "response" | "proof" | "watch" | "raw";

function s(v: unknown, fallback = "—") {
  const __sxdrClass = sxdrClassLabelAr(v);
  if (__sxdrClass) return __sxdrClass;
  if (typeof v === "string" && v.trim()) return v;
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  if (v === 0) return "0";
  return fallback;
}

function arr(v: unknown): AnyObj[] {
  return Array.isArray(v) ? (v.filter((x) => x && typeof x === "object") as AnyObj[]) : [];
}

function n(v: unknown) {
  const num = Number(v);
  return Number.isFinite(num) ? num : 0;
}

function arNum(v: unknown) {
  return new Intl.NumberFormat("ar").format(n(v));
}

function fmtDate(value?: string) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return new Intl.DateTimeFormat("ar", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }).format(d);
}

function normalizeStatus(value?: string) {
  const raw = String(value || "").trim().toLowerCase();
  if (["in_review", "closed"].includes(raw)) return raw;
  return contractStatus(value);
}

function statusLabel(value?: string) {
  const key = normalizeStatus(value);
  const labels: Record<string, string> = {
    in_review: "قيد المراجعة",
    closed: "مغلقة",
    ready: "جاهز",
    pending_approval: "يحتاج اعتماد",
    executed: "منفذ",
    approved: "معتمد",
    failed: "فشل / تحقق",
    rejected: "مرفوض",
    unknown: "غير معروف",
  };
  return labels[key] || contractStatusLabel(value);
}

function actionLabel(value?: string) {
  return contractActionLabel(value, "إجراء");
}

function caseTypeLabel(value?: string) {
  const key = String(value || "").toLowerCase();
  const map: Record<string, string> = {
    network_sniffing: "التقاط شبكة",
    root_integrity: "سلامة النظام",
    auth_failure: "مصادقة",
    resource_exhaustion: "ضغط موارد",
    policy_denied: "منع صلاحية",
    service_failure: "قيد التحقق خدمة",
    lab_signal: "اختبار S-XDR",
    hybrid_correlation: "ترابط هجين",
    network_signal: "إشارة شبكة",
    endpoint_signal: "إشارة جهاز",
    critical_signal: "إشارة حرجة",
  };
  return map[key] || value || "قضية";
}

function sourceLabel(value?: string) {
  const key = String(value || "").toLowerCase();
  if (key === "wazuh") return "Wazuh";
  if (key === "suricata") return "Suricata";
  return value || "—";
}

function classificationLabel(value?: string) {
  const key = String(value || "").toLowerCase();
  const map: Record<string, string> = {
    critical_signal: "إشارة حرجة",
    operational_signal: "إشارة تشغيلية",
    security_context: "سياق أمني",
    lab_context: "سياق اختبار",
  };
  return map[key] || value || "—";
}

function safetyLabel(value?: string) {
  return contractSafetyLabel(value);
}

function pillTone(kind: "risk" | "status" | "safe" | "source" | "classification", value?: string | number) {
  if (kind === "risk") {
    const score = n(value);
    if (score >= 85) return "border-rose-400/35 bg-rose-500/15 text-rose-100";
    if (score >= 70) return "border-amber-400/35 bg-amber-500/15 text-amber-100";
    return "border-cyan-400/25 bg-cyan-500/10 text-cyan-100";
  }
  if (kind === "status") {
    const key = normalizeStatus(String(value || ""));
    if (key === "in_review") return "border-cyan-400/25 bg-cyan-500/10 text-cyan-100";
    if (key === "closed" || key === "executed") return "border-emerald-400/35 bg-emerald-500/15 text-emerald-100";
    return contractStatusTone(value);
  }
  if (kind === "safe") {
    return contractSafetyTone(value);
  }
  if (kind === "source") {
    const key = String(value || "").toLowerCase();
    if (key === "wazuh") return "border-emerald-400/30 bg-emerald-500/10 text-emerald-100";
    if (key === "suricata") return "border-cyan-400/30 bg-cyan-500/10 text-cyan-100";
    return "border-white/10 bg-white/[0.05] text-slate-300";
  }
  const key = String(value || "").toLowerCase();
  if (key === "critical_signal") return "border-rose-400/35 bg-rose-500/15 text-rose-100";
  if (key === "lab_context") return "border-slate-400/20 bg-slate-500/10 text-slate-300";
  if (key === "operational_signal") return "border-amber-400/30 bg-amber-500/10 text-amber-100";
  return "border-cyan-400/25 bg-cyan-500/10 text-cyan-100";
}

function Pill({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-black ${className}`}>{children}</span>;
}

function Stat({ label, value, tone = "" }: { label: string; value: ReactNode; tone?: string }) {
  return <div className={`rounded-2xl border border-white/10 bg-[#090d19]/85 px-4 py-3 ${tone}`}><div className="text-[11px] text-slate-500">{label}</div><div className="mt-1 text-xl font-black text-cyan-100">{value}</div></div>;
}

function Panel({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return <section className="rounded-2xl border border-white/10 bg-[#080b17]/90"><div className="flex items-center justify-between gap-3 border-b border-white/10 px-4 py-3"><h2 className="text-sm font-black">{title}</h2>{action}</div><div className="p-3">{children}</div></section>;
}

async function getJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { cache: "no-store", ...init });
  const text = await res.text();
  let data: any = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  if (!res.ok) throw new Error(data?.detail || data?.error || `request_failed_${res.status}`);
  return data as T;
}

function normalizeDetail(data: AnyObj) {
  const c = data.case || data.item || data.effective_case || data;
  const groups = arr(c.groups).length ? arr(c.groups) : arr(data.groups).length ? arr(data.groups) : arr(data.related_alerts);
  const responseItems = arr(c.response_items).length ? arr(c.response_items) : arr(data.response?.items).length ? arr(data.response.items) : arr(data.response_items);
  return { case: c, groups, responseItems };
}

function groupId(g: AnyObj) {
  return s(g.group_id || g.id || g.aggregation_key, "");
}

function sampleTime(x: AnyObj) {
  return s(x.timestamp || x["@timestamp"] || x.time || x.created_at, "");
}

function sampleRule(x: AnyObj) {
  return s(x.rule || x["rule.name"] || x.original_rule || x.title_ar, "—");
}


function proofPayload(item: AnyObj) {
  return (item.result && typeof item.result === "object" && item.result.proof && typeof item.result.proof === "object") ? item.result.proof : (item.result || {});
}

function proofActor(item: AnyObj) {
  const proof = proofPayload(item);
  const audit = arr(item.audit);
  const lastAudit = audit.length ? audit[audit.length - 1] : {};
  return s(proof.actor || proof.executed_by || proof.user || proof.operator || lastAudit.actor || "admin");
}

function proofTime(item: AnyObj) {
  const proof = proofPayload(item);
  const audit = arr(item.audit);
  const lastAudit = audit.length ? audit[audit.length - 1] : {};
  return s(proof.executed_at || proof.timestamp || proof.time || item.updated_at || lastAudit.at || lastAudit.updated_at, "");
}

function proofFile(item: AnyObj) {
  const proof = proofPayload(item);
  return s(
    proof.evidence_file || proof.file || proof.path || proof.file_path ||
    proof.evidence_path || item.result?.evidence_file || item.result?.file || item.result?.path,
    "غير مرفق"
  );
}

function proofSummary(item: AnyObj) {
  const proof = proofPayload(item);
  return s(
    item.result?.summary_ar || item.result?.message_ar || proof.summary_ar || proof.result_ar || proof.message_ar || item.result?.message,
    normalizeStatus(item.status) === "executed" ? "تم تنفيذ الإجراء وتسجيل الدليل التنفيذي." : "—"
  );
}

function rollbackText(item: AnyObj) {
  if (item.rollback_supported) return `متاح: ${s(item.rollback_action, "تراجع")}`;
  return "حسب السياسة";
}

function executionModeLabel(item: AnyObj) {
  const proof = proofPayload(item);
  const mode = String(item.origin || item.execution_mode || proof.mode || "manual").toLowerCase();
  if (mode.includes("auto")) return "تنفيذ تلقائي";
  return "تنفيذ يدوي";
}

function rawJson(value: AnyObj) {
  try { return JSON.stringify(value, null, 2); } catch { return "{}"; }
}

function ExecutiveProofCard({ item, compact = false }: { item: AnyObj; compact?: boolean }) {
  const proof = proofPayload(item);
  const hasRaw = Boolean(item.result || arr(item.audit).length);
  const rows: [string, ReactNode][] = [
    ["منفذ بواسطة", proofActor(item)],
    ["وقت التنفيذ", fmtDate(proofTime(item))],
    ["الإجراء", s(item.action_label_ar || actionLabel(item.action))],
    ["النتيجة", proofSummary(item)],
    ["ملف الدليل", proofFile(item)],
    ["التراجع", rollbackText(item)],
  ];

  return <div className={`rounded-2xl border border-emerald-400/20 bg-emerald-500/[0.04] ${compact ? "p-3" : "p-4"}`}>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div>
        <div className="text-[11px] text-emerald-200">الدليل التنفيذي</div>
        <div className="mt-0.5 font-black text-emerald-100">{s(item.action_label_ar || actionLabel(item.action))}</div>
      </div>
      <div className="flex flex-wrap gap-1">
        <Pill className={pillTone("status", item.status)}>{statusLabel(item.status)}</Pill>
        <Pill className="border-cyan-400/25 bg-cyan-500/10 text-cyan-100">{executionModeLabel(item)}</Pill>
      </div>
    </div>
    <div className={`mt-3 grid gap-2 ${compact ? "md:grid-cols-2" : "md:grid-cols-3"}`}>
      {rows.map(([label, value]) => <div key={label} className="rounded-xl border border-white/10 bg-black/10 p-2">
        <div className="text-[10px] text-slate-500">{label}</div>
        <div className="mt-1 break-words text-xs font-bold text-slate-200">{value}</div>
      </div>)}
    </div>
    {hasRaw ? <details className="mt-3 rounded-xl border border-white/10 bg-black/20 p-2">
      <summary className="cursor-pointer text-[11px] font-black text-cyan-100">عرض JSON الخام</summary>
      <pre dir="ltr" className="mt-2 max-h-72 overflow-auto rounded-lg bg-black/30 p-2 text-left text-[10px] text-slate-300">{rawJson({ result: item.result || {}, audit: item.audit || [] })}</pre>
    </details> : null}
  </div>;
}

export default function CaseIntelligenceWorkbench({ locale, id }: { locale: string; id: string }) {
  const [detail, setDetail] = useState<AnyObj>({ loading: true });
  const [responseRows, setResponseRows] = useState<Decision[]>([]);
  const [watchRows, setWatchRows] = useState<AnyObj[]>([]);
  const [alertRows, setAlertRows] = useState<AnyObj[]>([]);
  const [tab, setTab] = useState<TabKey>("story");
  const [busy, setBusy] = useState("");
  const [toast, setToast] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    const data = await getJson<AnyObj>(`/api/operations/cases/${encodeURIComponent(id)}`);
    const normalized = normalizeDetail(data);
    setDetail({ loading: false, ...normalized, raw: data });

    const [resp, alerts, watch] = await Promise.all([
      getJson<{ items?: Decision[]; response?: Decision[] }>(`/api/operations/response?case_id=${encodeURIComponent(id)}`).catch(() => ({ items: [] as Decision[] })),
      getJson<{ items?: AnyObj[]; groups?: AnyObj[] }>(`/api/operations/alerts?limit=120&compact=1`).catch(() => ({ items: [] })),
      getJson<{ items?: AnyObj[] }>(`/api/operations/watchlist`).catch(() => ({ items: [] })),
    ]);

    const respRows = resp as { items?: Decision[]; response?: Decision[] };
    setResponseRows(
      Array.isArray(respRows.items)
        ? respRows.items
        : Array.isArray(respRows.response)
          ? respRows.response
          : (normalized.responseItems as Decision[])
    );
    const alertPayload = alerts as { items?: AnyObj[]; groups?: AnyObj[] };
    const watchPayload = watch as { items?: AnyObj[] };

    setAlertRows(
      Array.isArray(alertPayload.items)
        ? alertPayload.items
        : Array.isArray(alertPayload.groups)
          ? alertPayload.groups
          : []
    );
    setWatchRows(Array.isArray(watchPayload.items) ? watchPayload.items : []);
  }, [id]);

  useEffect(() => { load().catch((e) => setDetail({ loading: false, error: e instanceof Error ? e.message : "تعذر تحميل القضية" })); }, [load]);

  const c = detail.case || {};
  const caseId = s(c.id || c.case_id || id, id);
  const groupIds = useMemo(() => new Set((Array.isArray(c.group_ids) ? c.group_ids : []).map((x: any) => String(x))), [c.group_ids]);

  const groups = useMemo(() => {
    const m = new Map<string, AnyObj>();
    for (const g of arr(detail.groups)) {
      const key = groupId(g) || `detail-${m.size}`;
      m.set(key, g);
    }
    for (const g of alertRows) {
      const key = groupId(g);
      if (key && groupIds.has(key)) {
        const prev = m.get(key) || {};
        const prevSamples = arr(prev.samples);
        const nextSamples = arr(g.samples);
        const prevEvents = arr(prev.events);
        const nextEvents = arr(g.events);
        m.set(key, {
          ...prev,
          ...g,
          samples: nextSamples.length ? nextSamples : prevSamples,
          events: nextEvents.length ? nextEvents : prevEvents,
        });
      }
    }
    return Array.from(m.values()).sort((a, b) => n(b.risk_score || b.severity) - n(a.risk_score || a.severity));
  }, [detail.groups, alertRows, groupIds]);

  const responses = responseRows.length ? responseRows : (arr(c.recommended_responses) as Decision[]);
  const why = Array.isArray(c.why_opened) ? c.why_opened : [];
  const axes = arr(c.correlation_axes);
  const executed = responses.filter((x) => normalizeStatus(x.status) === "executed");
  const pending = responses.filter((x) => normalizeStatus(x.status) === "pending_approval");
  const readySafe = responses.filter((x) => normalizeStatus(x.status) === "ready" && contractSafety(x.safety_level) === "safe");

  const hostGroups = groups.filter((g) => String(g.source || "").toLowerCase() === "wazuh");
  const networkGroups = groups.filter((g) => String(g.source || "").toLowerCase() === "suricata");
  const allSamples = useMemo(() => {
    const fromSamples = groups.flatMap((g) => arr(g.samples).map((x, i) => ({ ...x, __group: g, __idx: i + 1 })));
    const base = fromSamples.length
      ? fromSamples
      : groups.map((g, i) => ({
          timestamp: g.last_seen || g.updated_at || g.first_seen || g.timestamp,
          title_ar: g.title_ar || g.rule || g.original_rule,
          rule: g.rule || g.original_rule,
          source: g.source,
          src_ip: g.src_ip || arr(g.src_ips)[0],
          dest_ip: g.dest_ip || arr(g.dest_ips)[0] || arr(g.dst_ips)[0],
          __group: g,
          __idx: i + 1,
        })).filter((x) => sampleTime(x));
    return base.sort((a, b) => sampleTime(b).localeCompare(sampleTime(a)));
  }, [groups]);
  const timeline = allSamples.slice(0, 80);
  const relatedWatch = watchRows.filter((w) => {
    const value = s(w.value || w.display_name, "");
    const evidence = arr(w.verification?.evidence);
    return s(w.case_id, "") === caseId || value === s(c.asset, "") || evidence.some((e) => groupIds.has(s(e.group_id, "")));
  });

  async function act(item: Decision, mode?: "rollback") {
    if (!item?.id) return;
    setBusy(`${item.id}:${mode || "execute"}`);
    setToast("");
    setError("");
    try {
      await getJson(`/api/operations/response/${encodeURIComponent(item.id)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ actor: "admin", mode, reason: mode === "rollback" ? "تراجع من القضية" : "تنفيذ من القضية" }),
      });
      await load();
      setToast(mode === "rollback" ? "تم التراجع وتحديث حالة القرار." : "تم تنفيذ الإجراء وتسجيل الدليل.");
    } catch (e) {
      setError(e instanceof Error ? e.message : "قيد التحقق تنفيذ الاستجابة");
    } finally {
      setBusy("");
    }
  }

  async function closeCase() {
    const reason = window.prompt("سبب إغلاق القضية", "resolved");
    if (reason === null) return;
    setBusy("case:close");
    setToast("");
    setError("");
    try {
      await getJson(`/api/operations/cases/${encodeURIComponent(caseId)}/close`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ closure_reason: reason || "resolved", closure_note: "إغلاق من واجهة القضية" }),
      });
      await load();
      setToast("تم إغلاق القضية دون حذف الأدلة أو قرارات الاستجابة.");
    } catch (e) {
      setError(e instanceof Error ? e.message : "تعذر إغلاق القضية");
    } finally {
      setBusy("");
    }
  }

  if (detail.loading) return <main className="p-4 text-slate-100"><div className="rounded-2xl border border-white/10 bg-[#080b17]/90 p-6 text-sm text-slate-400">جار تحميل القضية...</div></main>;
  if (detail.error) return <main className="p-4 text-slate-100"><div className="rounded-2xl border border-rose-400/20 bg-rose-500/10 p-6 text-sm text-rose-100">{detail.error}</div></main>;

  const tabs: [TabKey, string][] = [
    ["story", "القصة"],
    ["sources", "مصادر الأدلة"],
    ["timeline", "المسار الزمني"],
    ["alerts", "التنبيهات"],
    ["response", "الاستجابة"],
    ["proof", "الدليل التنفيذي / التدقيق"],
    ["watch", "المراقبة"],
    ["raw", "البيانات الخام"],
  ];

  return (
    <main className="p-4 text-slate-100" dir="rtl">
      <header className="mb-3 rounded-2xl border border-white/10 bg-[#080b17]/90 px-4 py-3">
        <div className="text-[11px] text-slate-500">الرئيسية / القضايا / {s(c.asset)}</div>
        <div className="mt-1 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-2xl font-black">{s(c.title_ar || c.title, "قضية")}</h1>
            <div className="mt-2 flex flex-wrap gap-1">
              <Pill className={pillTone("risk", c.risk_score)}>{arNum(c.risk_score)} خطر</Pill>
              <Pill className="border-violet-400/30 bg-violet-500/10 text-violet-100">{arNum(c.confidence_score)} ثقة</Pill>
              <Pill className="border-cyan-400/25 bg-cyan-500/10 text-cyan-100">{caseTypeLabel(c.case_type)}</Pill>
              <Pill className={pillTone("status", c.status)}>{statusLabel(c.status)}</Pill>
              <Pill className={pillTone("source", "wazuh")}>Wazuh {arNum(hostGroups.length)}</Pill>
              <Pill className={pillTone("source", "suricata")}>Suricata {arNum(networkGroups.length)}</Pill>
            </div>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <Link href={`/${locale}/response?case_id=${encodeURIComponent(id)}`} className="rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-3 py-2 font-black text-cyan-100">استجابة القضية</Link>
            <Link href={`/${locale}/reports/case/${encodeURIComponent(id)}`} className="rounded-xl border border-white/10 px-3 py-2 text-slate-200">تقرير</Link>
            <a
              href={`/api/operations/cases/${encodeURIComponent(id)}/evidence?password=sxdr`}
              className="rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-3 py-2 font-black text-cyan-100 hover:bg-cyan-500/20"
            >
              تصدير الأدلة ZIP
            </a>
            {!["closed", "resolved"].includes(String(c.status || "").toLowerCase()) ? (
              <button onClick={closeCase} disabled={busy === "case:close"} className="rounded-xl border border-emerald-400/30 bg-emerald-500/10 px-3 py-2 font-black text-emerald-100">
                إغلاق القضية
              </button>
            ) : null}
            {c.asset ? <Link href={`/${locale}/endpoints`} className="rounded-xl border border-white/10 px-3 py-2 text-slate-200">الأصول</Link> : null}
          </div>
        </div>
      </header>

      <section className="mb-3 grid gap-2 md:grid-cols-7">
        <Stat label="الأصل" value={s(c.asset)} />
        <Stat label="مجموعات الأدلة" value={arNum(groups.length)} />
        <Stat label="Wazuh" value={arNum(hostGroups.length)} tone="border-emerald-400/15" />
        <Stat label="Suricata" value={arNum(networkGroups.length)} tone="border-cyan-400/15" />
        <Stat label="عينات مجموعات الأدلة" value={arNum(allSamples.length)} />
        <Stat label="استجابات" value={arNum(responses.length)} />
        <Stat label="منفذة" value={arNum(executed.length)} tone="border-emerald-400/15" />
      </section>

      {error ? <div className="mb-3 rounded-xl border border-rose-400/20 bg-rose-500/10 p-3 text-sm text-rose-100">{error}</div> : null}
      {toast ? <div className="mb-3 rounded-xl border border-emerald-400/20 bg-emerald-500/10 p-3 text-sm text-emerald-100">{toast}</div> : null}

      <section className="rounded-2xl border border-white/10 bg-[#080b17]/90">
        <div className="flex flex-wrap gap-1 border-b border-white/10 p-3">
          {tabs.map(([key, label]) => <button key={key} onClick={() => setTab(key)} className={`rounded-full border px-3 py-1 text-[11px] font-black ${tab === key ? "border-cyan-400/40 bg-cyan-500/15 text-cyan-100" : "border-white/10 bg-white/[0.03] text-slate-400 hover:text-slate-100"}`}>{label}</button>)}
        </div>

        {tab === "story" ? <div className="grid gap-3 p-3 lg:grid-cols-[minmax(0,1fr)_360px]">
          <div className="space-y-3">
            <Panel title="سبب فتح القضية">
              <p className="text-sm leading-7 text-slate-300">{s(c.case_reason_ar || c.next_best_action_ar || c.confidence_explanation, "تم فتح القضية بناءً على درجة الخطر والأدلة المرتبطة بالأصل.")}</p>
              <div className="mt-3 flex flex-wrap gap-2">{why.map((x: string) => <Pill key={x} className="border-cyan-400/25 bg-cyan-500/10 text-cyan-100">{x}</Pill>)}</div>
            </Panel>
            <Panel title="محاور الربط">
              <div className="grid gap-2 md:grid-cols-2">{axes.length ? axes.map((a, i) => <div key={i} className={`rounded-xl border p-3 ${a.ok ? "border-emerald-400/20 bg-emerald-500/[0.04]" : "border-rose-400/20 bg-rose-500/[0.04]"}`}><div className="font-black">{a.ok ? "✓" : "×"} {s(a.label_ar || a.axis)}</div><div className="mt-1 text-xs leading-6 text-slate-400">{s(a.detail_ar)}</div></div>) : <div className="text-sm text-slate-500">لا توجد محاور ربط إضافية.</div>}</div>
            </Panel>
          </div>
          <aside className="space-y-3">
            <Panel title="ملخص الأدلة">
              <div className="grid grid-cols-2 gap-2 text-center text-xs">
                <div className="rounded-xl border border-emerald-400/20 p-3"><div className="text-lg font-black text-emerald-100">{arNum(hostGroups.length)}</div><div className="text-slate-500">Wazuh</div></div>
                <div className="rounded-xl border border-cyan-400/20 p-3"><div className="text-lg font-black text-cyan-100">{arNum(networkGroups.length)}</div><div className="text-slate-500">Suricata</div></div>
                <div className="rounded-xl border border-white/10 p-3"><div className="text-lg font-black text-slate-100">{arNum(groups.reduce((t, g) => t + n(g.count || g.event_count || 1), 0))}</div><div className="text-slate-500">أحداث</div></div>
                <div className="rounded-xl border border-white/10 p-3"><div className="text-lg font-black text-slate-100">{arNum(allSamples.length)}</div><div className="text-slate-500">عينات</div></div>
              </div>
            </Panel>
            <Panel title="حالة الاستجابة">
              <div className="grid grid-cols-3 gap-2 text-center text-xs"><div className="rounded-xl border border-emerald-400/20 p-2"><div className="text-lg font-black text-emerald-100">{arNum(executed.length)}</div><div className="text-slate-500">منفذة</div></div><div className="rounded-xl border border-cyan-400/20 p-2"><div className="text-lg font-black text-cyan-100">{arNum(readySafe.length)}</div><div className="text-slate-500">جاهزة</div></div><div className="rounded-xl border border-amber-400/20 p-2"><div className="text-lg font-black text-amber-100">{arNum(pending.length)}</div><div className="text-slate-500">اعتماد</div></div></div>
            </Panel>
          </aside>
        </div> : null}

        {tab === "sources" ? <div className="grid gap-3 p-3 xl:grid-cols-2">
          <SourcePanel title="Wazuh Evidence" source="wazuh" items={hostGroups} />
          <SourcePanel title="Suricata Evidence" source="suricata" items={networkGroups} />
        </div> : null}

        {tab === "timeline" ? <div className="p-3">
          <Panel title={`المسار الزمني للأدلة (${arNum(timeline.length)})`}>
            <div className="max-h-[520px] space-y-2 overflow-auto pl-1">
              {timeline.map((x: AnyObj, i: number) => <div key={`${sampleTime(x)}-${i}`} className="grid gap-2 rounded-xl border border-white/10 bg-white/[0.025] p-2 text-xs md:grid-cols-[140px_90px_minmax(0,1fr)_210px]">
                <div className="text-slate-400">{fmtDate(sampleTime(x))}</div>
                <div><Pill className={pillTone("source", x.source || x.__group?.source)}>{sourceLabel(x.source || x.__group?.source)}</Pill></div>
                <div className="min-w-0"><div className="truncate font-black">{s(x.title_ar || x.__group?.title_ar)}</div><div className="mt-0.5 truncate text-[10px] text-slate-500">{sampleRule(x)}</div></div>
                <div className="truncate text-[11px] text-slate-500">{s(x.src_ip, "")} {x.src_ip || x.dest_ip ? "→" : ""} {s(x.dest_ip, "")}</div>
              </div>)}
              {!timeline.length ? <div className="rounded-xl border border-white/10 p-4 text-center text-sm text-slate-500">لا توجد عينات زمنية محفوظة.</div> : null}
            </div>
          </Panel>
        </div> : null}

        {tab === "alerts" ? <div className="p-3"><AlertsTable groups={groups} /></div> : null}

        {tab === "response" ? <div className="space-y-3 p-3">
          <ResponseTable responses={responses} busy={busy} onAct={act} />
          <details className="rounded-2xl border border-white/10 bg-white/[0.025]">
            <summary className="cursor-pointer px-4 py-3 text-sm font-black text-slate-200">حوكمة الحظر والعزل</summary>
            <div className="p-3 pt-0"><ActiveResponseGovernancePanel caseId={caseId} asset={s(c.asset)} responses={responses} /></div>
          </details>
        </div> : null}

        {tab === "proof" ? <div className="grid gap-3 p-3 xl:grid-cols-2">
          {responses.filter((r) => shouldShowExecutionProof(r)).map((r) => <ExecutiveProofCard key={`${r.id}-proof`} item={r} />)}
          {!responses.some((r) => shouldShowExecutionProof(r)) ? <div className="rounded-2xl border border-white/10 p-5 text-sm text-slate-500">لا يوجد دليل تنفيذي مسجل لهذه القضية.</div> : null}
        </div> : null}

        {tab === "watch" ? <div className="p-3"><WatchPanel rows={relatedWatch} /></div> : null}

        {tab === "raw" ? <div className="p-3"><pre dir="ltr" className="max-h-[620px] overflow-auto rounded-2xl border border-white/10 bg-black/30 p-3 text-left text-[10px] leading-5 text-slate-300">{JSON.stringify({ case: c, groups, responses, watch: relatedWatch }, null, 2)}</pre></div> : null}
      </section>
    </main>
  );
}

function SourcePanel({ title, source, items }: { title: string; source: string; items: AnyObj[] }) {
  const totalEvents = items.reduce((t, g) => t + n(g.count || g.event_count || 1), 0);
  const totalSamples = items.reduce((t, g) => t + arr(g.samples).length, 0);
  return <Panel title={title} action={<Pill className={pillTone("source", source)}>{sourceLabel(source)}</Pill>}>
    <div className="mb-3 grid grid-cols-3 gap-2 text-center text-xs">
      <div className="rounded-xl border border-white/10 p-2"><div className="text-lg font-black text-slate-100">{arNum(items.length)}</div><div className="text-slate-500">مجموعات</div></div>
      <div className="rounded-xl border border-white/10 p-2"><div className="text-lg font-black text-slate-100">{arNum(totalEvents)}</div><div className="text-slate-500">أحداث</div></div>
      <div className="rounded-xl border border-white/10 p-2"><div className="text-lg font-black text-slate-100">{arNum(totalSamples)}</div><div className="text-slate-500">عينات</div></div>
    </div>
    <div className="space-y-2">
      {items.map((g) => <div key={groupId(g)} className="rounded-xl border border-white/10 p-3 text-xs"><div className="flex flex-wrap items-center justify-between gap-2"><b>{s(g.title_ar || g.rule)}</b><Pill className={pillTone("classification", g.classification)}>{classificationLabel(g.classification)}</Pill></div><div className="mt-1 text-[11px] text-slate-500">{s(g.rule || g.original_rule)}</div><div className="mt-2 flex flex-wrap gap-2 text-[11px] text-slate-400"><span>الأحداث: {arNum(g.count || g.event_count || 1)}</span><span>العينات: {arNum(arr(g.samples).length)}</span><span>آخر ظهور: {fmtDate(g.last_seen || g.updated_at)}</span></div></div>)}
      {!items.length ? <div className="rounded-xl border border-white/10 p-4 text-center text-sm text-slate-500">لا توجد أدلة من هذا المصدر لهذه القضية.</div> : null}
    </div>
  </Panel>;
}

function AlertsTable({ groups }: { groups: AnyObj[] }) {
  return <div className="overflow-hidden rounded-2xl border border-white/10"><table className="w-full text-right text-xs"><thead className="bg-[#111322] text-[11px] text-slate-400"><tr><th className="px-3 py-2">التنبيه</th><th>المصدر</th><th>التصنيف</th><th>الخطر</th><th>الأحداث</th><th>العينات</th><th>آخر ظهور</th></tr></thead><tbody>{groups.map((g) => <tr key={groupId(g)} className="border-t border-white/10"><td className="px-3 py-3"><div className="font-black">{s(g.title_ar || g.rule)}</div><div className="mt-1 text-[11px] text-slate-500">{s(g.rule || g.original_rule)}</div></td><td><Pill className={pillTone("source", g.source)}>{sourceLabel(g.source)}</Pill></td><td><Pill className={pillTone("classification", g.classification)}>{classificationLabel(g.classification)}</Pill></td><td><Pill className={pillTone("risk", g.risk_score || g.signal_score)}>{arNum(g.risk_score || g.signal_score)}</Pill></td><td>{arNum(g.count || g.event_count || 1)}</td><td>{arNum(arr(g.samples).length)}</td><td className="text-slate-500">{fmtDate(g.last_seen || g.updated_at)}</td></tr>)}{!groups.length ? <tr><td colSpan={7} className="p-6 text-center text-slate-500">لا توجد تنبيهات مرتبطة.</td></tr> : null}</tbody></table></div>;
}

function ResponseTable({ responses, busy, onAct }: { responses: Decision[]; busy: string; onAct: (item: Decision, mode?: "rollback") => void }) {
  const ordered = [...responses].sort((a, b) => responseSortScore(b) - responseSortScore(a));
  const ready = ordered.filter((x) => normalizeStatus(x.status) === "ready");
  const pendingApproval = ordered.filter((x) => normalizeStatus(x.status) === "pending_approval");
  const executed = ordered.filter((x) => normalizeStatus(x.status) === "executed");
  const unavailable = ordered.filter((x) => !isActionCompatibleWithTarget(x.action, x));

  return <section className="space-y-3">
    <div className="rounded-2xl border border-white/10 bg-[#070b16]/70 p-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="text-sm font-black text-slate-100">خطة استجابة القضية</div>
          <div className="mt-1 text-xs text-slate-500">الإجراءات المرتبطة بهذه القضية حسب الحالة والجاهزية.</div>
        </div>
        <div className="flex flex-wrap gap-2 text-xs">
          <Pill className="border-cyan-400/30 bg-cyan-500/10 text-cyan-100">جاهزة {arNum(ready.length)}</Pill>
          <Pill className="border-amber-400/30 bg-amber-500/10 text-amber-100">اعتماد {arNum(pendingApproval.length)}</Pill>
          <Pill className="border-emerald-400/30 bg-emerald-500/10 text-emerald-100">منفذة {arNum(executed.length)}</Pill>
          {unavailable.length ? <Pill className="border-slate-400/20 bg-slate-500/10 text-slate-300">غير متاحة {arNum(unavailable.length)}</Pill> : null}
        </div>
      </div>
    </div>

    <div className="grid gap-3 lg:grid-cols-2">
      {ordered.map((r) => {
        const st = normalizeStatus(r.status);
        const showProof = shouldShowExecutionProof(r);
        const canRun = canExecuteDecision(r);
        const canRollback = showProof && r.rollback_supported;
        const compatible = isActionCompatibleWithTarget(r.action, r);
        return <div key={r.id || r.action} className={`rounded-2xl border p-3 ${showProof ? "border-emerald-400/20 bg-emerald-500/[0.035]" : st === "pending_approval" ? "border-amber-400/20 bg-amber-500/[0.035]" : "border-white/10 bg-white/[0.025]"}`}>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="font-black text-slate-100">{s(r.action_label_ar || actionLabel(r.action))}</h3>
                <Pill className={pillTone("status", r.status)}>{statusLabel(r.status)}</Pill>
                <Pill className={pillTone("safe", r.safety_level)}>{safetyLabel(r.safety_level)}</Pill>
              </div>
              <p className="mt-1 max-w-3xl text-xs leading-6 text-slate-400">{s(r.reason_ar || r.automation_reason_ar, "إجراء مرتبط بالقضية.")}</p>
            </div>
            <div className="flex flex-wrap gap-1">
              {canRun ? <button onClick={() => onAct(r)} disabled={busy.startsWith(r.id)} className="rounded-full border border-emerald-400/30 bg-emerald-500/10 px-3 py-1.5 text-[11px] font-black text-emerald-100 disabled:opacity-40">تنفيذ</button> : null}
              {canRollback ? <button onClick={() => onAct(r, "rollback")} disabled={busy.startsWith(r.id)} className="rounded-full border border-amber-400/30 bg-amber-500/10 px-3 py-1.5 text-[11px] font-black text-amber-100 disabled:opacity-40">تراجع</button> : null}
              {!canRun && !canRollback ? <span className="rounded-full border border-white/10 bg-white/[0.03] px-3 py-1.5 text-[11px] font-black text-slate-300">{compatible ? responseNotReadyReason(r) : "غير متاح"}</span> : null}
            </div>
          </div>

          <div className="mt-3 grid gap-2 md:grid-cols-3">
            <div className="rounded-xl border border-white/10 p-2"><div className="text-[10px] text-slate-500">نوع الهدف</div><div className="mt-1 text-xs font-bold">{targetTypeLabel(r)}</div></div>
            <div className="rounded-xl border border-white/10 p-2"><div className="text-[10px] text-slate-500">طريقة التحقق</div><div className="mt-1 text-xs font-bold">{s(r.verification_method)}</div></div>
            <div className="rounded-xl border border-white/10 p-2"><div className="text-[10px] text-slate-500">التراجع</div><div className="mt-1 text-xs font-bold">{rollbackText(r)}</div></div>
          </div>

          {showProof ? <div className="mt-3"><ExecutiveProofCard item={r} compact /></div> : null}
        </div>;
      })}
      {!ordered.length ? <div className="rounded-2xl border border-white/10 p-6 text-center text-slate-500 lg:col-span-2">لا توجد استجابات مرتبطة.</div> : null}
    </div>
  </section>;
}

function WatchPanel({ rows }: { rows: AnyObj[] }) {
  return <div className="rounded-2xl border border-white/10 p-4"><div className="mb-3 text-sm font-black">المراقبة المرتبطة بالقضية أو الأصل</div>{rows.length ? <div className="grid gap-2 md:grid-cols-2">{rows.map((w) => <div key={w.id} className="rounded-xl border border-white/10 bg-white/[0.03] p-3"><div className="flex items-center justify-between gap-2"><div className="font-black">{s(w.value || w.display_name)}</div><Pill className={w.active ? "border-emerald-400/30 bg-emerald-500/10 text-emerald-100" : "border-slate-500/25 bg-slate-500/10 text-slate-300"}>{w.active ? "نشط" : "غير نشط"}</Pill></div><div className="mt-2 text-xs leading-6 text-slate-400">{s(w.reason_ar)}</div><div className="mt-2 text-[11px] text-slate-500">hits: {arNum(w.hit_count)} · آخر تحقق: {fmtDate(w.verification?.last_checked_at)} · {s(w.verification?.result)}</div></div>)}</div> : <div className="text-sm text-slate-500">لا يوجد عنصر مراقبة مطابق لهذه القضية أو الأصل.</div>}</div>;
}


function ActiveResponseGovernancePanel({ caseId, asset, responses }: { caseId: string; asset: string; responses: Decision[] }) {
  const [ip, setIp] = useState("");
  const [blockReady, setBlockReady] = useState<AnyObj | null>(null);
  const [isoReady, setIsoReady] = useState<AnyObj | null>(null);
  const [audit, setAudit] = useState<AnyObj[]>([]);
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  const loadGovernance = useCallback(async () => {
    const iso = await getJson<AnyObj>(`/api/operations/active-response/isolation/readiness?asset=${encodeURIComponent(asset || "")}`).catch(() => null);
    const au = await getJson<AnyObj>(`/api/operations/active-response/audit?limit=8`).catch(() => ({ items: [] }));
    setIsoReady(iso);
    setAudit(Array.isArray(au?.items) ? au.items : []);
  }, [asset]);

  useEffect(() => { loadGovernance(); }, [loadGovernance]);

  async function checkBlock() {
    setBusy("check-block"); setErr(""); setMsg("");
    try {
      const d = await getJson<AnyObj>(`/api/operations/active-response/block-ip/readiness?ip=${encodeURIComponent(ip)}&asset=${encodeURIComponent(asset || "")}`);
      setBlockReady(d);
      setMsg(d.message_ar || "تم فحص جاهزية الحظر.");
    } catch (e) { setErr(e instanceof Error ? e.message : "تعذر فحص جاهزية الحظر"); }
    finally { setBusy(""); }
  }

  async function blockIp() {
    setBusy("block-ip"); setErr(""); setMsg("");
    try {
      const d = await getJson<AnyObj>(`/api/operations/active-response/block-ip`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip, asset, case_id: caseId, decision_id: `manual-block-${caseId}`, actor: "admin", approved: true, confirmation: "اعتماد الحظر" }),
      });
      setMsg(d.message_ar || "تم إرسال طلب الحظر.");
      await checkBlock();
      await loadGovernance();
    } catch (e) { setErr(e instanceof Error ? e.message : "قيد التحقق تنفيذ الحظر"); }
    finally { setBusy(""); }
  }

  async function testIsolation() {
    setBusy("isolate-check"); setErr(""); setMsg("");
    try {
      const d = await getJson<AnyObj>(`/api/operations/active-response/isolation/readiness?asset=${encodeURIComponent(asset || "")}`);
      setIsoReady(d);
      setMsg(d.message_ar || "تم فحص جاهزية العزل.");
    } catch (e) { setErr(e instanceof Error ? e.message : "تعذر فحص جاهزية العزل"); }
    finally { setBusy(""); }
  }

  const blockDecision = responses.find((r) => String(r.action || "").toLowerCase() === "block_ip");
  const isolateDecision = responses.find((r) => String(r.action || "").toLowerCase() === "عزل الأصل");

  return <Panel title="حوكمة الاستجابة النشطة" action={<Pill className="border-amber-400/30 bg-amber-500/10 text-amber-100">حظر فعّال · عزل محكوم</Pill>}>
    <div className="grid gap-3 xl:grid-cols-2">
      <div className="rounded-2xl border border-white/10 bg-white/[0.025] p-3">
        <div className="mb-2 flex items-center justify-between gap-2"><div className="font-black text-slate-100">حظر IP عبر Wazuh</div><Pill className="border-emerald-400/30 bg-emerald-500/10 text-emerald-100">فعّال بعد الاعتماد</Pill></div>
        <div className="text-[11px] leading-5 text-slate-500">ينفذ عبر Wazuh الاستجابة النشطة / firewall-drop على وكيل نشط. لا يتم تلقائيًا، ويتطلب اعتماد الحظر.</div>
        <div className="mt-3 flex flex-wrap gap-2">
          <input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="IP للحظر مثل 8.8.8.8" className="min-w-[220px] flex-1 rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-xs text-slate-100 outline-none" />
          <button disabled={!!busy || !ip} onClick={checkBlock} className="rounded-xl border border-cyan-400/30 px-3 py-2 text-xs font-black text-cyan-100 disabled:opacity-40">فحص</button>
          <button disabled={!!busy || !blockReady?.جاهز} onClick={blockIp} className="rounded-xl border border-rose-400/30 bg-rose-500/10 px-3 py-2 text-xs font-black text-rose-100 disabled:opacity-40">حظر</button>
        </div>
        {blockReady ? <div className="mt-3 rounded-xl border border-white/10 p-2 text-xs leading-6 text-slate-300"><div>{blockReady.message_ar}</div><div className="text-[11px] text-slate-500">الوكيل: {s(blockReady.agent?.name)} / {s(blockReady.agent?.status)} / {s(blockReady.agent?.id)}</div></div> : null}
        {blockDecision ? <div className="mt-2 text-[11px] text-slate-500">يوجد قرار حظر مرتبط: {statusLabel(blockDecision.status)}</div> : null}
      </div>

      <div className="rounded-2xl border border-white/10 bg-white/[0.025] p-3">
        <div className="mb-2 flex items-center justify-between gap-2"><div className="font-black text-slate-100">عزل الأصل</div><Pill className="border-rose-400/30 bg-rose-500/10 text-rose-100">خطير ومحكوم</Pill></div>
        <div className="text-[11px] leading-5 text-slate-500">العزل لا ينفذ تلقائيًا. يتطلب وكيل نشط، أصل غير محمي، تفعيل أمر Wazuh مخصص، واعتمادًا مع كتابة اعتماد العزل.</div>
        <button disabled={!!busy} onClick={testIsolation} className="mt-3 rounded-xl border border-amber-400/30 bg-amber-500/10 px-3 py-2 text-xs font-black text-amber-100 disabled:opacity-40">فحص جاهزية العزل</button>
        {isoReady ? <div className="mt-3 rounded-xl border border-white/10 p-2 text-xs leading-6 text-slate-300"><div>{isoReady.message_ar}</div><div className="text-[11px] text-slate-500">الوكيل: {s(isoReady.agent?.name)} / {s(isoReady.agent?.status)} / {s(isoReady.agent?.id)} · السبب: {s(isoReady.reason)}</div></div> : null}
        {isolateDecision ? <div className="mt-2 text-[11px] text-slate-500">يوجد قرار عزل مرتبط: {statusLabel(isolateDecision.status)}</div> : null}
      </div>
    </div>
    {msg ? <div className="mt-3 rounded-xl border border-emerald-400/25 bg-emerald-500/10 p-2 text-xs text-emerald-100">{msg}</div> : null}
    {err ? <div className="mt-3 rounded-xl border border-rose-400/25 bg-rose-500/10 p-2 text-xs text-rose-100">{err}</div> : null}
    <div className="mt-3 rounded-2xl border border-white/10 p-3">
      <div className="mb-2 text-xs font-black text-slate-300">آخر سجل حوكمة</div>
      <div className="grid gap-2">
        {audit.slice(-4).reverse().map((a, i) => <div key={i} className="rounded-xl border border-white/10 p-2 text-[11px] text-slate-400"><b className="text-slate-200">{s(a.action)}</b> · {s(a.status)} · {s(a.message_ar)}</div>)}
        {!audit.length ? <div className="text-xs text-slate-500">لا توجد محاولات حديثة.</div> : null}
      </div>
    </div>
  </Panel>;
}
