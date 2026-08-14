"use client";

import { useEffect, useMemo, useState } from "react";
import {
  actionabilityLabel,
  evidenceClassificationLabel,
  normalizeResponseStatus,
  responseActionLabel,
  responseSafetyLabel,
  responseStatusLabel,
  riskLevelLabel,
  shouldShowExecutionProof,
  targetTypeLabel,
  targetDisplayValue,
} from "@/lib/sxdr/ops-contract";

type AnyObj = Record<string, any>;

type LoadState = {
  loading: boolean;
  error?: string;
  caseDetail?: AnyObj;
  alerts?: AnyObj[];
  responses?: AnyObj[];
  watchlist?: AnyObj[];
  audit?: AnyObj[];
};

function arr(v: any): AnyObj[] {
  if (Array.isArray(v)) return v.filter((x) => x && typeof x === "object");
  if (v && typeof v === "object" && Array.isArray(v.items)) return v.items.filter((x: any) => x && typeof x === "object");
  if (v && typeof v === "object" && Array.isArray(v.groups)) return v.groups.filter((x: any) => x && typeof x === "object");
  if (v && typeof v === "object" && Array.isArray(v.responses)) return v.responses.filter((x: any) => x && typeof x === "object");
  if (v && typeof v === "object" && Array.isArray(v.cases)) return v.cases.filter((x: any) => x && typeof x === "object");
  return [];
}

function s(v: any, fallback = "—"): string {
  if (v === null || v === undefined || v === "") return fallback;
  if (Array.isArray(v)) return v.length ? v.map((x) => String(x)).join("، ") : fallback;
  return String(v);
}

function n(v: any): number {
  const x = Number(v);
  return Number.isFinite(x) ? Math.round(x) : 0;
}

function fmtDate(v: any) {
  if (!v) return "—";
  try {
    const d = new Date(String(v));
    if (Number.isNaN(d.getTime())) return String(v);
    return new Intl.DateTimeFormat("ar", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    }).format(d);
  } catch {
    return String(v);
  }
}

async function api(path: string) {
  const res = await fetch(path, { cache: "no-store" });
  const text = await res.text();
  let data: any = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!res.ok) throw new Error(data?.detail || data?.message || `${res.status} ${res.statusText}`);
  return data;
}

function sourceLabel(v: any) {
  const key = s(v, "").toLowerCase();
  if (key === "wazuh") return "Wazuh";
  if (key === "suricata") return "Suricata";
  return s(v);
}

function riskTone(score: any) {
  const r = n(score);
  if (r >= 85) return "rose";
  if (r >= 70) return "amber";
  if (r >= 50) return "cyan";
  return "slate";
}

function statusTone(v: any) {
  const key = normalizeResponseStatus(v);
  if (key === "executed") return "emerald";
  if (key === "pending_approval" || key === "approved") return "amber";
  if (key === "failed" || key === "rejected") return "rose";
  if (key === "ready") return "cyan";
  return "slate";
}

function Badge({ children, tone = "slate" }: { children: React.ReactNode; tone?: string }) {
  const cls: Record<string, string> = {
    rose: "border-rose-400/40 bg-rose-500/15 text-rose-100 print:border-rose-300 print:bg-rose-50 print:text-rose-800",
    amber: "border-amber-400/40 bg-amber-500/15 text-amber-100 print:border-amber-300 print:bg-amber-50 print:text-amber-800",
    cyan: "border-cyan-400/35 bg-cyan-500/10 text-cyan-100 print:border-cyan-300 print:bg-cyan-50 print:text-cyan-800",
    emerald: "border-emerald-400/40 bg-emerald-500/15 text-emerald-100 print:border-emerald-300 print:bg-emerald-50 print:text-emerald-800",
    slate: "border-white/10 bg-white/[0.05] text-slate-200 print:border-slate-300 print:bg-slate-100 print:text-slate-700",
  };
  return <span className={`inline-flex rounded-full border px-3 py-1 text-xs font-black ${cls[tone] || cls.slate}`}>{children}</span>;
}

function Metric({ label, value, hint }: { label: string; value: any; hint?: string }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-[#080b17]/90 p-4 print:border-slate-300 print:bg-white">
      <div className="text-xs font-bold text-slate-500 print:text-slate-500">{label}</div>
      <div className="mt-2 text-2xl font-black text-slate-50 print:text-slate-950">{value}</div>
      {hint ? <div className="mt-1 text-[11px] text-slate-500">{hint}</div> : null}
    </div>
  );
}

function Section({ title, children, subtitle }: { title: string; children: React.ReactNode; subtitle?: string }) {
  return (
    <section className="report-section rounded-3xl border border-white/10 bg-[#080b17]/90 p-5 shadow-[0_18px_60px_rgba(0,0,0,0.22)] print:rounded-none print:border-slate-300 print:bg-white print:shadow-none">
      <div className="mb-4">
        <h2 className="text-lg font-black text-slate-50 print:text-slate-950">{title}</h2>
        {subtitle ? <p className="mt-1 text-xs leading-6 text-slate-500 print:text-slate-600">{subtitle}</p> : null}
      </div>
      {children}
    </section>
  );
}

function MiniBox({ label, value }: { label: string; value: any }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-3 text-sm print:border-slate-200 print:bg-slate-50">
      <div className="text-[11px] font-bold text-slate-500">{label}</div>
      <div className="mt-1 font-black text-slate-100 print:text-slate-950">{value}</div>
    </div>
  );
}

function groupId(g: AnyObj) {
  return s(g.id || g.group_id || g.aggregation_key, "");
}

function caseIdFrom(data: AnyObj, fallback: string) {
  const c = data.case || data.item || data;
  return s(c.id || c.case_id || data.id || fallback, fallback);
}

function proofValue(item: AnyObj) {
  const proof = item?.result?.proof || item?.proof || item?.result || {};
  return s(proof.verification_method || proof.method || proof.evidence_type || item.verification_method || item.verify_method || item.evidence_type || "دليل تشغيلي");
}

function responseTime(item: AnyObj) {
  const proof = item?.result?.proof || item?.proof || {};
  return item.executed_at || proof.executed_at || item.updated_at || item.created_at;
}

function responseActor(item: AnyObj) {
  const proof = item?.result?.proof || item?.proof || {};
  return item.executed_by || proof.actor || item.actor || item.requested_by || item.created_by;
}

function firstSeen(g: AnyObj) {
  return g.first_seen || g.start_time || g.time || g.timestamp || arr(g.samples || g.events)[0]?.timestamp;
}

function lastSeen(g: AnyObj) {
  return g.last_seen || g.updated_at || g.time || g.timestamp || arr(g.samples || g.events).slice(-1)[0]?.timestamp;
}

function sampleSrc(sample: AnyObj) {
  return s(sample.src_ip || sample.source_ip || sample.client_ip || sample.flow?.src_ip, "");
}

function sampleDst(sample: AnyObj) {
  return s(sample.dest_ip || sample.dst_ip || sample.destination_ip || sample.server_ip || sample.flow?.dest_ip, "");
}

function eventTitle(x: AnyObj) {
  return s(x.title_ar || x.title || x.rule || x.signature || x.alert?.signature || x.__group?.title_ar || x.__group?.title || x.__group?.signature, "تنبيه");
}

function buildEvidenceTimeline(groups: AnyObj[]) {
  return groups.map((g) => ({
    title: eventTitle(g),
    source: g.source || g.detection_source,
    classification: evidenceClassificationLabel(g),
    first_seen: firstSeen(g),
    last_seen: lastSeen(g),
    count: n(g.count || g.event_count || arr(g.samples || g.events).length || 1),
    risk: n(g.risk_score || g.severity),
  })).sort((a, b) => String(b.last_seen || "").localeCompare(String(a.last_seen || "")));
}

function buildSampleRows(groups: AnyObj[]) {
  const rows: AnyObj[] = groups.flatMap((g: AnyObj): AnyObj[] =>
    arr(g.samples || g.events).map((sample: AnyObj) => ({
      ...(sample as AnyObj),
      __group: g,
    } as AnyObj))
  );

  return rows
    .map((x: AnyObj) => ({
      time: x.time || x.timestamp || x.last_seen || x.__group?.last_seen,
      source: x.source || x.__group?.source || x.__group?.detection_source,
      title: eventTitle(x),
      src: sampleSrc(x),
      dst: sampleDst(x),
      proto: s(x.proto || x.app_proto || x.protocol, "—"),
      risk: n(x.risk_score || x.__group?.risk_score || x.severity),
    }))
    .sort((a, b) => String(b.time || "").localeCompare(String(a.time || "")));
}

function buildNetworkObservables(samples: AnyObj[], groups: AnyObj[]) {
  const map = new Map<string, AnyObj>();
  function add(ip: string, direction: string, row: AnyObj) {
    if (!ip || ip === "—") return;
    const prev = map.get(ip) || { ip, direction, count: 0, sources: new Set<string>(), last_seen: "", titles: new Set<string>() };
    prev.count += 1;
    prev.sources.add(sourceLabel(row.source || row.__group?.source || row.__group?.detection_source));
    prev.titles.add(eventTitle(row));
    const time = row.time || row.timestamp || row.last_seen || row.__group?.last_seen;
    if (time && String(time) > String(prev.last_seen || "")) prev.last_seen = time;
    map.set(ip, prev);
  }
  samples.forEach((row) => {
    add(sampleSrc(row), "مصدر", row);
    add(sampleDst(row), "وجهة", row);
  });
  if (!map.size) {
    groups.forEach((g) => {
      arr(g.src_ips).forEach((ip) => add(String(ip), "مصدر", g));
      arr(g.dest_ips || g.dst_ips).forEach((ip) => add(String(ip), "وجهة", g));
    });
  }
  return Array.from(map.values())
    .map((x: AnyObj) => ({ ...x, sources: Array.from(x.sources || []), titles: Array.from(x.titles || []) }))
    .sort((a: AnyObj, b: AnyObj) => n(b.count) - n(a.count));
}

function responseSummaryText(status: string) {
  if (status === "executed") return "تم تنفيذ الإجراء وتسجيل أثره التشغيلي.";
  if (status === "pending_approval") return "الإجراء مؤثر ويحتاج اعتمادًا قبل التنفيذ.";
  if (status === "ready") return "الإجراء متاح ضمن خطة الاستجابة.";
  if (status === "failed") return "يحتاج مراجعة قبل إعادة المحاولة.";
  return "ضمن خطة الاستجابة.";
}

function professionalCaseTitle(caseObj: AnyObj, asset: string, isHybrid: boolean) {
  const raw = s(caseObj.title_ar || caseObj.title || "", "");
  const low = raw.toLowerCase();
  if (low.includes("rootcheck") || low.includes("rootkit") || raw.includes("روتكيت") || raw.includes("سلامة")) {
    return `تحقيق في مؤشرات سلامة النظام${isHybrid ? " ونشاط الشبكة" : ""} على ${asset}`;
  }
  if (isHybrid) return `تحقيق أمني هجين على ${asset}`;
  if (raw) return raw;
  return `تقرير تحقيق أمني على ${asset}`;
}

function actionText(risk: number, pending: number, ready: number, executed: number) {
  if (pending > 0) return "اعتماد إجراءات الاستجابة التي تحتاج موافقة، ثم مراجعة أثر التنفيذ بعد اكتماله.";
  if (ready > 0) return "تنفيذ الإجراءات الجاهزة وفق السياسة ومتابعة المؤشرات خلال نافذة المراقبة التالية.";
  if (executed > 0) return "مراجعة نتيجة الإجراءات المنفذة وتأكيد انخفاض النشاط أو إغلاق القضية بعد التحقق.";
  if (risk >= 80) return "تعيين مالك فني للتحقق من الأصل، ومراجعة الأدلة الأعلى أولوية قبل اتخاذ قرار الإغلاق.";
  return "متابعة القضية ومراجعة أي دليل جديد قبل التصعيد أو الإغلاق.";
}

function EvidenceCard({ item }: { item: AnyObj }) {
  return (
    <article className="break-inside-avoid rounded-2xl border border-white/10 bg-white/[0.035] p-4 print:border-slate-300 print:bg-white">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="text-[11px] font-black uppercase text-slate-500">{sourceLabel(item.detection_source || item.source)}</div>
          <h3 className="mt-1 text-sm font-black leading-6 text-slate-100 print:text-slate-950">{s(item.title_ar || item.title || item.signature || item.rule, "دليل مرتبط")}</h3>
        </div>
        <Badge tone={riskTone(item.risk_score || item.severity)}>Risk {n(item.risk_score || item.severity)}</Badge>
      </div>
      <div className="mt-3 grid gap-2 text-xs text-slate-400 print:text-slate-700 sm:grid-cols-2">
        <div>التصنيف: <span className="font-bold text-slate-200 print:text-slate-950">{evidenceClassificationLabel(item)}</span></div>
        <div>الأحداث: <span className="font-bold text-slate-200 print:text-slate-950">{n(item.count || item.event_count || 1)}</span></div>
        <div>أول ظهور: <span className="font-bold text-slate-200 print:text-slate-950">{fmtDate(firstSeen(item))}</span></div>
        <div>آخر ظهور: <span className="font-bold text-slate-200 print:text-slate-950">{fmtDate(lastSeen(item))}</span></div>
      </div>
      <p className="mt-3 text-xs leading-6 text-slate-500 print:text-slate-600">{s(item.explanation_ar || item.reason_ar || item.description || "دليل مختصر مرتبط بالقضية، ويحتاج مراجعة ضمن سياق الأصل والزمن.")}</p>
    </article>
  );
}

export default function CaseReportPage({ params }: { params: { locale: string; id: string } }) {
  const id = decodeURIComponent(params.id);
  const [state, setState] = useState<LoadState>({ loading: true });
  const [mode, setMode] = useState<"executive" | "detailed">("executive");
  const [allowed, setAllowed] = useState(true);

  useEffect(() => {
    try {
      const next = new URLSearchParams(window.location.search).get("mode");
      if (next === "detailed") setMode("detailed");
    } catch {}
  }, []);

  useEffect(() => {
    let alive = true;
    async function load() {
      try {
        const me = await api("/api/auth/me");
        const perms = new Set<string>(me?.user?.permissions || []);
        if (!perms.has("view_reports") && !perms.has("view_cases")) {
          if (!alive) return;
          setAllowed(false);
          setState({ loading: false });
          return;
        }
        const caseDetail = await api(`/api/operations/cases/${encodeURIComponent(id)}`);
        const [alertsPayload, responsePayload, watchlistPayload, auditPayload] = await Promise.all([
          api(`/api/operations/alerts?period=7d&limit=500&compact=1&include_telemetry=false`).catch(() => ({})),
          api(`/api/operations/response?period=7d&case_id=${encodeURIComponent(caseIdFrom(caseDetail, id))}`).catch(() => ({})),
          api(`/api/operations/watchlist`).catch(() => ({})),
          api(`/api/audit/events?limit=100&case_id=${encodeURIComponent(caseIdFrom(caseDetail, id))}`).catch(() => ({})),
        ]);
        if (!alive) return;
        setState({
          loading: false,
          caseDetail,
          alerts: arr(alertsPayload.items || alertsPayload.groups || alertsPayload),
          responses: arr(responsePayload.items || responsePayload.responses || responsePayload),
          watchlist: arr(watchlistPayload.items || watchlistPayload.watchlist || watchlistPayload),
          audit: arr(auditPayload.items || auditPayload.events || auditPayload),
        });
      } catch (e: any) {
        if (!alive) return;
        setState({ loading: false, error: e?.message || "تعذر تحميل التقرير" });
      }
    }
    load();
    return () => { alive = false; };
  }, [id]);

  const reportData = state.caseDetail || {};
  const caseObj: AnyObj = reportData.case || reportData.item || reportData || {};
  const caseId = caseIdFrom(reportData, id);
  const asset = targetDisplayValue(caseObj, "—");
  const assetTypeLabel = targetTypeLabel(caseObj);
  const caseGroups = arr(caseObj.groups);
  const caseGroupIds = new Set<string>(arr(caseObj.group_ids).map((x) => s(x)).filter(Boolean));

  const matchedAlerts = arr(state.alerts).filter((g) => {
    const gid = groupId(g);
    if (gid && caseGroupIds.has(gid)) return true;
    if (s(g.case_id, "") === caseId) return true;
    if (s(g.asset || g.target, "") && s(g.asset || g.target) === asset) return caseGroups.length === 0;
    return false;
  });

  const groups = useMemo(() => {
    const m = new Map<string, AnyObj>();
    [...caseGroups, ...matchedAlerts].forEach((g, i) => {
      const key = groupId(g) || `${s(g.source || g.detection_source)}-${s(g.title_ar || g.title || g.signature)}-${i}`;
      if (!m.has(key)) m.set(key, g);
    });
    return Array.from(m.values()).sort((a, b) => n(b.risk_score || b.severity) - n(a.risk_score || a.severity));
  }, [caseGroups, matchedAlerts]);

  const samples = buildSampleRows(groups);
  const observables = buildNetworkObservables(groups.flatMap((g) => arr(g.samples || g.events).map((x) => ({ ...x, __group: g }))), groups);
  const evidenceTimeline = buildEvidenceTimeline(groups);

  const responses = arr(state.responses).filter((r) => s(r.case_id || r.case, "") === caseId || s(r.id, "").includes(caseId));
  const watchlist = arr(state.watchlist).filter((w) => s(w.case_id || "", "") === caseId || s(w.target_value || w.value || w.asset || "") === asset);
  const audit = arr(state.audit).filter((a) => !s(a.case_id, "") || s(a.case_id, "") === caseId);
  const executed = responses.filter((r) => normalizeResponseStatus(r.status_key || r.status) === "executed");
  const pendingApproval = responses.filter((r) => normalizeResponseStatus(r.status_key || r.status) === "pending_approval");
  const ready = responses.filter((r) => normalizeResponseStatus(r.status_key || r.status) === "ready");

  const wazuhCount = groups.filter((g) => s(g.detection_source || g.source).toLowerCase() === "wazuh").length;
  const suricataCount = groups.filter((g) => s(g.detection_source || g.source).toLowerCase() === "suricata").length;
  const wazuhGroups = groups.filter((g) => s(g.detection_source || g.source).toLowerCase() === "wazuh");
  const suricataGroups = groups.filter((g) => s(g.detection_source || g.source).toLowerCase() === "suricata");
  const totalEvents = groups.reduce((sum, g) => sum + n(g.count || g.event_count || 1), 0);
  const risk = n(caseObj.risk_score || caseObj.risk);
  const confidence = n(caseObj.confidence_score ?? caseObj.confidence);
  const firstTime = evidenceTimeline.length ? evidenceTimeline[evidenceTimeline.length - 1]?.first_seen || evidenceTimeline[evidenceTimeline.length - 1]?.last_seen : caseObj.created_at;
  const lastTime = evidenceTimeline.length ? evidenceTimeline[0]?.last_seen || evidenceTimeline[0]?.first_seen : caseObj.updated_at;

  if (state.loading) return <main className="min-h-screen bg-[#050713] p-5 text-slate-100">جاري تجهيز التقرير...</main>;
  if (!allowed) return <main dir="rtl" className="min-h-screen bg-[#050713] p-5 text-amber-100">لا تملك صلاحية عرض هذا التقرير.</main>;
  if (state.error) return <main className="min-h-screen bg-[#050713] p-5 text-rose-100">تعذر تحميل التقرير: {state.error}</main>;

  const isExecutive = mode === "executive";
  const isHybrid = suricataCount > 0 && wazuhCount > 0;
  const reportTitle = professionalCaseTitle(caseObj, asset, isHybrid);
  const technicalTitle = s(caseObj.title_ar || caseObj.title || "", "");
  const topEvidence = (isExecutive ? groups.slice(0, 6) : groups.slice(0, 18));
  const visibleSamples = samples.slice(0, isExecutive ? 6 : 18);
  const decisionRequired = actionText(risk, pendingApproval.length, ready.length, executed.length);

  return (
    <main dir="rtl" className="sxdr-report-mode min-h-screen bg-[#050713] px-6 py-5 text-slate-100 print:bg-white print:px-0 print:py-0 print:text-slate-950">
      <style>{`
          /* S-XDR case report screen theme */
          html, body { background: #050713 !important; }
          .sxdr-report-mode {
            background:
              radial-gradient(circle at 85% 0%, rgba(34,211,238,.10), transparent 28%),
              radial-gradient(circle at 10% 12%, rgba(168,85,247,.08), transparent 28%),
              linear-gradient(180deg, #050713 0%, #070b18 55%, #050713 100%) !important;
          }
          .sxdr-report-mode header,
          .sxdr-report-mode .report-section {
            background: rgba(8, 11, 23, .94) !important;
            border-color: rgba(255,255,255,.10) !important;
          }
          .sxdr-report-mode table thead {
            background: rgba(255,255,255,.045) !important;
          }
          .sxdr-report-mode table tr {
            border-color: rgba(255,255,255,.10) !important;
          }
          .sxdr-report-mode a,
          .sxdr-report-mode button {
            border-color: rgba(34,211,238,.28);
          }

        @media print {
          @page { size: A4; margin: 12mm; }
          html, body { background: #ffffff !important; }
          body > div > div > aside,
          aside,
          nav,
          [role="dialog"] { display: none !important; }
          main { overflow: visible !important; }
          body > div,
          body > div > div,
          body > div > div > main {
            display: block !important;
            width: 100% !important;
            min-height: auto !important;
            overflow: visible !important;
            padding: 0 !important;
          }
          .sxdr-report-mode,
          .sxdr-report-mode header,
          .sxdr-report-mode .report-section {
            background: #ffffff !important;
            color: #0f172a !important;
          }
          .print-hidden { display: none !important; }
          .report-shell { max-width: none !important; }
          .report-section,
          article,
          .break-inside-avoid {
            break-inside: avoid;
            page-break-inside: avoid;
          }
          .report-section { margin-bottom: 10px; padding: 14px !important; }
          .print-page-break { break-before: page; page-break-before: always; }
        }
      `}</style>

      <div className="report-shell mx-auto max-w-[1120px]">
      <header className="mb-5 rounded-2xl border border-white/10 bg-[#080b17]/90 p-6 print:rounded-none print:border-slate-300 print:bg-white">
        <div className="flex flex-wrap items-start justify-between gap-5">
          <div className="max-w-3xl">
            <div className="text-xs font-bold text-cyan-200 print:text-slate-500">S-XDR Case Report / Professional Printable A4</div>
            <h1 className="mt-3 text-3xl font-black leading-tight text-slate-50 print:text-2xl print:text-slate-950">{reportTitle}</h1>
            {technicalTitle && technicalTitle !== reportTitle ? <p className="mt-2 text-xs text-slate-500 print:text-slate-600">العنوان الفني الأصلي: {technicalTitle}</p> : null}
            <p className="mt-3 text-sm text-slate-400 print:text-slate-600">{assetTypeLabel}: {asset} · رقم القضية: {caseId}</p>
            <p className="mt-1 text-xs text-slate-500">وقت إنشاء التقرير: {fmtDate(new Date().toISOString())}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Badge tone={riskTone(risk)}>الخطر {risk} · {riskLevelLabel(risk)}</Badge>
            <Badge tone="cyan">الثقة {confidence}%</Badge>
            <Badge tone={isHybrid ? "amber" : "emerald"}>{isHybrid ? "قضية هجينة" : suricataCount > 0 ? "قضية شبكة" : "قضية جهاز"}</Badge>
            <div className="print-hidden inline-flex rounded-full border border-white/10 bg-white/[0.04] p-1">
              <button onClick={() => setMode("executive")} className={`rounded-full px-3 py-1 text-xs font-black ${isExecutive ? "bg-cyan-500/20 text-cyan-100" : "text-slate-400"}`}>تقرير إداري</button>
              <button onClick={() => setMode("detailed")} className={`rounded-full px-3 py-1 text-xs font-black ${!isExecutive ? "bg-cyan-500/20 text-cyan-100" : "text-slate-400"}`}>تقرير تفصيلي</button>
            </div>
            <button onClick={() => window.print()} className="print-hidden rounded-full border border-cyan-400/30 bg-cyan-500/10 px-3 py-1 text-xs font-black text-cyan-100">طباعة / PDF</button>
          </div>
        </div>
      </header>

      <section className="mb-5 grid gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Metric label="مجموعات الأدلة" value={groups.length} hint={`إجمالي الأحداث ${totalEvents}`} />
        <Metric label="Wazuh" value={wazuhCount} hint="أدلة جهاز" />
        <Metric label="Suricata" value={suricataCount} hint="أدلة شبكة" />
        <Metric label="الاستجابات" value={responses.length} hint={`${executed.length} منفذة`} />
        <Metric label="بداية النشاط" value={fmtDate(firstTime)} />
        <Metric label="آخر ظهور" value={fmtDate(lastTime)} />
      </section>

      <div className="space-y-5">
        <Section title="Executive Summary" subtitle="قراءة إدارية مختصرة للحالة الحالية وسبب التصعيد.">
          <div className="grid gap-3 lg:grid-cols-3">
            <MiniBox label="سبب فتح القضية" value={s(caseObj.why_ar || caseObj.summary_ar || "تم فتح القضية بناءً على الأدلة المرتبطة بالأصل ودرجة الخطر المحسوبة.")} />
            <MiniBox label="تفسير الخطر" value={`درجة الخطر ${risk} (${riskLevelLabel(risk)}) مع ثقة ${confidence}%.`} />
            <MiniBox label="حالة الربط" value={isHybrid ? "توجد أدلة من الجهاز والشبكة ضمن نفس التحقيق." : suricataCount > 0 ? "تعتمد القضية على أدلة شبكة ومؤشرات اتصال." : "تعتمد القضية على أدلة جهاز مرتبطة بالأصل."} />
          </div>
          <div className="mt-3 rounded-2xl border border-white/10 bg-white/[0.03] p-4 text-sm leading-7 text-slate-300 print:border-slate-200 print:bg-slate-50 print:text-slate-700">
            {isExecutive
              ? "يوضح هذا التقرير الإداري ما حدث، مدى أهميته، أثره المحتمل على المؤسسة، وما القرار المطلوب من الإدارة بدون عرض بيانات خام."
              : "يوضح هذا التقرير التفصيلي مصدر الأدلة، نطاق الزمن، مستوى الخطر والثقة، مؤشرات الشبكة عند توفرها، وخطة الاستجابة الحالية."}
          </div>
        </Section>

        <Section title="Risk & Confidence Explanation" subtitle="تفسير مهني للدرجات حتى لا تُفهم كإثبات نهائي للاختراق.">
          <div className="grid gap-3 md:grid-cols-2">
            <article className="break-inside-avoid rounded-2xl border border-white/10 bg-white/[0.03] p-4 print:border-slate-300 print:bg-white">
              <div className="text-xs font-black text-slate-500">Risk</div>
              <div className="mt-2 text-3xl font-black text-slate-50 print:text-slate-950">{risk}</div>
              <p className="mt-3 text-sm leading-7 text-slate-400 print:text-slate-700">
                Risk = أولوية التحقيق بناءً على الاحتمالية والأثر. كلما زادت الدرجة، زادت الحاجة إلى تحقق فني واستجابة أسرع.
              </p>
            </article>
            <article className="break-inside-avoid rounded-2xl border border-white/10 bg-white/[0.03] p-4 print:border-slate-300 print:bg-white">
              <div className="text-xs font-black text-slate-500">Confidence</div>
              <div className="mt-2 text-3xl font-black text-slate-50 print:text-slate-950">{confidence}%</div>
              <p className="mt-3 text-sm leading-7 text-slate-400 print:text-slate-700">
                Confidence = قوة الربط بين الأدلة ومصدرها والزمن والأصل. هي لا تقيس شدة الخطر، بل مدى موثوقية الربط.
              </p>
            </article>
          </div>
          <p className="mt-4 rounded-2xl border border-amber-400/25 bg-amber-500/10 p-4 text-sm leading-7 text-amber-100 print:border-amber-300 print:bg-amber-50 print:text-amber-900">
            تعكس درجة الخطر أولوية التحقيق بناءً على الأدلة المتاحة، ولا تعد تأكيدًا نهائيًا للاختراق دون تحقق فني إضافي.
          </p>
        </Section>

        <Section title="Case Scope & Timeline" subtitle="يوضح هذا القسم متى بدأ النشاط ومتى كان آخر ظهور وما هي مصادر الرؤية.">
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            <MiniBox label={assetTypeLabel} value={asset} />
            <MiniBox label="نوع القضية" value={isHybrid ? "هجينة" : suricataCount > 0 ? "شبكية" : "جهاز"} />
            <MiniBox label="أول ظهور" value={fmtDate(firstTime)} />
            <MiniBox label="آخر ظهور" value={fmtDate(lastTime)} />
          </div>
        </Section>

        <Section title="Why This Case Was Opened" subtitle="سبب التصعيد بلغة قابلة للمناقشة.">
          <div className="grid gap-3 md:grid-cols-3">
            <MiniBox label="السبب الرئيسي" value={s(caseObj.why_ar || caseObj.summary_ar || caseObj.explanation_ar || "تم ربط عدة أدلة أمنية بالأصل ضمن نفس نافذة التحقيق.")} />
            <MiniBox label="مصادر الأدلة" value={isHybrid ? "Wazuh + Suricata" : wazuhCount ? "Wazuh" : suricataCount ? "Suricata" : "غير محدد"} />
            <MiniBox label="قابلية الإجراء" value={topEvidence.some((g) => actionabilityLabel(g) !== "—") ? "توجد أدلة قابلة للمراجعة أو الاستجابة" : "تحتاج مراجعة فنية إضافية"} />
          </div>
        </Section>

        <Section title="Wazuh Evidence" subtitle="أدلة الجهاز: سلامة النظام، قواعد الوكيل، أو مؤشرات محلية مرتبطة بالأصل.">
          <div className="grid gap-3 md:grid-cols-2">
            {wazuhGroups.slice(0, isExecutive ? 4 : 10).map((g, i) => <EvidenceCard key={groupId(g) || i} item={g} />)}
            {!wazuhGroups.length ? <p className="text-sm text-slate-500">لا توجد أدلة Wazuh مرتبطة بهذه القضية.</p> : null}
          </div>
        </Section>

        <Section title="Suricata Evidence" subtitle="أدلة الشبكة: توقيعات، اتصالات، أو مؤشرات حركة مرتبطة بنفس التحقيق.">
          <div className="grid gap-3 md:grid-cols-2">
            {suricataGroups.slice(0, isExecutive ? 4 : 10).map((g, i) => <EvidenceCard key={groupId(g) || i} item={g} />)}
            {!suricataGroups.length ? <p className="text-sm text-slate-500">لا توجد أدلة Suricata مرتبطة بهذه القضية.</p> : null}
          </div>
        </Section>

        <Section title="Response & Audit" subtitle="يعرض الإجراءات المنفذة والإجراءات التي تحتاج اعتمادًا، مع المنفذ ووقت التنفيذ عند توفرهما.">
          {responses.length === 0 ? <p className="text-sm text-slate-500">لا توجد إجراءات استجابة مرتبطة.</p> : (
            <div className="grid gap-4">
              <div className="grid gap-2 md:grid-cols-3"><MiniBox label="جاهزة" value={ready.length} /><MiniBox label="تحتاج اعتماد" value={pendingApproval.length} /><MiniBox label="منفذة" value={executed.length} /></div>
              <div className="grid gap-3 md:grid-cols-2">
                {responses.map((r, i) => {
                  const status = normalizeResponseStatus(r.status_key || r.status);
                  const showProof = shouldShowExecutionProof(r);
                  return (
                    <div key={s(r.id, String(i))} className="rounded-2xl border border-white/10 bg-white/[0.03] p-4 print:border-slate-200 print:bg-slate-50">
                      <div className="flex items-center justify-between gap-3"><div className="font-black text-slate-100 print:text-slate-950">{responseActionLabel(r.action || r.action_type || r.title_ar || r.title)}</div><Badge tone={statusTone(status)}>{responseStatusLabel(status)}</Badge></div>
                      <div className="mt-2 text-xs text-slate-500">{responseSafetyLabel(r.safety_key || r.safety_level)} · {targetTypeLabel(r)}</div>
                      <p className="mt-3 text-xs leading-6 text-slate-400 print:text-slate-700">{responseSummaryText(status)}</p>
                      {showProof ? <div className="mt-3 grid gap-2 text-xs text-slate-400 print:text-slate-700 md:grid-cols-2"><div>المنفذ: {s(responseActor(r), "غير مرفق")}</div><div>وقت التنفيذ: {fmtDate(responseTime(r))}</div><div>الدليل: {proofValue(r)}</div><div>التراجع: {r.rollback || r.rollback_supported ? "متاح" : "حسب السياسة"}</div></div> : null}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
          <div className="mt-4 grid gap-3 md:grid-cols-2">
            <div className="rounded-2xl border border-white/10 p-3 print:border-slate-300">
              <div className="mb-2 font-black text-slate-100 print:text-slate-950">Audit</div>
              <div className="grid gap-2">{audit.slice(0, isExecutive ? 5 : 12).map((a, i) => <MiniBox key={s(a.id, String(i))} label={s(a.action || a.source || "حدث تدقيق")} value={`${fmtDate(a.time || a.created_at)} · ${s(a.actor, "—")} · ${s(a.result, "—")}`} />)}{!audit.length ? <div className="text-xs text-slate-500">لا توجد أحداث تدقيق مرتبطة.</div> : null}</div>
            </div>
            <div className="rounded-2xl border border-white/10 p-3 print:border-slate-300">
              <div className="mb-2 font-black text-slate-100 print:text-slate-950">Watchlist</div>
              <div className="grid gap-2">{watchlist.slice(0, isExecutive ? 5 : 12).map((w, i) => <MiniBox key={s(w.id, String(i))} label={s(w.target_value || w.value || w.asset || "عنصر مراقبة")} value={s(w.reason || w.source || w.status, "مسجل")} />)}{!watchlist.length ? <div className="text-xs text-slate-500">لا توجد عناصر مراقبة مرتبطة.</div> : null}</div>
            </div>
          </div>
        </Section>

        <Section title="Management Decision Required">
          <div className="grid gap-3 md:grid-cols-3">
            <MiniBox label="الأولوية" value={risk >= 85 ? "عاجلة" : risk >= 70 ? "عالية" : risk >= 50 ? "متوسطة" : "منخفضة"} />
            <MiniBox label="القرار المطلوب" value={decisionRequired} />
            <MiniBox label="حالة الاستجابة" value={executed.length ? `تم تنفيذ ${executed.length} إجراء` : "لم ينفذ إجراء بعد"} />
          </div>
        </Section>

        <Section title="Recommendations">
          <p className="mt-4 text-sm leading-8 text-slate-300 print:text-slate-700">
            يوصى بمراجعة الأدلة الأعلى خطرًا أولًا، ثم التأكد من حالة الأصل والوكيل، وتنفيذ الإجراءات الآمنة المسجلة، واعتماد الإجراءات المحمية عند الحاجة. إذا كانت القضية شبكية أو هجينة، يجب متابعة مؤشرات الشبكة وربط العناوين الداخلية بالأصول المعروفة لضمان رؤية أدق في التحقيقات القادمة.
          </p>
        </Section>

        <Section title="Technical Appendix مختصر" subtitle="ملحق فني مختصر بدون JSON خام، مناسب للطباعة والمراجعة السريعة.">
          <div className="grid gap-3 md:grid-cols-2">
            <div className="rounded-2xl border border-white/10 p-3 print:border-slate-300">
              <div className="mb-2 font-black text-slate-100 print:text-slate-950">Top Evidence</div>
              <div className="grid gap-2">{topEvidence.slice(0, 8).map((g, i) => <MiniBox key={groupId(g) || i} label={s(g.title_ar || g.title || g.signature || "دليل")} value={`${sourceLabel(g.detection_source || g.source)} · ${evidenceClassificationLabel(g)} · ${n(g.count || g.event_count || 1)} حدث`} />)}{!topEvidence.length ? <div className="text-xs text-slate-500">لا توجد أدلة مختصرة.</div> : null}</div>
            </div>
            <div className="rounded-2xl border border-white/10 p-3 print:border-slate-300">
              <div className="mb-2 font-black text-slate-100 print:text-slate-950">Event Samples</div>
              <div className="grid gap-2">{visibleSamples.map((x, i) => <MiniBox key={i} label={`${fmtDate(x.time)} · ${sourceLabel(x.source)}`} value={`${s(x.title)} · Src ${s(x.src)} · Dst ${s(x.dst)}`} />)}{!visibleSamples.length ? <div className="text-xs text-slate-500">لا توجد عينات أحداث محفوظة.</div> : null}</div>
            </div>
          </div>
          {observables.length ? (
            <div className="mt-3 grid gap-2 md:grid-cols-2 xl:grid-cols-3">
              {(observables as AnyObj[]).slice(0, isExecutive ? 6 : 18).map((o) => <div key={o.ip} className="break-inside-avoid rounded-2xl border border-white/10 bg-white/[0.03] p-3 text-sm print:border-slate-200 print:bg-slate-50"><div className="font-black text-slate-100 print:text-slate-950">{o.ip}</div><div className="mt-1 text-xs text-slate-500">{o.direction} · الظهور {n(o.count)} · آخر ظهور {fmtDate(o.last_seen)}</div><div className="mt-1 text-xs text-slate-500">المصادر: {s(o.sources)}</div></div>)}
            </div>
          ) : null}
          <details className="print-hidden mt-4 rounded-2xl border border-white/10 bg-black/20 p-4">
              <summary className="cursor-pointer text-sm font-black text-cyan-100">عرض الخام</summary>
              <pre className="mt-3 max-h-[420px] overflow-auto whitespace-pre-wrap rounded-xl bg-black/30 p-3 text-left text-[11px] leading-5 text-slate-300" dir="ltr">
                {JSON.stringify({ case: caseObj, evidence_groups: groups, responses }, null, 2)}
              </pre>
            </details>
        </Section>
      </div>
      </div>
    </main>
  );
}
