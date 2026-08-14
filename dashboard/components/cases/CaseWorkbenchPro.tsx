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


import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  Clock3,
  Eye,
  FileText,
  GitBranch,
  Network,
  RefreshCcw,
  Search,
  Shield,
  ShieldAlert,
  TerminalSquare,
} from "lucide-react";
import {
  normalizeResponseStatus,
  responseActionLabel,
  responseNotReadyReason,
  responseSafetyLabel,
  responseSafetyTone,
  responseStatusLabel,
  responseStatusTone,
  shouldShowExecutionProof,
  sxdrText,
} from "@/lib/sxdr/ops-contract";

type SortDir = "asc" | "desc";
type EvidenceKind = "host" | "network";
type EvidenceSortKey = "severity" | "count" | "last_seen" | "source" | "title" | "kind";
type TabKey = "story" | "evidence" | "timeline" | "response" | "assets" | "report";

type EvidenceEvent = {
  id?: string;
  source?: string;
  event_timestamp?: string | null;
  time?: string | null;
  title_ar?: string;
  title?: string;
  rule?: string;
  severity?: number;
  src_ip?: string | null;
  dest_ip?: string | null;
  dst_ip?: string | null;
  user?: string | null;
  raw?: unknown;
};

type EvidenceGroup = {
  id?: string;
  kind?: EvidenceKind;
  source?: string;
  sources?: string[];
  source_type?: string;
  event_type?: string;
  family?: string;
  title_ar?: string;
  title?: string;
  category_ar?: string;
  rule?: string;
  severity?: number;
  max_severity?: number;
  count?: number;
  first_seen?: string | null;
  last_seen?: string | null;
  anomaly_score?: number;
  events?: EvidenceEvent[];
};

type CaseItem = {
  id?: string;
  title_ar?: string;
  summary_ar?: string;
  target_value?: string;
  status?: string;
  risk_score?: number;
  risk_level?: string;
  confidence?: number;
  opened_at?: string | null;
  updated_at?: string | null;
  sources?: string[];
  effective_sources?: string[];
  case_type?: string;
};

type IdentityProfile = {
  agent?: string;
  fingerprint?: string;
  agent_id?: string;
  known_ips?: string[];
  hostnames?: string[];
  confidence?: number;
  needs_review?: boolean;
  last_seen?: string | null;
  ip_history?: Array<{ ip?: string; ip_kind?: string; count?: number; last_seen?: string | null; sources?: string[] }>;
};

type DecisionItem = {
  id?: string;
  action?: string;
  status?: string;
  reason?: string;
  actor?: string;
  executed_by?: string;
  approved_by?: string;
  created_at?: string | null;
  updated_at?: string | null;
  executed_at?: string | null;
  safety_label_ar?: string;
};

type ActionItem = {
  id?: string;
  action?: string;
  action_type?: string;
  status?: string;
  reason?: string;
  actor?: string;
  created_at?: string | null;
  executed_at?: string | null;
};

type HybridLink = {
  id?: string;
  title_ar?: string;
  host_title?: string;
  network_title?: string;
  reason_ar?: string;
  confidence?: number;
  severity?: number;
  host_group?: string;
  network_group?: string;
};

type CaseWorkbenchPayload = {
  generated_at?: string;
  case_id?: string;
  case?: CaseItem;
  effective_case?: CaseItem & { is_hybrid?: boolean; effective_sources?: string[] };
  asset?: string;
  identity?: IdentityProfile;
  metrics?: Record<string, number>;
  source_summary?: Record<string, { groups?: number; events?: number }>;
  readiness?: { score?: number; label_ar?: string; missing_ar?: string[] };
  story?: { title_ar?: string; summary_ar?: string[]; analyst_question_ar?: string };
  next_best_actions?: Array<{ id?: string; label_ar?: string; priority?: number }>;
  host_evidence?: EvidenceGroup[];
  network_evidence?: EvidenceGroup[];
  hybrid_links?: HybridLink[];
  decisions?: DecisionItem[];
  actions?: ActionItem[];
  watchlist?: Array<Record<string, unknown>>;
};

type CasesListItem = {
  id?: string;
  title_ar?: string;
  status?: string;
  asset?: string;
  risk_score?: number;
  is_hybrid?: boolean;
  effective_sources?: string[];
  readiness_score?: number;
  host_groups?: number;
  network_groups?: number;
  updated_at?: string | null;
  next_best_action_ar?: string;
};

function text(value: unknown, fallback = "-") {
  if (value === null || value === undefined || value === "") return fallback;
  return String(value);
}

function n(value: unknown, fallback = "0") {
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return new Intl.NumberFormat("ar").format(num);
}

function formatDate(locale: string, value: unknown) {
  if (!value) return "-";
  const date = new Date(String(value));
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat(locale === "ar" ? "ar" : "en", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

function severityTone(value: unknown) {
  const sev = Number(value || 0);
  if (sev >= 80 || sev >= 8) return "border-rose-400/30 bg-rose-500/15 text-rose-100";
  if (sev >= 60 || sev >= 6) return "border-orange-400/30 bg-orange-500/15 text-orange-100";
  if (sev >= 4) return "border-amber-400/30 bg-amber-500/15 text-amber-100";
  return "border-slate-500/25 bg-slate-500/10 text-slate-200";
}

function statusTone(status: unknown) {
  const s = text(status, "").toLowerCase();
  if (["closed", "resolved", "تم التنفيذ", "approved"].includes(s)) return "border-emerald-400/30 bg-emerald-500/15 text-emerald-100";
  if (["open", "in_review", "جاهز للتنفيذ"].includes(s)) return "border-cyan-400/30 bg-cyan-500/15 text-cyan-100";
  if (["failed", "rejected"].includes(s)) return "border-rose-400/30 bg-rose-500/15 text-rose-100";
  return "border-slate-500/25 bg-slate-500/10 text-slate-200";
}

function statusLabel(status: unknown) {
  const s = text(status, "").toLowerCase();
  const labels: Record<string, string> = {
    open: "مفتوحة",
    in_review: "قيد المراجعة",
    closed: "مغلقة",
    resolved: "محلولة",
    "جاهز للتنفيذ": "معلّقة",
    approved: "معتمدة",
    "تم التنفيذ": "منفذة",
    failed: "قيد التحققت",
    rejected: "مرفوضة",
  };
  return labels[s] || text(status);
}

function sourceLabel(source: unknown) {
  const s = text(source, "").toLowerCase();
  if (s.includes("wazuh")) return "Wazuh";
  if (s.includes("suricata")) return "Suricata";
  return text(source);
}

function actionLabel(action: unknown) {
  const a = text(action, "").toLowerCase();
  const labels: Record<string, string> = {
    "إضافة للمراقبة": "إضافة للمراقبة",
    "عزل الأصل": "عزل أصل",
    "block_ip": "حظر IP",
    unblock_ip: "إلغاء حظر IP",
    "جمع الأدلة": "جمع أدلة",
    investigate_agent: "تحقيق على الأصل",
  };
  return labels[a] || text(action, "إجراء");
}

function evidenceTitle(item: EvidenceGroup | EvidenceEvent) {
  return text(item.title_ar || item.title || item.rule, "دليل");
}

function evidenceSeverity(item: EvidenceGroup) {
  return Number(item.max_severity ?? item.severity ?? 0);
}

function evidenceTime(item: EvidenceGroup) {
  return item.last_seen || item.first_seen || "";
}

function buildEvidence(data: CaseWorkbenchPayload): Array<{ id: string; time?: string | null; type: string; title: string; source?: string; severity?: number }> {
  const rows: Array<{ id: string; time?: string | null; type: string; title: string; source?: string; severity?: number }> = [];
  [...(data.host_evidence || []), ...(data.network_evidence || [])].forEach((group, groupIndex) => {
    const events = group.events?.length ? group.events.slice(0, 8) : [{ event_timestamp: group.last_seen || group.first_seen, source: group.source, title_ar: evidenceTitle(group), severity: evidenceSeverity(group) }];
    events.forEach((event, eventIndex) => {
      rows.push({
        id: `${group.id || groupIndex}-${event.id || eventIndex}`,
        time: event.event_timestamp || event.time || group.last_seen || group.first_seen,
        type: group.kind === "network" || group.source === "suricata" ? "شبكة" : "جهاز",
        title: evidenceTitle(event),
        source: event.source || group.source || group.sources?.[0],
        severity: event.severity ?? evidenceSeverity(group),
      });
    });
  });
  (data.decisions || []).forEach((item) => rows.push({ id: `decision-${item.id}`, time: item.updated_at || item.executed_at || item.created_at, type: "قرار", title: actionLabel(item.action), source: item.actor || item.executed_by, severity: 0 }));
  return rows.sort((a, b) => new Date(b.time || 0).getTime() - new Date(a.time || 0).getTime()).slice(0, 120);
}

function Pill({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <span className={`inline-flex items-center rounded-full border px-2 py-1 text-[11px] font-bold ${className}`}>{children}</span>;
}

function Panel({ title, children, action }: { title: string; children: React.ReactNode; action?: React.ReactNode }) {
  return (
    <section className="rounded-2xl border border-white/10 bg-[#08111f]/90 shadow-2xl shadow-black/20">
      <div className="flex items-center justify-between border-b border-white/10 px-4 py-3">
        <h2 className="text-sm font-black text-slate-100">{title}</h2>
        {action}
      </div>
      <div className="p-3">{children}</div>
    </section>
  );
}

function Empty({ text: label }: { text: string }) {
  return <div className="rounded-xl border border-dashed border-white/10 p-5 text-center text-sm text-slate-500">{label}</div>;
}

function SortButton({ label, sortKey, active, dir, onClick }: { label: string; sortKey: EvidenceSortKey; active: EvidenceSortKey; dir: SortDir; onClick: (key: EvidenceSortKey) => void }) {
  const on = active === sortKey;
  return (
    <button type="button" onClick={() => onClick(sortKey)} className={`inline-flex items-center gap-1 text-[11px] font-bold ${on ? "text-cyan-100" : "text-slate-400 hover:text-slate-100"}`}>
      {label}
      {on ? (dir === "desc" ? <ArrowDown className="h-3 w-3" /> : <ArrowUp className="h-3 w-3" />) : null}
    </button>
  );
}

function DetailJson({ value }: { value: unknown }) {
  return <pre dir="ltr" className="mt-3 max-h-72 overflow-auto rounded-xl border border-white/10 bg-black/30 p-3 text-[11px] leading-5 text-slate-300">{JSON.stringify(value, null, 2)}</pre>;
}

function EvidenceTable({ locale, rows, activeId, onSelect }: { locale: string; rows: EvidenceGroup[]; activeId?: string | null; onSelect: (id: string) => void }) {
  const [sort, setSort] = useState<EvidenceSortKey>("severity");
  const [dir, setDir] = useState<SortDir>("desc");

  const sorted = useMemo(() => {
    const list = [...rows];
    list.sort((a, b) => {
      const sign = dir === "asc" ? 1 : -1;
      if (sort === "severity") return (evidenceSeverity(a) - evidenceSeverity(b)) * sign;
      if (sort === "count") return (Number(a.count || 0) - Number(b.count || 0)) * sign;
      if (sort === "last_seen") return (new Date(evidenceTime(a)).getTime() - new Date(evidenceTime(b)).getTime()) * sign;
      if (sort === "source") return sourceLabel(a.source || a.sources?.[0]).localeCompare(sourceLabel(b.source || b.sources?.[0])) * sign;
      if (sort === "kind") return text(a.kind).localeCompare(text(b.kind)) * sign;
      return evidenceTitle(a).localeCompare(evidenceTitle(b)) * sign;
    });
    return list;
  }, [rows, sort, dir]);

  function changeSort(key: EvidenceSortKey) {
    if (key === sort) setDir((v) => (v === "desc" ? "asc" : "desc"));
    else {
      setSort(key);
      setDir("desc");
    }
  }

  if (!rows.length) return <Empty text="لا توجد أدلة مرتبطة." />;

  return (
    <div className="overflow-hidden rounded-xl border border-white/10">
      <table className="w-full border-collapse text-right text-xs">
        <thead className="bg-white/[0.04] text-slate-400">
          <tr>
            <th className="w-9 px-2 py-2"></th>
            <th className="px-3 py-2"><SortButton label="الدليل" sortKey="title" active={sort} dir={dir} onClick={changeSort} /></th>
            <th className="px-3 py-2"><SortButton label="النوع" sortKey="kind" active={sort} dir={dir} onClick={changeSort} /></th>
            <th className="px-3 py-2"><SortButton label="المصدر" sortKey="source" active={sort} dir={dir} onClick={changeSort} /></th>
            <th className="px-3 py-2"><SortButton label="الشدة" sortKey="severity" active={sort} dir={dir} onClick={changeSort} /></th>
            <th className="px-3 py-2"><SortButton label="العدد" sortKey="count" active={sort} dir={dir} onClick={changeSort} /></th>
            <th className="px-3 py-2"><SortButton label="آخر ظهور" sortKey="last_seen" active={sort} dir={dir} onClick={changeSort} /></th>
            <th className="px-3 py-2">التصنيف</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((item, index) => {
            const id = item.id || `${item.source}-${item.rule}-${index}`;
            const open = activeId === id;
            const source = sourceLabel(item.source || item.sources?.[0]);
            return (
              <tr key={id} className={`border-t border-white/10 align-top ${open ? "bg-cyan-500/[0.05]" : "hover:bg-white/[0.025]"}`}>
                <td className="px-2 py-2">
                  <button type="button" onClick={() => onSelect(open ? "" : id)} className="rounded-lg border border-white/10 p-1 text-slate-300 hover:border-cyan-300/40 hover:text-cyan-100">
                    {open ? <ArrowUp className="h-3.5 w-3.5" /> : <ArrowDown className="h-3.5 w-3.5" />}
                  </button>
                </td>
                <td className="px-3 py-2">
                  <div className="font-black text-slate-100">{evidenceTitle(item)}</div>
                  <div className="mt-1 max-w-[540px] truncate text-[11px] text-slate-500">{text(item.rule || item.family, "")}</div>
                  {open ? <EvidenceDetails locale={locale} item={item} /> : null}
                </td>
                <td className="px-3 py-2"><Pill className={item.kind === "network" || source === "Suricata" ? "border-sky-400/25 bg-sky-500/10 text-sky-100" : "border-violet-400/25 bg-violet-500/10 text-violet-100"}>{item.kind === "network" || source === "Suricata" ? "شبكة" : "جهاز"}</Pill></td>
                <td className="px-3 py-2 text-slate-300">{source}</td>
                <td className="px-3 py-2"><Pill className={severityTone(evidenceSeverity(item))}>{n(evidenceSeverity(item))}</Pill></td>
                <td className="px-3 py-2 font-bold text-slate-100">{n(item.count)}</td>
                <td className="px-3 py-2 text-slate-500">{formatDate(locale, item.last_seen || item.first_seen)}</td>
                <td className="px-3 py-2 text-slate-400">{text(item.category_ar || item.family)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function EvidenceDetails({ locale, item }: { locale: string; item: EvidenceGroup }) {
  const events = item.events || [];
  return (
    <div className="mt-3 rounded-xl border border-white/10 bg-black/20 p-3">
      <div className="grid gap-3 md:grid-cols-3">
        <div>
          <div className="text-[11px] text-slate-500">أول ظهور</div>
          <div className="mt-1 font-bold text-slate-200">{formatDate(locale, item.first_seen)}</div>
        </div>
        <div>
          <div className="text-[11px] text-slate-500">آخر ظهور</div>
          <div className="mt-1 font-bold text-slate-200">{formatDate(locale, item.last_seen)}</div>
        </div>
        <div>
          <div className="text-[11px] text-slate-500">العائلة</div>
          <div className="mt-1 font-bold text-slate-200">{text(item.family || item.event_type)}</div>
        </div>
      </div>
      <div className="mt-3 overflow-hidden rounded-xl border border-white/10">
        <table className="w-full text-right text-[11px]">
          <thead className="bg-white/[0.04] text-slate-500">
            <tr><th className="px-2 py-2">الوقت</th><th className="px-2 py-2">المصدر</th><th className="px-2 py-2">الوصف</th><th className="px-2 py-2">IP</th></tr>
          </thead>
          <tbody>
            {events.slice(0, 8).map((event, i) => (
              <tr key={event.id || i} className="border-t border-white/10">
                <td className="px-2 py-2 text-slate-500">{formatDate(locale, event.event_timestamp || event.time)}</td>
                <td className="px-2 py-2">{sourceLabel(event.source || item.source)}</td>
                <td className="px-2 py-2 font-bold text-slate-300">{evidenceTitle(event)}</td>
                <td className="px-2 py-2 text-slate-500" dir="ltr">{text(event.src_ip, "")} {text(event.dst_ip || event.dest_ip, "")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {events[0]?.raw ? <DetailJson value={events[0].raw} /> : null}
    </div>
  );
}

function EvidenceTimelineTable({ locale, rows }: { locale: string; rows: ReturnType<typeof buildEvidence> }) {
  if (!rows.length) return <Empty text="لا يوجد مسار زمني." />;
  return (
    <div className="overflow-hidden rounded-xl border border-white/10">
      <table className="w-full text-right text-xs">
        <thead className="bg-white/[0.04] text-slate-400"><tr><th className="px-3 py-2">الوقت</th><th className="px-3 py-2">النوع</th><th className="px-3 py-2">الوصف</th><th className="px-3 py-2">المصدر</th><th className="px-3 py-2">الشدة</th></tr></thead>
        <tbody>{rows.map((item) => <tr key={item.id} className="border-t border-white/10"><td className="px-3 py-2 text-slate-500">{formatDate(locale, item.time)}</td><td className="px-3 py-2">{item.type}</td><td className="px-3 py-2 font-bold text-slate-100">{item.title}</td><td className="px-3 py-2 text-slate-400">{sourceLabel(item.source)}</td><td className="px-3 py-2"><Pill className={severityTone(item.severity)}>{n(item.severity)}</Pill></td></tr>)}</tbody>
      </table>
    </div>
  );
}

function ResponseTable({ locale, decisions, actions }: { locale: string; decisions: DecisionItem[]; actions: ActionItem[] }) {
  const rows = decisions.length
    ? decisions.map((d) => ({ ...d, action: d.action, status: d.status, reason: d.reason, actor: d.actor, executed_by: d.executed_by, updated_at: d.updated_at || d.executed_at || d.created_at }))
    : actions.map((a) => ({ ...a, action: a.action || a.action_type, status: a.status, reason: a.reason, actor: a.actor, updated_at: a.executed_at || a.created_at }));

  if (!rows.length) return <Empty text="لا توجد قرارات أو إجراءات." />;

  const grouped = {
    pending: rows.filter((x) => normalizeResponseStatus(x.status) === "pending_approval"),
    ready: rows.filter((x) => normalizeResponseStatus(x.status) === "ready"),
    executed: rows.filter((x) => normalizeResponseStatus(x.status) === "executed"),
    other: rows.filter((x) => !["pending_approval", "ready", "executed"].includes(normalizeResponseStatus(x.status))),
  };

  const ordered = [...grouped.pending, ...grouped.ready, ...grouped.other, ...grouped.executed];

  return (
    <div className="space-y-3">
      <div className="grid gap-2 md:grid-cols-4">
        <InfoBox label="تحتاج اعتماد" value={grouped.pending.length} />
        <InfoBox label="جاهزة" value={grouped.ready.length} />
        <InfoBox label="منفذة" value={grouped.executed.length} />
        <InfoBox label="إجمالي" value={rows.length} />
      </div>

      <div className="grid gap-3">
        {ordered.map((item, i) => {
          const status = normalizeResponseStatus(item.status);
          const showProof = shouldShowExecutionProof(item as any);
          const proof = (item as any).result || {};
          return (
            <div key={item.id || i} className="rounded-2xl border border-white/10 bg-white/[0.025] p-3">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="font-black text-slate-100">{responseActionLabel(item.action)}</div>
                  <div className="mt-1 max-w-2xl text-xs leading-6 text-slate-400">{text(item.reason || responseNotReadyReason(item as any))}</div>
                </div>
                <div className="flex flex-wrap gap-1">
                  <Pill className={responseStatusTone(item.status)}>{responseStatusLabel(item.status)}</Pill>
                  <Pill className={responseSafetyTone((item as any).safety_level)}>{responseSafetyLabel((item as any).safety_level)}</Pill>
                </div>
              </div>

              <div className="mt-3 grid gap-2 md:grid-cols-4">
                <InfoBox label="المنفذ" value={status === "executed" ? ((item as any).executed_by || item.actor || "admin") : sxdrText((item as any).executor || item.actor, "ينتظر التنفيذ")} />
                <InfoBox label="طريقة التحقق" value={(item as any).verification_method || "حسب السياسة"} />
                <InfoBox label="آخر تحديث" value={formatDate(locale, item.updated_at)} />
                <InfoBox label="التراجع" value={(item as any).rollback_supported ? sxdrText((item as any).rollback_action, "متاح") : "حسب السياسة"} />
              </div>

              {showProof ? (
                <details className="mt-3 rounded-xl border border-emerald-400/20 bg-emerald-500/[0.04] p-3">
                  <summary className="cursor-pointer text-xs font-black text-emerald-100">الدليل التنفيذي / التدقيق</summary>
                  <div className="mt-2 grid gap-2 md:grid-cols-3 text-xs">
                    <InfoBox label="النتيجة" value={proof.summary_ar || proof.message_ar || proof.message || "تم تنفيذ الإجراء."} />
                    <InfoBox label="الملف" value={proof.evidence_file || proof.file || proof.path || "غير مرفق"} />
                    <InfoBox label="الوقت" value={formatDate(locale, (item as any).executed_at || item.updated_at)} />
                  </div>
                </details>
              ) : (
                <div className="mt-3 rounded-xl border border-white/10 bg-white/[0.03] p-3 text-xs leading-6 text-slate-300">
                  {status === "pending_approval" ? "بانتظار الاعتماد." : responseStatusLabel(item.status)}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function HybridLinksTable({ items }: { items: HybridLink[] }) {
  if (!items.length) return <Empty text="لا توجد روابط هجينة." />;
  return (
    <div className="overflow-hidden rounded-xl border border-white/10">
      <table className="w-full text-right text-xs">
        <thead className="bg-white/[0.04] text-slate-400"><tr><th className="px-3 py-2">الرابط</th><th className="px-3 py-2">الدليل على الجهاز</th><th className="px-3 py-2">دليل الشبكة</th><th className="px-3 py-2">الثقة</th></tr></thead>
        <tbody>{items.map((item, i) => <tr key={item.id || i} className="border-t border-white/10"><td className="px-3 py-2 font-black text-cyan-100">{text(item.title_ar || item.reason_ar, "رابط هجين")}</td><td className="px-3 py-2 text-slate-300">{text(item.host_title || item.host_group)}</td><td className="px-3 py-2 text-slate-300">{text(item.network_title || item.network_group)}</td><td className="px-3 py-2"><Pill className="border-cyan-400/25 bg-cyan-500/10 text-cyan-100">{n(item.confidence)}%</Pill></td></tr>)}</tbody>
      </table>
    </div>
  );
}

function IdentityPanel({ identity }: { identity?: IdentityProfile }) {
  if (!identity) return <Empty text="لا توجد هوية أصل." />;
  return (
    <div className="space-y-3">
      <div className="grid gap-3 md:grid-cols-3">
        <InfoBox label="البصمة" value={identity.fingerprint} dir="ltr" />
        <InfoBox label="معرف الوكيل" value={identity.agent_id} />
        <InfoBox label="الثقة" value={`${n(identity.confidence)}%`} />
      </div>
      <div className="overflow-hidden rounded-xl border border-white/10">
        <table className="w-full text-right text-xs">
          <thead className="bg-white/[0.04] text-slate-400"><tr><th className="px-3 py-2">IP</th><th className="px-3 py-2">النوع</th><th className="px-3 py-2">الأحداث</th><th className="px-3 py-2">آخر ظهور</th></tr></thead>
          <tbody>{(identity.ip_history || []).map((ip) => <tr key={ip.ip} className="border-t border-white/10"><td className="px-3 py-2 font-bold" dir="ltr">{ip.ip}</td><td className="px-3 py-2">{ip.ip_kind}</td><td className="px-3 py-2">{n(ip.count)}</td><td className="px-3 py-2 text-slate-500">{formatDate("ar", ip.last_seen)}</td></tr>)}</tbody>
        </table>
      </div>
    </div>
  );
}

function InfoBox({ label, value, dir }: { label: string; value: unknown; dir?: "ltr" | "rtl" }) {
  return <div className="rounded-xl border border-white/10 bg-white/[0.03] p-3"><div className="text-[11px] text-slate-500">{label}</div><div dir={dir} className="mt-1 truncate text-sm font-black text-slate-100">{text(value)}</div></div>;
}

export function CaseWorkbenchPro({ locale, caseId }: { locale: string; caseId: string }) {
  const [data, setData] = useState<CaseWorkbenchPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<TabKey>("evidence");
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/workbench`, { cache: "no-store" });
      const payload = await res.json();
      if (!res.ok) throw new Error(payload?.detail || payload?.error || "قيد التحقق تحميل القضية");
      setData(payload);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [caseId]);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 15000);
    return () => window.clearInterval(timer);
  }, [load]);

  const caseItem = data?.effective_case || data?.case;
  const asset = data?.asset || caseItem?.target_value;
  const hostEvidence = useMemo(() => (data?.host_evidence || []).map((x) => ({ ...x, kind: "host" as EvidenceKind })), [data]);
  const networkEvidence = useMemo(() => (data?.network_evidence || []).map((x) => ({ ...x, kind: "network" as EvidenceKind })), [data]);
  const evidence = useMemo(() => [...hostEvidence, ...networkEvidence], [hostEvidence, networkEvidence]);
  const timeline = useMemo(() => (data ? buildEvidence(data) : []), [data]);

  if (error) {
    return <div className="rounded-2xl border border-rose-400/20 bg-rose-500/10 p-5 text-rose-100">{error}</div>;
  }

  if (!data || !caseItem) {
    return <div className="space-y-3"><div className="h-28 animate-pulse rounded-2xl bg-white/[0.04]" /><div className="h-96 animate-pulse rounded-2xl bg-white/[0.04]" /></div>;
  }

  const isHybrid = Boolean(data.effective_case?.is_hybrid || (data.metrics?.network_evidence || 0) > 0);
  const metrics = data.metrics || {};
  const tabs: Array<{ id: TabKey; label: string; icon: React.ReactNode }> = [
    { id: "story", label: "القصة", icon: <FileText className="h-4 w-4" /> },
    { id: "evidence", label: "الأدلة", icon: <ShieldAlert className="h-4 w-4" /> },
    { id: "timeline", label: "المسار الزمني", icon: <Clock3 className="h-4 w-4" /> },
    { id: "response", label: "الاستجابة", icon: <TerminalSquare className="h-4 w-4" /> },
    { id: "assets", label: "الأصل", icon: <Network className="h-4 w-4" /> },
    { id: "report", label: "التقرير", icon: <FileText className="h-4 w-4" /> },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-white/10 bg-[#08111f]/90 px-4 py-3">
        <div>
          <div className="mb-2 flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <Link href={`/${locale}`} className="hover:text-cyan-100">الرئيسية</Link>
            <span>/</span>
            <Link href={`/${locale}/cases`} className="hover:text-cyan-100">القضايا</Link>
            <span>/</span>
            <span className="text-slate-300">{text(caseItem.id || caseId)}</span>
          </div>
          <h1 className="text-xl font-black text-slate-50">{text(caseItem.title_ar, "قضية تحقيق")}</h1>
          <div className="mt-2 flex flex-wrap gap-2">
            <Pill className={severityTone(caseItem.risk_score)}>{n(caseItem.risk_score)} خطر</Pill>
            <Pill className={statusTone(caseItem.status)}>{statusLabel(caseItem.status)}</Pill>
            <Pill className={isHybrid ? "border-cyan-400/30 bg-cyan-500/15 text-cyan-100" : "border-violet-400/30 bg-violet-500/15 text-violet-100"}>{isHybrid ? "قضية هجينة" : "قضية جهاز"}</Pill>
            <Pill className="border-white/10 bg-white/[0.04] text-slate-200">الأصل: {text(asset)}</Pill>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={load} className="inline-flex items-center gap-2 rounded-xl border border-white/10 px-3 py-2 text-xs font-bold text-slate-200 hover:border-cyan-300/40 hover:text-cyan-100"><RefreshCcw className="h-4 w-4" />تحديث</button>
          <Link href={`/${locale}/search?q=${encodeURIComponent(text(asset, ""))}`} className="inline-flex items-center gap-2 rounded-xl border border-white/10 px-3 py-2 text-xs font-bold text-slate-200 hover:border-cyan-300/40 hover:text-cyan-100"><Search className="h-4 w-4" />بحث الأصل</Link>
          <Link href={`/${locale}/endpoints/${encodeURIComponent(text(asset, ""))}`} className="inline-flex items-center gap-2 rounded-xl border border-white/10 px-3 py-2 text-xs font-bold text-slate-200 hover:border-cyan-300/40 hover:text-cyan-100"><Eye className="h-4 w-4" />فتح الأصل</Link>
        </div>
      </div>

      <div className="grid gap-3 md:grid-cols-4">
        <InfoBox label="أدلة الجهاز" value={metrics.host_evidence} />
        <InfoBox label="أدلة الشبكة" value={metrics.network_evidence} />
        <InfoBox label="روابط هجينة" value={metrics.hybrid_links} />
        <InfoBox label="جاهزية التحقيق" value={`${n(data.readiness?.score)}%`} />
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
        <main className="space-y-3">
          <div className="overflow-x-auto rounded-2xl border border-white/10 bg-[#08111f]/90 p-2">
            <div className="flex min-w-max gap-2">
              {tabs.map((item) => (
                <button key={item.id} type="button" onClick={() => setTab(item.id)} className={`inline-flex items-center gap-2 rounded-xl px-3 py-2 text-xs font-black transition ${tab === item.id ? "bg-cyan-500/15 text-cyan-100 ring-1 ring-cyan-400/25" : "text-slate-400 hover:bg-white/[0.04] hover:text-slate-100"}`}>
                  {item.icon}{item.label}
                </button>
              ))}
            </div>
          </div>

          {tab === "story" ? (
            <Panel title={data.story?.title_ar || "قصة التحقيق"}>
              <div className="space-y-2">
                {(data.story?.summary_ar || [caseItem.summary_ar || "لا توجد قصة تحقيق بعد."]).map((line, index) => <div key={index} className="rounded-xl border border-white/10 bg-white/[0.03] p-3 text-sm leading-7 text-slate-200">{line}</div>)}
              </div>
              <div className="mt-3 rounded-xl border border-cyan-400/20 bg-cyan-500/10 p-3 text-sm font-bold text-cyan-100">{text(data.story?.analyst_question_ar, "ما الخطوة التالية في التحقيق؟")}</div>
            </Panel>
          ) : null}

          {tab === "evidence" ? (
            <Panel title="أدلة القضية" action={<div className="flex gap-2"><Pill className="border-violet-400/25 bg-violet-500/10 text-violet-100">Wazuh {n(metrics.host_evidence)}</Pill><Pill className="border-sky-400/25 bg-sky-500/10 text-sky-100">Suricata {n(metrics.network_evidence)}</Pill></div>}>
              <EvidenceTable locale={locale} rows={evidence} activeId={selectedEvidenceId} onSelect={setSelectedEvidenceId} />
            </Panel>
          ) : null}

          {tab === "timeline" ? <Panel title="المسار الزمني الموحد"><EvidenceTimelineTable locale={locale} rows={timeline} /></Panel> : null}
          {tab === "response" ? <Panel title="استجابة القضية"><ResponseTable locale={locale} decisions={data.decisions || []} actions={data.actions || []} /></Panel> : null}
          {tab === "assets" ? <Panel title="هوية الأصل والشبكة"><IdentityPanel identity={data.identity} /></Panel> : null}
          {tab === "report" ? (
            <Panel title="ملخص تقرير القضية">
              <div className="space-y-3 text-sm leading-7 text-slate-200">
                <div className="rounded-xl border border-white/10 bg-white/[0.03] p-3">القضية: {text(caseItem.title_ar)}</div>
                <div className="rounded-xl border border-white/10 bg-white/[0.03] p-3">الأصل: {text(asset)} · الخطر: {n(caseItem.risk_score)} · الحالة: {statusLabel(caseItem.status)}</div>
                <div className="rounded-xl border border-white/10 bg-white/[0.03] p-3">الأدلة: Wazuh {n(metrics.host_evidence)} / Suricata {n(metrics.network_evidence)} / روابط هجينة {n(metrics.hybrid_links)}</div>
                <HybridLinksTable items={data.hybrid_links || []} />
              </div>
            </Panel>
          ) : null}
        </main>

        <aside className="space-y-3">
          <Panel title="قرار التحقيق">
            <div className="space-y-2">
              <div className={`rounded-xl border p-3 ${isHybrid ? "border-cyan-400/25 bg-cyan-500/10" : "border-violet-400/25 bg-violet-500/10"}`}>
                <div className="flex items-center gap-2 font-black text-slate-100">{isHybrid ? <GitBranch className="h-4 w-4 text-cyan-200" /> : <Shield className="h-4 w-4 text-violet-200" />}{isHybrid ? "تحقيق هجين" : "تحقيق جهاز"}</div>
                <div className="mt-2 text-xs leading-5 text-slate-400">{data.readiness?.label_ar || "جاهزية التحقيق غير محددة."}</div>
              </div>
              {(data.readiness?.missing_ar || []).map((item, index) => <div key={index} className="rounded-xl border border-amber-400/20 bg-amber-500/10 p-3 text-xs text-amber-100"><AlertTriangle className="mb-1 h-4 w-4" />{item}</div>)}
            </div>
          </Panel>

          <Panel title="الخطوة التالية">
            <div className="space-y-2">
              {(data.next_best_actions || []).length ? (data.next_best_actions || []).map((item) => <div key={item.id} className="rounded-xl border border-white/10 bg-white/[0.03] p-3"><div className="font-black text-slate-100">{item.label_ar}</div><div className="mt-1 text-[11px] text-slate-500">أولوية {n(item.priority)}</div></div>) : <Empty text="لا توجد توصيات." />}
            </div>
          </Panel>

          <Panel title="مصادر القضية">
            <div className="grid gap-2">
              {Object.entries(data.source_summary || {}).map(([source, value]) => <div key={source} className="flex items-center justify-between rounded-xl border border-white/10 bg-white/[0.03] p-3 text-xs"><span className="font-black text-slate-100">{sourceLabel(source)}</span><span className="text-slate-400">{n(value.groups)} مجموعات · {n(value.events)} أحداث</span></div>)}
            </div>
          </Panel>
        </aside>
      </div>
    </div>
  );
}

export function CasesWorkbenchList({ locale }: { locale: string }) {
  const [items, setItems] = useState<CasesListItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const res = await fetch("/api/cases-workbench", { cache: "no-store" });
      const payload = await res.json();
      if (!res.ok) throw new Error(payload?.detail || payload?.error || "قيد التحقق تحميل القضايا");
      setItems(Array.isArray(payload?.items) ? payload.items : []);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  if (error) return <div className="rounded-2xl border border-rose-400/20 bg-rose-500/10 p-4 text-rose-100">{error}</div>;

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between rounded-2xl border border-white/10 bg-[#08111f]/90 px-4 py-3">
        <div>
          <h1 className="text-xl font-black text-slate-50">مركز القضايا</h1>
          <div className="mt-1 text-xs text-slate-500">قائمة تحقيقات مركزة، مع تمييز القضايا الهجينة والجاهزية.</div>
        </div>
        <button type="button" onClick={load} className="inline-flex items-center gap-2 rounded-xl border border-white/10 px-3 py-2 text-xs font-bold text-slate-200 hover:border-cyan-300/40 hover:text-cyan-100"><RefreshCcw className="h-4 w-4" />تحديث</button>
      </div>

      <div className="overflow-hidden rounded-2xl border border-white/10 bg-[#08111f]/90">
        <table className="w-full text-right text-xs">
          <thead className="bg-white/[0.04] text-slate-400"><tr><th className="px-3 py-2">القضية</th><th className="px-3 py-2">الأصل</th><th className="px-3 py-2">النوع</th><th className="px-3 py-2">الخطر</th><th className="px-3 py-2">الجاهزية</th><th className="px-3 py-2">الأدلة</th><th className="px-3 py-2">آخر تحديث</th></tr></thead>
          <tbody>{items.map((item) => <tr key={item.id} className="border-t border-white/10 hover:bg-white/[0.025]"><td className="px-3 py-2"><Link href={`/${locale}/cases/${encodeURIComponent(text(item.id, ""))}`} className="font-black text-cyan-100 hover:underline">{text(item.title_ar)}</Link><div className="mt-1 text-[11px] text-slate-500">{text(item.id)}</div></td><td className="px-3 py-2 font-bold text-slate-100">{text(item.asset)}</td><td className="px-3 py-2"><Pill className={item.is_hybrid ? "border-cyan-400/25 bg-cyan-500/10 text-cyan-100" : "border-violet-400/25 bg-violet-500/10 text-violet-100"}>{item.is_hybrid ? "هجين" : "جهاز"}</Pill></td><td className="px-3 py-2"><Pill className={severityTone(item.risk_score)}>{n(item.risk_score)}</Pill></td><td className="px-3 py-2">{n(item.readiness_score)}%</td><td className="px-3 py-2 text-slate-400">جهاز {n(item.host_groups)} · شبكة {n(item.network_groups)}</td><td className="px-3 py-2 text-slate-500">{formatDate(locale, item.updated_at)}</td></tr>)}</tbody>
        </table>
        {!items.length ? <div className="p-4"><Empty text="لا توجد قضايا." /></div> : null}
      </div>
    </div>
  );
}
