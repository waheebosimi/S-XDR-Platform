"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  FileText,
  HeartPulse,
  Network,
  Radar,
  ShieldAlert,
  Zap,
} from "lucide-react";
import { SilentLivePulse } from "@/components/realtime/SilentLivePulse";
import { formatDate } from "@/lib/ux/format";

type WorkbenchAlert = {
  id?: string;
  title?: string;
  target?: string;
  source?: string;
  sources?: string[];
  source_label?: string;
  severity?: number;
  count?: number;
  first_seen?: string | null;
  last_seen?: string | null;
  classification?: "host" | "network" | "hybrid" | string;
  why_ar?: string;
  recommendation_ar?: string;
  operational_priority?: number;
  relationship_summary?: string;
  case_id?: string | null;
  hybrid_context?: {
    wazuh_events?: number;
    suricata_events?: number;
    sources?: string[];
  };
};

type AlertsPayload = {
  generated_at?: string;
  summary?: {
    events?: number;
    groups?: number;
    critical_or_high?: number;
    wazuh_events?: number;
    suricata_events?: number;
    suricata_security_alerts?: number;
    suricata_background_events?: number;
    host_groups?: number;
    network_groups?: number;
    hybrid_groups?: number;
  };
  top_targets?: { target: string; events: number }[];
  identity?: {
    known_agents?: number;
    known_ip_mappings?: number;
  };
  items?: WorkbenchAlert[];
};

type HealthPayload = {
  status?: string;
  generated_at?: string;
  connectors?: {
    wazuh?: { ok?: boolean; cached_events?: number; event_types?: Record<string, number> };
    suricata?: { ok?: boolean; cached_events?: number; security_alerts?: number; background_events?: number; event_types?: Record<string, number> };
  };
  response?: { recent_actions?: number; watchlist_agents?: number; watchlist_ips?: number };
  intelligence?: { cases?: number; recommendations?: number; patterns?: number };
  asset_identity?: { known_agents?: number; known_ip_mappings?: number; top_assets?: { asset: string; events: number }[] };
  data_quality?: { severity_normalized?: boolean; quality_notes?: string[] };
};

type Decision = {
  id?: string;
  action?: string;
  target_value?: string;
  case_id?: string | null;
  risk?: string;
  reason?: string;
  status?: string;
  safety_label_ar?: string;
  actor?: string;
  executed_by?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
};

type WatchEntry = {
  id?: string;
  target_type?: string;
  target_value?: string;
  reason?: string;
  source?: string;
  actor?: string;
  status?: string;
  created_at?: string | null;
  expires_at?: string | null;
  case_id?: string | null;
  legacy?: boolean;
};

type ReportPayload = {
  generated_at?: string;
  executive_summary?: string[];
  metrics?: {
    events?: number;
    critical_events?: number;
    cases?: number;
    open_cases?: number;
    actions?: number;
    failed_actions?: number;
    wazuh_events?: number;
    suricata_events?: number;
    suricata_security_alerts?: number;
    suricata_background_events?: number;
  };
  top_assets?: { asset: string; events: number }[];
  top_events?: { title?: string; asset?: string; source?: string; event_type?: string; severity?: number; count?: number; first_seen?: string | null; last_seen?: string | null }[];
};

type HomeData = {
  alerts: AlertsPayload;
  health: HealthPayload;
  decisions: Decision[];
  watchlist: WatchEntry[];
  report: ReportPayload;
};

function n(value: unknown, fallback = 0) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function text(value: unknown, fallback = "-") {
  return typeof value === "string" && value.trim() ? value : fallback;
}

function actionLabel(value?: string) {
  const key = String(value || "").toLowerCase();
  if (key.includes("watch")) return "إضافة للمراقبة";
  if (key.includes("isolate")) return "عزل أصل";
  if (key.includes("block")) return "حظر IP";
  if (key.includes("kill")) return "إيقاف عملية";
  return value || "قرار استجابة";
}

function statusLabel(value?: string) {
  const key = String(value || "").toLowerCase();
  if (key === "جاهز للتنفيذ") return "معلق";
  if (key === "approved") return "معتمد";
  if (key === "تم التنفيذ") return "منفذ";
  if (key === "rejected") return "مرفوض";
  if (key === "failed") return "قيد التحقق";
  return value || "-";
}

function classLabel(value?: string) {
  if (value === "hybrid") return "هجين";
  if (value === "network") return "شبكة";
  return "جهاز";
}

function classTone(value?: string) {
  if (value === "hybrid") return "border-fuchsia-400/25 bg-fuchsia-500/10 text-fuchsia-100";
  if (value === "network") return "border-sky-400/25 bg-sky-500/10 text-sky-100";
  return "border-emerald-400/20 bg-emerald-500/10 text-emerald-100";
}

function severityTone(value?: number) {
  const sev = n(value);
  if (sev >= 8) return "border-red-400/25 bg-red-500/10 text-red-100";
  if (sev >= 6) return "border-amber-400/25 bg-amber-500/10 text-amber-100";
  return "border-cyan-400/20 bg-cyan-500/10 text-cyan-100";
}

async function safeJson<T>(path: string, fallback: T): Promise<T> {
  try {
    const res = await fetch(path, { cache: "no-store" });
    if (!res.ok) return fallback;
    return (await res.json()) as T;
  } catch {
    return fallback;
  }
}

function Pill({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <span className={`inline-flex rounded-full border px-2 py-1 text-[10px] font-bold ${className || "border-white/10 bg-white/[0.04] text-slate-300"}`}>{children}</span>;
}

function Stat({ label, value, tone, icon }: { label: string; value: string | number; tone: string; icon: React.ReactNode }) {
  return (
    <div className={`rounded-3xl border p-4 ${tone}`}>
      <div className="flex items-center justify-between gap-3">
        <div className="text-2xl font-black">{value}</div>
        <div className="opacity-75">{icon}</div>
      </div>
      <div className="mt-2 text-[11px] font-bold opacity-75">{label}</div>
    </div>
  );
}

function Panel({ title, icon, href, children }: { title: string; icon: React.ReactNode; href?: string; children: React.ReactNode }) {
  return (
    <section className="rounded-3xl border border-white/8 bg-[#080d1a]/90">
      <div className="flex items-center justify-between border-b border-white/8 px-4 py-3">
        <div className="flex items-center gap-2 font-black text-white">
          {icon}
          {title}
        </div>
        {href ? <Link href={href} className="text-[11px] font-bold text-cyan-200 hover:text-cyan-100">فتح</Link> : null}
      </div>
      <div className="space-y-2 p-3">{children}</div>
    </section>
  );
}

export default function HomeCommandCenter({ locale }: { locale: string }) {
  const [data, setData] = useState<HomeData>({
    alerts: {},
    health: {},
    decisions: [],
    watchlist: [],
    report: {},
  });

  const load = useCallback(async () => {
    const [alerts, health, decisionsJson, watchlistJson, report] = await Promise.all([
      safeJson<AlertsPayload>("/api/alerts/workbench?sample_limit=5", {}),
      safeJson<HealthPayload>("/api/system/health", {}),
      safeJson<{ items?: Decision[] }>("/api/response/decisions", {}),
      safeJson<{ items?: WatchEntry[] }>("/api/watchlist", {}),
      safeJson<ReportPayload>("/api/reports/summary", {}),
    ]);

    setData({
      alerts,
      health,
      decisions: decisionsJson.items || [],
      watchlist: watchlistJson.items || [],
      report,
    });
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const summary = data.alerts.summary || {};
  const metrics = data.report.metrics || {};

  const priorityAlerts = useMemo(() => [...(data.alerts.items || [])].slice(0, 6), [data.alerts.items]);
  const hybridAlerts = priorityAlerts.filter((item) => item.classification === "hybrid");
  const pendingDecisions = data.decisions.filter((item) => item.status === "جاهز للتنفيذ");
  const executedDecisions = data.decisions.filter((item) => item.status === "تم التنفيذ");
  const liveWatch = data.watchlist.filter((item) => item.status !== "expired");

  return (
    <div className="space-y-4 text-sm" dir="rtl">
      <SilentLivePulse onPulse={load} intervalMs={10000} throttleMs={1200} />

      <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <Stat label="أولوية عالية" value={n(summary.critical_or_high)} tone="border-red-400/20 bg-red-500/10 text-red-100" icon={<ShieldAlert className="h-5 w-5" />} />
        <Stat label="مجموعات هجينة" value={n(summary.hybrid_groups)} tone="border-fuchsia-400/20 bg-fuchsia-500/10 text-fuchsia-100" icon={<Radar className="h-5 w-5" />} />
        <Stat label="Suricata Alerts" value={n(summary.suricata_security_alerts || metrics.suricata_security_alerts)} tone="border-sky-400/20 bg-sky-500/10 text-sky-100" icon={<Network className="h-5 w-5" />} />
        <Stat label="Watchlist" value={liveWatch.length} tone="border-amber-400/20 bg-amber-500/10 text-amber-100" icon={<Cpu className="h-5 w-5" />} />
        <Stat label="قرارات" value={`${pendingDecisions.length}/${executedDecisions.length}`} tone="border-emerald-400/20 bg-emerald-500/10 text-emerald-100" icon={<Zap className="h-5 w-5" />} />
      </section>

      <section className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_410px]">
        <main className="space-y-4">
          <Panel title="أولوية الآن" icon={<AlertTriangle className="h-4 w-4 text-red-200" />} href={`/${locale}/alerts`}>
            {priorityAlerts.length ? (
              priorityAlerts.map((item) => <PriorityAlert key={item.id || item.title} item={item} locale={locale} />)
            ) : (
              <Empty text="لا توجد أولويات ظاهرة الآن." />
            )}
          </Panel>

          <section className="grid gap-4 xl:grid-cols-2">
            <Panel title="قرارات الاستجابة" icon={<Zap className="h-4 w-4 text-amber-200" />} href={`/${locale}/response`}>
              {data.decisions.length ? (
                data.decisions.slice(0, 5).map((decision) => <DecisionCard key={decision.id} decision={decision} locale={locale} />)
              ) : (
                <Empty text="لا توجد قرارات استجابة." />
              )}
            </Panel>

            <Panel title="قائمة المراقبة" icon={<Activity className="h-4 w-4 text-cyan-200" />} href={`/${locale}/fleet`}>
              {liveWatch.length ? (
                liveWatch.slice(0, 5).map((item) => <WatchCard key={item.id} item={item} locale={locale} />)
              ) : (
                <Empty text="لا توجد أصول تحت المراقبة." />
              )}
            </Panel>
          </section>
        </main>

        <aside className="space-y-4">
          <Panel title="صحة المصادر" icon={<HeartPulse className="h-4 w-4 text-emerald-200" />}>
            <ConnectorRow label="Wazuh" ok={Boolean(data.health.connectors?.wazuh?.ok)} count={n(data.health.connectors?.wazuh?.cached_events)} />
            <ConnectorRow label="Suricata" ok={Boolean(data.health.connectors?.suricata?.ok)} count={n(data.health.connectors?.suricata?.cached_events)} />
            <div className="rounded-2xl border border-white/8 bg-white/[0.025] p-3 text-xs leading-6 text-slate-400">
              Alerts: {n(data.health.connectors?.suricata?.security_alerts)} · Background: {n(data.health.connectors?.suricata?.background_events)}
            </div>
          </Panel>

          <Panel title="ملخص التقرير" icon={<FileText className="h-4 w-4 text-cyan-200" />} href={`/${locale}/reports`}>
            {(data.report.executive_summary || []).slice(0, 3).map((line, index) => (
              <div key={`${line}-${index}`} className="rounded-2xl border border-white/8 bg-white/[0.025] p-3 text-xs leading-6 text-slate-300">
                {line}
              </div>
            ))}
            {!data.report.executive_summary?.length ? <Empty text="لا يوجد ملخص تقرير." /> : null}
          </Panel>

          <Panel title="أعلى الأصول" icon={<Cpu className="h-4 w-4 text-fuchsia-200" />} href={`/${locale}/fleet`}>
            {(data.report.top_assets || data.health.asset_identity?.top_assets || []).slice(0, 6).map((asset) => (
              <Link key={asset.asset} href={`/${locale}/reports?type=asset&value=${encodeURIComponent(asset.asset)}`} className="flex items-center justify-between rounded-2xl border border-white/8 bg-white/[0.025] px-3 py-2 text-xs hover:bg-white/[0.05]">
                <span className="truncate font-bold text-white">{asset.asset}</span>
                <span className="text-slate-500">{asset.events}</span>
              </Link>
            ))}
          </Panel>
        </aside>
      </section>
    </div>
  );
}

function PriorityAlert({ item, locale }: { item: WorkbenchAlert; locale: string }) {
  return (
    <Link href={`/${locale}/alerts`} className="block rounded-2xl border border-white/8 bg-white/[0.025] p-3 transition hover:border-cyan-400/20 hover:bg-cyan-500/[0.05]">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="truncate font-black text-white">{text(item.title, "تنبيه أمني")}</div>
          <div className="mt-1 truncate text-[11px] text-slate-500">{text(item.target)} · {formatDate(locale, item.last_seen)}</div>
        </div>
        <div className="flex shrink-0 flex-wrap gap-1">
          <Pill className={classTone(item.classification)}>{classLabel(item.classification)}</Pill>
          <Pill className={severityTone(item.severity)}>شدة {n(item.severity)}</Pill>
        </div>
      </div>
      <div className="mt-2 text-[11px] leading-5 text-slate-400">{item.relationship_summary || item.why_ar || "تنبيه يحتاج مراجعة."}</div>
      <div className="mt-2 flex flex-wrap gap-2 text-[10px] text-slate-600">
        <span>Wazuh {n(item.hybrid_context?.wazuh_events)}</span>
        <span>Suricata {n(item.hybrid_context?.suricata_events)}</span>
        <span>Events {n(item.count)}</span>
      </div>
    </Link>
  );
}

function DecisionCard({ decision, locale }: { decision: Decision; locale: string }) {
  return (
    <div className="rounded-2xl border border-white/8 bg-white/[0.025] p-3">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="truncate font-black text-white">{actionLabel(decision.action)}</div>
          <div className="mt-1 truncate text-[11px] text-slate-500">{text(decision.target_value)} · {text(decision.executed_by || decision.actor, "system")}</div>
        </div>
        <Pill className={decision.status === "تم التنفيذ" ? "border-emerald-400/20 bg-emerald-500/10 text-emerald-100" : "border-amber-400/20 bg-amber-500/10 text-amber-100"}>{statusLabel(decision.status)}</Pill>
      </div>
      <div className="mt-2 line-clamp-2 text-[11px] leading-5 text-slate-400">{text(decision.reason, "بدون سبب")}</div>
      <div className="mt-2 text-[10px] text-slate-600">{formatDate(locale, decision.updated_at || decision.created_at)}</div>
    </div>
  );
}

function WatchCard({ item, locale }: { item: WatchEntry; locale: string }) {
  return (
    <Link href={`/${locale}/reports?type=asset&value=${encodeURIComponent(item.target_value || "")}`} className="block rounded-2xl border border-white/8 bg-white/[0.025] p-3 transition hover:bg-white/[0.05]">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="truncate font-black text-white">{text(item.target_value, "أصل")}</div>
          <div className="mt-1 text-[11px] text-slate-500">{item.legacy ? "Legacy" : text(item.actor, "system")}</div>
        </div>
        <Pill className={item.legacy ? "border-slate-400/20 bg-slate-500/10 text-slate-300" : "border-cyan-400/20 bg-cyan-500/10 text-cyan-100"}>{item.legacy ? "قديم" : "نشط"}</Pill>
      </div>
      <div className="mt-2 line-clamp-2 text-[11px] leading-5 text-slate-400">{text(item.reason, "بدون سبب")}</div>
      <div className="mt-2 text-[10px] text-slate-600">ينتهي: {item.expires_at ? formatDate(locale, item.expires_at) : "غير محدد"}</div>
    </Link>
  );
}

function ConnectorRow({ label, ok, count }: { label: string; ok: boolean; count: number }) {
  return (
    <div className="flex items-center justify-between rounded-2xl border border-white/8 bg-white/[0.025] px-3 py-2 text-xs">
      <div className="flex items-center gap-2">
        <CheckCircle2 className={`h-4 w-4 ${ok ? "text-emerald-300" : "text-red-300"}`} />
        <span className="font-bold text-white">{label}</span>
      </div>
      <span className="text-slate-500">{count}</span>
    </div>
  );
}

function Empty({ text }: { text: string }) {
  return <div className="rounded-2xl border border-white/8 bg-white/[0.025] p-4 text-center text-xs text-slate-500">{text}</div>;
}
