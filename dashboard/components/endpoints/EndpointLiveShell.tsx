"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, AlertTriangle, BrainCircuit, Cpu, HardDrive, ListChecks, Network, Package, Radio, Shield } from "lucide-react";
import { SilentLivePulse } from "@/components/realtime/SilentLivePulse";
import { formatDate, truncate } from "@/lib/ux/format";
import { severityLabel } from "@/lib/ux/status";
import { normalizeTruth, truthLabel } from "@/lib/ux/response";

type AssetPayload = {
  serverNowIso?: string;
  profile?: Record<string, unknown> | null;
  runtime?: Record<string, unknown>;
  cases?: Record<string, unknown>[];
  recommendations?: Record<string, unknown>[];
  pending?: Record<string, unknown>[];
  "جاهز للتنفيذ"?: Record<string, unknown>[];
  actions?: Record<string, unknown>[];
  alerts?: Record<string, unknown>[];
  summaryAlerts?: Record<string, unknown>[];
};

function arr(value: unknown): Record<string, unknown>[] {
  return Array.isArray(value) ? value as Record<string, unknown>[] : [];
}

function obj(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" ? value as Record<string, unknown> : {};
}

function text(value: unknown, fallback = "-") {
  const v = String(value ?? "").trim();
  return v || fallback;
}

function num(value: unknown) {
  return Number(value || 0);
}

function actionAr(value: unknown) {
  const key = String(value || "").toLowerCase();
  const map: Record<string, string> = {
    apply_recommendation: "تنفيذ توصية",
    queue_execute: "تنفيذ من الطابور",
    "عزل الأصل": "عزل الجهاز",
    "unعزل الأصل": "فك العزل",
    "إضافة للمراقبة_agent": "إضافة للمراقبة",
    "إزالة من المراقبة_agent": "إزالة من المراقبة",
    kill_process: "إيقاف عملية",
    stop_service: "إيقاف خدمة",
  };
  return map[key] || text(value, "إجراء");
}

function hostAlertTitle(item: Record<string, unknown>) {
  return text(item.title_ar || item.rule || item.alert || item.description, "إشارة أمنية");
}

function sourceLabel(value: unknown) {
  const v = String(value || "").toLowerCase();
  if (v.includes("suricata")) return "Suricata";
  if (v.includes("wazuh")) return "Wazuh";
  return text(value, "S-XDR");
}

function Pill({ children, tone = "" }: { children: string | number; tone?: string }) {
  return <span className={`inline-flex rounded-full border px-2 py-1 text-[10px] font-bold ${tone || "border-white/10 bg-white/[0.04] text-slate-300"}`}>{children}</span>;
}

function healthFrom(data: AssetPayload) {
  const cases = arr(data.cases).length;
  const pending = arr(data.pending || data["جاهز للتنفيذ"]).length;
  const maxSeverity = arr(data.summaryAlerts).reduce((m, x) => Math.max(m, num(x.severity || x.level)), 0);
  const score = Math.max(5, Math.min(100, 100 - Math.min(50, maxSeverity * 6) - cases * 8 - pending * 10));
  return { score, maxSeverity };
}

function scoreTone(score: number) {
  if (score < 40) return "border-red-400/25 bg-red-500/10 text-red-100";
  if (score < 65) return "border-amber-400/25 bg-amber-500/10 text-amber-100";
  return "border-emerald-400/20 bg-emerald-500/10 text-emerald-100";
}

export function EndpointLiveShell({ locale, agent }: { locale: string; agent: string }) {
  const [data, setData] = useState<AssetPayload | null>(null);
  const [tab, setTab] = useState<"story" | "signals" | "runtime" | "actions">("story");

  const fetchAll = useCallback(async () => {
    const res = await fetch(`/api/overview/assets/${encodeURIComponent(agent)}`, { cache: "no-store" });
    const json = await res.json();
    setData(json);
  }, [agent]);

  useEffect(() => { fetchAll(); }, [fetchAll]);

  const prepared = useMemo(() => {
    const payload = data || {};
    const profile = obj(payload.profile);
    const inventory = obj(profile.inventory);
    const agentInfo = obj(profile.agent || inventory.agent);
    const runtime = obj(payload.runtime);
    const processes = arr(runtime.processes).slice(0, 8);
    const ports = arr(runtime.ports).slice(0, 8);
    const packages = arr(obj(inventory).packages).slice(0, 8);
    const alerts = arr(payload.alerts).slice(0, 12);
    const summaryAlerts = arr(payload.summaryAlerts).slice(0, 5);
    const cases = arr(payload.cases);
    const recs = arr(payload.recommendations);
    const pending = arr(payload.pending || payload["جاهز للتنفيذ"]);
    const actions = arr(payload.actions).slice(0, 10);
    const { score, maxSeverity } = healthFrom(payload);
    const os = obj(inventory.os || agentInfo.os || profile.os);
    const hardware = obj(inventory.hardware || profile.hardware);
    return { agentInfo, runtime, processes, ports, packages, alerts, summaryAlerts, cases, recs, pending, actions, score, maxSeverity, os, hardware };
  }, [data]);

  if (!data) {
    return <div className="rounded-3xl border border-white/8 bg-white/[0.03] p-6 text-sm text-slate-400">جارِ تحميل ملف الأصل...</div>;
  }

  const story = [
    prepared.summaryAlerts.length ? `تم رصد ${prepared.summaryAlerts.length} إشارات أمنية حديثة على الأصل.` : "لا توجد إشارات حديثة عالية الوضوح.",
    prepared.cases.length ? `الأصل مرتبط بـ ${prepared.cases.length} قضية مفتوحة أو حديثة.` : "لا توجد قضية مباشرة مرتبطة حاليًا.",
    prepared.pending.length ? `يوجد ${prepared.pending.length} قرار ينتظر اعتماد المحلل.` : "لا توجد قرارات معلقة على الأصل.",
    prepared.recs.length ? `المحرك يقترح ${prepared.recs.length} إجراء/توصية مرتبطة.` : "لا توجد توصية نشطة حاليًا.",
  ];

  return (
    <div className="space-y-4 text-sm" dir="rtl">
      <SilentLivePulse onPulse={fetchAll} intervalMs={8000} throttleMs={1200} />

      <section className="rounded-3xl border border-white/8 bg-[#080d1a]/85 p-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="text-[11px] font-bold text-cyan-200/70">ملف أصل حي</div>
            <h1 className="mt-1 truncate text-2xl font-black text-white">{agent}</h1>
            <div className="mt-1 flex flex-wrap gap-1"><Pill>{text(prepared.agentInfo.status, "غير معروف")}</Pill><Pill>{sourceLabel("Wazuh")}</Pill><Pill>{formatDate(locale, text(prepared.agentInfo.last_seen || prepared.agentInfo.last_keepalive || data.serverNowIso))}</Pill></div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Link href={`/${locale}/alerts?agent=${encodeURIComponent(agent)}&view=history`} className="rounded-2xl border border-white/10 bg-white/[0.04] px-3 py-2 text-xs font-bold text-slate-200 hover:bg-white/[0.07]">تنبيهات الأصل</Link>
            <Link href={`/${locale}/response?q=${encodeURIComponent(agent)}`} className="rounded-2xl border border-cyan-400/20 bg-cyan-500/10 px-3 py-2 text-xs font-bold text-cyan-100 hover:bg-cyan-500/15">قرارات الاستجابة</Link>
            {prepared.cases[0]?.id ? <Link href={`/${locale}/cases/${encodeURIComponent(String(prepared.cases[0].id))}`} className="rounded-2xl border border-amber-400/20 bg-amber-500/10 px-3 py-2 text-xs font-bold text-amber-100 hover:bg-amber-500/15">فتح القضية</Link> : null}
          </div>
        </div>

        <div className="mt-4 grid gap-2 sm:grid-cols-2 xl:grid-cols-5">
          <div className={`rounded-2xl border p-3 ${scoreTone(prepared.score)}`}><div className="text-[10px] opacity-70">صحة الأصل</div><div className="mt-1 text-xl font-black">{prepared.score}%</div></div>
          <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-3"><div className="text-[10px] text-slate-500">القضايا</div><div className="mt-1 text-xl font-black text-white">{prepared.cases.length}</div></div>
          <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-3"><div className="text-[10px] text-slate-500">القرارات</div><div className="mt-1 text-xl font-black text-white">{prepared.pending.length}</div></div>
          <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-3"><div className="text-[10px] text-slate-500">أعلى شدة</div><div className="mt-1 text-sm font-black text-white">{severityLabel(locale, prepared.maxSeverity)}</div></div>
          <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-3"><div className="text-[10px] text-slate-500">آخر تحديث</div><div className="mt-1 text-xs font-bold text-white">{formatDate(locale, data.serverNowIso)}</div></div>
        </div>
      </section>

      <nav className="flex flex-wrap gap-2">
        {[
          ["story", "القصة"], ["signals", "الإشارات"], ["runtime", "الحالة الحية"], ["actions", "الإجراءات"]
        ].map(([key, title]) => (
          <button key={key} onClick={() => setTab(key as typeof tab)} className={`rounded-2xl border px-4 py-2 text-xs font-black ${tab === key ? "border-cyan-400/35 bg-cyan-500/15 text-cyan-100" : "border-white/8 bg-white/[0.03] text-slate-400 hover:text-white"}`}>{title}</button>
        ))}
      </nav>

      {tab === "story" ? (
        <section className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
          <div className="rounded-3xl border border-white/8 bg-[#080d1a]/85 p-4">
            <div className="mb-3 flex items-center gap-2 text-white"><BrainCircuit className="h-4 w-4 text-cyan-300" /><span className="font-black">قصة الأصل</span></div>
            <div className="space-y-3">
              {story.map((item, idx) => <div key={idx} className="flex gap-3 rounded-2xl border border-white/8 bg-white/[0.03] p-3"><span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-cyan-400/20 bg-cyan-500/10 text-[11px] font-black text-cyan-100">{idx + 1}</span><div className="text-xs leading-6 text-slate-300">{item}</div></div>)}
            </div>
          </div>
          <div className="rounded-3xl border border-white/8 bg-[#080d1a]/85 p-4">
            <div className="font-black text-white">بروفايل مختصر</div>
            <div className="mt-3 space-y-2 text-xs">
              <div className="flex justify-between gap-3 rounded-xl bg-white/[0.03] p-2"><span className="text-slate-500">النظام</span><span className="text-white">{text(prepared.os.name || prepared.os.os_name || prepared.agentInfo.os_name)}</span></div>
              <div className="flex justify-between gap-3 rounded-xl bg-white/[0.03] p-2"><span className="text-slate-500">المعمارية</span><span className="text-white">{text(prepared.os.arch || prepared.agentInfo.os_arch)}</span></div>
              <div className="flex justify-between gap-3 rounded-xl bg-white/[0.03] p-2"><span className="text-slate-500">المعالج</span><span className="text-white">{text(prepared.hardware.cpu_name || prepared.hardware.cpu)}</span></div>
            </div>
          </div>
        </section>
      ) : null}

      {tab === "signals" ? (
        <section className="rounded-3xl border border-white/8 bg-[#080d1a]/85 p-4">
          <div className="mb-3 flex items-center gap-2 text-white"><AlertTriangle className="h-4 w-4 text-amber-300" /><span className="font-black">الإشارات الأمنية</span></div>
          <div className="space-y-2">
            {prepared.alerts.length ? prepared.alerts.map((item, idx) => <div key={idx} className="rounded-2xl border border-white/8 bg-white/[0.03] p-3"><div className="flex flex-wrap items-start justify-between gap-3"><div><div className="font-black text-white">{hostAlertTitle(item)}</div><div className="mt-1 text-xs text-slate-500">{sourceLabel(item.source || item.source_type)} · {formatDate(locale, text(item.event_timestamp || item.timestamp))}</div></div><Pill tone="border-amber-400/20 bg-amber-500/10 text-amber-100">{severityLabel(locale, num(item.severity))}</Pill></div><div className="mt-2 text-xs leading-6 text-slate-400">{truncate(text(item.rule || item.description), 180)}</div></div>) : <div className="p-8 text-center text-sm text-slate-500">لا توجد إشارات لهذا الأصل.</div>}
          </div>
        </section>
      ) : null}

      {tab === "runtime" ? (
        <section className="grid gap-4 xl:grid-cols-3">
          <RuntimeList title="العمليات" icon={<Cpu className="h-4 w-4" />} rows={prepared.processes} primary="name" secondary="pid" empty="لا توجد عمليات حية." />
          <RuntimeList title="المنافذ" icon={<Network className="h-4 w-4" />} rows={prepared.ports} primary="local_address" secondary="process" empty="لا توجد منافذ حية." />
          <RuntimeList title="البرامج" icon={<Package className="h-4 w-4" />} rows={prepared.packages} primary="name" secondary="version" empty="لا توجد حزم معروضة." />
        </section>
      ) : null}

      {tab === "actions" ? (
        <section className="rounded-3xl border border-white/8 bg-[#080d1a]/85 p-4">
          <div className="mb-3 flex items-center gap-2 text-white"><ListChecks className="h-4 w-4 text-cyan-300" /><span className="font-black">إجراءات مرتبطة</span></div>
          <div className="space-y-2">
            {prepared.actions.length ? prepared.actions.map((item, idx) => <div key={String(item.id || idx)} className="rounded-2xl border border-white/8 bg-white/[0.03] p-3"><div className="flex flex-wrap items-start justify-between gap-3"><div><div className="font-black text-white">{actionAr(item.action || item.type)}</div><div className="mt-1 text-xs text-slate-500">{text(item.actor, "system")} · {formatDate(locale, text(item.created_at || item.timestamp))}</div></div><Pill tone="border-emerald-400/20 bg-emerald-500/10 text-emerald-100">{truthLabel(locale, normalizeTruth(String(item.truth || item.status || item.result || "success")))}</Pill></div><div className="mt-2 text-xs leading-6 text-slate-400">{truncate(text(item.reason || item.description), 180)}</div></div>) : <div className="p-8 text-center text-sm text-slate-500">لا توجد إجراءات مرتبطة.</div>}
          </div>
        </section>
      ) : null}
    </div>
  );
}

function RuntimeList({ title, icon, rows, primary, secondary, empty }: { title: string; icon: React.ReactNode; rows: Record<string, unknown>[]; primary: string; secondary: string; empty: string }) {
  return <div className="rounded-3xl border border-white/8 bg-[#080d1a]/85 p-4"><div className="mb-3 flex items-center gap-2 text-white">{icon}<span className="font-black">{title}</span></div><div className="space-y-2">{rows.length ? rows.map((item, idx) => <div key={idx} className="rounded-2xl border border-white/8 bg-white/[0.03] p-3"><div className="truncate font-bold text-white">{text(item[primary])}</div><div className="mt-1 truncate text-xs text-slate-500">{text(item[secondary])}</div></div>) : <div className="p-6 text-center text-sm text-slate-500">{empty}</div>}</div></div>;
}
