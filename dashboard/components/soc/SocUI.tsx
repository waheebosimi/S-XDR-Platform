"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";

export type AnyObj = Record<string, any>;

export function s(v: any, fallback = "—"): string {
  if (v === null || v === undefined || v === "") return fallback;
  if (Array.isArray(v)) return v.length ? v.join(" + ") : fallback;
  return String(v);
}

export function n(v: any): number {
  const x = Number(v);
  return Number.isFinite(x) ? x : 0;
}

export function fmt(v: any, locale = "ar"): string {
  if (!v) return "—";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return s(v);
  return new Intl.DateTimeFormat(locale === "ar" ? "ar" : "en", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(d);
}

export function api(path: string): Promise<any> {
  return fetch(path, { cache: "no-store" }).then(async (r) => {
    const text = await r.text();
    try { return JSON.parse(text); } catch { return { error: text || r.statusText, status: r.status }; }
  });
}

export function classNames(...xs: Array<string | false | null | undefined>) {
  return xs.filter(Boolean).join(" ");
}

export function sourceLabel(v: any) {
  const x = s(v, "").toLowerCase();
  if (x.includes("wazuh")) return "Wazuh";
  if (x.includes("suricata")) return "Suricata";
  return s(v);
}

export function evidenceLabel(v: any) {
  const x = s(v, "").toLowerCase();
  if (x.includes("host_alert")) return "دليل جهاز عالي";
  if (x.includes("host_event")) return "حدث جهاز";
  if (x.includes("security_alert")) return "تنبيه شبكي";
  if (x.includes("network")) return "شبكة";
  if (x.includes("endpoint")) return "أصل/وكيل";
  if (x.includes("case")) return "مرتبط بقضية";
  if (x.includes("hybrid")) return "هجين";
  return s(v);
}

export function actionLabel(v: any) {
  const x = s(v, "").toLowerCase();
  const map: Record<string, string> = {
    "فحص حالة الوكيل": "فحص الوكيل",
    "إضافة للمراقبة": "إضافة للمراقبة",
    "إزالة من المراقبة": "إزالة من المراقبة",
    "جمع الأدلة": "جمع أدلة",
    prepare_case_report: "تجهيز تقرير",
    run_full_scan: "فحص كامل",
    "عزل الأصل": "عزل الأصل",
    release_endpoint: "فك العزل",
    "block_ip": "حظر IP",
    unblock_ip: "فك حظر IP",
    rollback: "تراجع",
  };
  return map[x] || s(v);
}

export function statusLabel(v: any) {
  const x = s(v, "").toLowerCase();
  const map: Record<string, string> = {
    "جاهز للتنفيذ_approval": "يحتاج اعتماد",
    "جاهز": "جاهز",
    approved: "معتمد",
    "تم التنفيذ": "منفذ",
    rejected: "مرفوض",
    failed: "قيد التحقق",
    rolled_back: "تم التراجع",
    in_review: "قيد التحقيق",
    open: "مفتوحة",
  };
  return map[x] || s(v);
}

export function Pill({ children, tone = "slate" }: { children: any; tone?: string }) {
  const tones: Record<string, string> = {
    cyan: "border-cyan-400/30 bg-cyan-400/10 text-cyan-100",
    emerald: "border-emerald-400/30 bg-emerald-400/10 text-emerald-100",
    amber: "border-amber-400/30 bg-amber-400/10 text-amber-100",
    rose: "border-rose-400/30 bg-rose-400/10 text-rose-100",
    violet: "border-violet-400/30 bg-violet-400/10 text-violet-100",
    slate: "border-white/10 bg-white/[0.04] text-slate-200",
  };
  return <span className={classNames("inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-bold", tones[tone] || tones.slate)}>{children}</span>;
}

export function Card({ title, children, action, className = "" }: { title?: string; children: any; action?: any; className?: string }) {
  return <section className={`rounded-2xl border border-white/10 bg-[#080b17]/90 shadow-[0_0_0_1px_rgba(255,255,255,0.02)] ${className}`}>
    {title ? <header className="flex items-center justify-between border-b border-white/10 px-4 py-3"><h2 className="text-sm font-black text-slate-100">{title}</h2>{action}</header> : null}
    <div className="p-4">{children}</div>
  </section>;
}

export function Stat({ label, value, hint, tone = "cyan" }: { label: string; value: any; hint?: string; tone?: string }) {
  return <div className={`rounded-2xl border border-white/10 bg-[#080b17]/90 p-3`}>
    <div className={classNames("text-2xl font-black", tone === "rose" ? "text-rose-100" : tone === "amber" ? "text-amber-100" : "text-cyan-100")}>{value}</div>
    <div className="mt-1 text-[11px] text-slate-400">{label}</div>
    {hint ? <div className="mt-1 truncate text-[10px] text-slate-600">{hint}</div> : null}
  </div>;
}

export function PageHeader({ eyebrow, title, subtitle = "", action }: { eyebrow: string; title: string; subtitle?: string; action?: any }) {
  return <header className="mb-3 rounded-2xl border border-white/10 bg-[#080b17]/90 px-4 py-3">
    <div className="text-[11px] font-bold text-slate-500">{eyebrow}</div>
    <div className="mt-1 flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 className="text-2xl font-black tracking-tight text-slate-50">{title}</h1>
        {subtitle ? <p className="mt-1 text-xs text-slate-500">{subtitle}</p> : null}
      </div>
      {action}
    </div>
  </header>;
}

export function MiniButton({ children, active, onClick }: { children: any; active?: boolean; onClick?: () => void }) {
  return <button onClick={onClick} className={classNames("rounded-xl border px-3 py-2 text-[11px] font-bold transition", active ? "border-cyan-400/40 bg-cyan-400/15 text-cyan-100" : "border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.06]")}>{children}</button>;
}

export function DataInput(props: any) {
  return <input {...props} className={classNames("rounded-xl border border-white/10 bg-black/25 px-3 py-2 text-[11px] text-slate-100 outline-none placeholder:text-slate-600 focus:border-cyan-400/30", props.className)} />;
}

export function DataSelect(props: any) {
  return <select {...props} className={classNames("rounded-xl border border-white/10 bg-[#090f1d] px-3 py-2 text-[11px] text-slate-200 outline-none focus:border-cyan-400/30", props.className)} />;
}

export function ToolbarButton({ children, active, onClick }: { children: any; active?: boolean; onClick?: () => void }) {
  return <button onClick={onClick} className={classNames("rounded-full border px-3 py-1.5 text-[11px] font-bold transition", active ? "border-cyan-400/40 bg-cyan-400/15 text-cyan-100" : "border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.06]")}>{children}</button>;
}

export function LoadingBlock({ label = "جاري تحميل بيانات العمليات..." }) {
  return <main className="p-4"><div className="rounded-2xl border border-white/10 bg-[#080b17]/90 p-6 text-sm text-slate-400">{label}</div></main>;
}

export function EmptyState({ title, text }: { title: string; text: string }) {
  return <div className="rounded-xl border border-dashed border-white/10 p-6 text-center"><div className="font-black text-slate-200">{title}</div><div className="mt-1 text-xs text-slate-500">{text}</div></div>;
}

export function useOpsBundle(query = "") {
  const [data, setData] = useState<any>({ loading: true });
  useEffect(() => {
    let alive = true;
    Promise.all([
      api("/api/operations/overview"),
      api("/api/operations/cases"),
      api("/api/operations/alerts?limit=60&compact=1"),
      api("/api/operations/response"),
      api(`/api/operations/search?q=${encodeURIComponent(query)}`),
    ]).then(([overview, cases, alerts, response, search]) => {
      if (alive) setData({ loading: false, overview, cases, alerts, response, search });
    });
    return () => { alive = false; };
  }, [query]);
  return data;
}

export function buildEvidence(caseItem: AnyObj, alerts: AnyObj[]) {
  const asset = s(caseItem.asset, "").toLowerCase();
  const rows: AnyObj[] = [];
  for (const a of alerts) {
    if (asset && s(a.asset || a.target, "").toLowerCase() !== asset) continue;
    const samples = Array.isArray(a.samples) ? a.samples : [];
    if (!samples.length) {
      rows.push({ time: a.last_seen || a.timestamp, source: a.source, title_ar: a.title_ar, rule: a.original_rule || a.rule, record_class: a.record_class, severity: a.severity, src_ip: a.src_ip, dest_ip: a.dest_ip });
    } else {
      for (const sm of samples.slice(0, 6)) {
        rows.push({ time: sm.timestamp || a.last_seen, source: sm.source || a.source, title_ar: sm.title_ar || a.title_ar, rule: sm.rule || a.original_rule || a.rule, record_class: sm.record_class || a.record_class, severity: a.severity, src_ip: sm.src_ip, dest_ip: sm.dest_ip });
      }
    }
  }
  return rows.sort((a,b)=>new Date(a.time || 0).getTime()-new Date(b.time || 0).getTime()).slice(-40);
}

export function scoreTone(v: any) {
  const x = n(v);
  if (x >= 80) return "rose";
  if (x >= 60) return "amber";
  return "cyan";
}

export function Progress({ value }: { value: any }) {
  const pct = Math.max(0, Math.min(100, n(value)));
  return <div className="h-2 rounded-full bg-white/5"><div className="h-full rounded-full bg-cyan-400/70" style={{ width: `${pct}%` }} /></div>;
}

export function RouteLink({ href, children, tone = "slate" }: { href: string; children: any; tone?: string }) {
  const tones: Record<string,string> = {
    cyan: "border-cyan-400/30 text-cyan-100 hover:bg-cyan-400/10",
    amber: "border-amber-400/30 text-amber-100 hover:bg-amber-400/10",
    rose: "border-rose-400/30 text-rose-100 hover:bg-rose-400/10",
    slate: "border-white/10 text-slate-200 hover:bg-white/[0.05]",
  };
  return <Link prefetch href={href} className={classNames("rounded-xl border px-3 py-2 text-xs font-bold transition", tones[tone] || tones.slate)}>{children}</Link>;
}
