"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronDown,
  Cpu,
  ExternalLink,
  FileText,
  Fingerprint,
  Network,
  Search,
  ShieldCheck,
  ShieldQuestion,
  Zap,
} from "lucide-react";
import { SilentLivePulse } from "@/components/realtime/SilentLivePulse";
import { formatDate } from "@/lib/ux/format";

type IpHistory = { ip?: string; count?: number; first_seen?: string | null; last_seen?: string | null; ip_kind?: string; sources?: string[]; source_override?: boolean };
type IdentityProfile = { agent?: string; agent_id?: string; fingerprint?: string; hostnames?: string[]; known_ips?: string[]; ip_history?: IpHistory[]; last_seen?: string | null; sources?: string[]; confidence?: number; needs_review?: boolean; manual_override?: boolean };
type AssetAlert = { title?: string; source?: string; event_type?: string; severity?: number; count?: number; first_seen?: string | null; last_seen?: string | null; src_ips?: string[]; dst_ips?: string[]; sample?: { time?: string | null; source?: string; title?: string; src_ip?: string; dst_ip?: string }[] };
type CaseItem = { id?: string; title_ar?: string; summary_ar?: string; status?: string; risk_score?: number; risk_level?: string; confidence?: number; sources?: string[]; opened_at?: string | null; updated_at?: string | null };
type ActionItem = { id?: string; action?: string; action_type?: string; target?: string; target_value?: string; actor?: string; status?: string; reason?: string; created_at?: string | null; executed_at?: string | null };
type DecisionItem = { id?: string; action?: string; target_value?: string; status?: string; reason?: string; actor?: string; executed_by?: string | null; created_at?: string | null; updated_at?: string | null; case_id?: string | null; safety_label_ar?: string };
type EvidenceItem = { time?: string | null; title?: string; source?: string; type?: string; severity?: number };
type ReviewItem = { ip?: string; classification?: string; candidate?: string | null; confidence?: number; events?: number; reason_ar?: string; action_hint_ar?: string };
type IdentityMapRow = Record<string, any>;

type AssetWorkbench = {
  generated_at?: string;
  asset?: string;
  identity?: IdentityProfile;
  metrics?: { events?: number; high_or_critical?: number; wazuh_events?: number; suricata_events?: number; cases?: number; actions?: number; decisions?: number };
  source_counts?: Record<string, number>;
  event_type_counts?: Record<string, number>;
  top_alerts?: AssetAlert[];
  cases?: CaseItem[];
  actions?: ActionItem[];
  decisions?: DecisionItem[];
  timeline?: EvidenceItem[];
  next_best_action_ar?: string;
};

type Tab = "alerts" | "timeline" | "cases" | "response" | "identity";
type SortKey = "severity" | "count" | "title" | "source" | "last_seen";
type SortDir = "asc" | "desc";

function n(value: unknown, fallback = 0) { const parsed = Number(value); return Number.isFinite(parsed) ? parsed : fallback; }
function text(value: unknown, fallback = "-") { return typeof value === "string" && value.trim() ? value : fallback; }
function compact(values?: string[]) { const clean = (values || []).filter(Boolean); return clean.length ? clean.slice(0, 3).join("، ") + (clean.length > 3 ? ` +${clean.length - 3}` : "") : "-"; }
function severityTone(value?: number) { const sev = n(value); if (sev >= 8) return "border-red-400/30 bg-red-500/10 text-red-100"; if (sev >= 6) return "border-amber-400/30 bg-amber-500/10 text-amber-100"; if (sev >= 4) return "border-cyan-400/25 bg-cyan-500/10 text-cyan-100"; return "border-slate-400/20 bg-slate-500/10 text-slate-200"; }
function sourceTone(value?: string) { const key = String(value || "").toLowerCase(); if (key.includes("suricata")) return "border-sky-400/25 bg-sky-500/10 text-sky-100"; if (key.includes("wazuh")) return "border-emerald-400/25 bg-emerald-500/10 text-emerald-100"; return "border-white/10 bg-white/[0.04] text-slate-300"; }
function statusLabel(value?: string) { const key = String(value || "").toLowerCase(); if (key === "active") return "نشط"; if (key === "disconnected") return "غير متصل"; if (key === "never_connected") return "لم يتصل"; if (key === "open") return "مفتوحة"; if (key === "in_review") return "قيد المراجعة"; if (key === "closed") return "مغلقة"; if (key === "تم التنفيذ") return "منفذ"; if (key === "approved") return "معتمد"; if (key === "جاهز للتنفيذ") return "معلق"; return value || "-"; }
function sourceLabel(value?: string) { const key = String(value || "").toLowerCase(); if (key === "wazuh_agent_inventory") return "جرد Wazuh"; if (key === "identity_map") return "خريطة الهوية"; if (key === "live_index") return "مؤشر مباشر"; if (key === "historical_index") return "أرشيف العمليات"; if (key === "case_registry") return "القضايا"; if (key === "response_history") return "الاستجابة"; if (key === "wazuh") return "الجهاز"; if (key === "suricata") return "الشبكة"; return value || "-"; }
function actionLabel(value?: string) { const key = String(value || "").toLowerCase(); if (key.includes("watch")) return "مراقبة"; if (key.includes("isolate")) return "عزل"; if (key.includes("block")) return "حظر IP"; if (key.includes("kill")) return "إيقاف عملية"; if (key.includes("add")) return "إضافة للمراقبة"; return value || "إجراء"; }

function Pill({ children, className = "" }: { children: React.ReactNode; className?: string }) { return <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-1 text-[10px] font-bold ${className || "border-white/10 bg-white/[0.04] text-slate-300"}`}>{children}</span>; }
function Metric({ label, value, tone = "cyan" }: { label: string; value: number | string; tone?: "cyan" | "red" | "amber" | "slate" | "green" | "fuchsia" }) { const tones = { cyan: "border-cyan-400/20 bg-cyan-500/10 text-cyan-100", red: "border-red-400/20 bg-red-500/10 text-red-100", amber: "border-amber-400/20 bg-amber-500/10 text-amber-100", slate: "border-white/10 bg-white/[0.04] text-slate-200", green: "border-emerald-400/20 bg-emerald-500/10 text-emerald-100", fuchsia: "border-fuchsia-400/20 bg-fuchsia-500/10 text-fuchsia-100" }; return <div className={`rounded-2xl border px-3 py-2 ${tones[tone]}`}><div className="text-lg font-black leading-none">{value}</div><div className="mt-1 text-[10px] text-slate-400">{label}</div></div>; }

async function safeJson<T>(path: string, fallback: T): Promise<T> { try { const res = await fetch(path, { cache: "no-store" }); if (!res.ok) return fallback; return (await res.json()) as T; } catch { return fallback; } }
function sortValue(alert: AssetAlert, key: SortKey): string | number { if (key === "severity") return n(alert.severity); if (key === "count") return n(alert.count); if (key === "source") return text(alert.source, "").toLowerCase(); if (key === "title") return text(alert.title, "").toLowerCase(); return Date.parse(String(alert.last_seen || alert.first_seen || "")) || 0; }

export function AssetWorkbenchPro({ locale, asset }: { locale: string; asset: string }) {
  const [data, setData] = useState<AssetWorkbench | null>(null);
  const [review, setReview] = useState<{ items?: ReviewItem[] } | null>(null);
  const [identityRow, setIdentityRow] = useState<IdentityMapRow | null>(null);
  const [opsCases, setOpsCases] = useState<CaseItem[]>([]);
  const [tab, setTab] = useState<Tab>("alerts");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<SortKey>("severity");
  const [dir, setDir] = useState<SortDir>("desc");
  const [expanded, setExpanded] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    const [assetData, reviewData, identityMap, casesData] = await Promise.all([
      safeJson<AssetWorkbench>(`/api/assets/${encodeURIComponent(asset)}/workbench`, {}),
      safeJson<{ items?: ReviewItem[] }>("/api/identity/review", {}),
      safeJson<{ items?: IdentityMapRow[]; external_observables?: IdentityMapRow[] }>("/api/operations/assets/identity-map?period=7d&limit=50", {}),
      safeJson<{ items?: CaseItem[] }>("/api/operations/cases?period=7d&limit=100", {}),
    ]);
    const requestedAsset = asset.toLowerCase();
    const identityRows = [...(identityMap.items || []), ...(identityMap.external_observables || [])];
    const matchedIdentity = identityRows.find((row) => {
      const values = [row.asset, row.asset_display, row.internal_ip, row.external_observable, row.ip, ...(row.known_ips || [])];
      return values.some((value) => String(value || "").toLowerCase() === requestedAsset);
    }) || null;
    const linkedCaseIds = new Set((matchedIdentity?.case_ids || []).map((value: unknown) => String(value)));
    const matchedCases = (casesData.items || [])
      .filter((item) => {
        const caseId = String((item as any).case_id || item.id || "");
        const caseAsset = String((item as any).asset_display || (item as any).asset || "").toLowerCase();
        return linkedCaseIds.has(caseId) || caseAsset === requestedAsset;
      })
      .map((item) => ({
        ...item,
        id: String((item as any).id || (item as any).case_id || ""),
        confidence: (item as any).confidence ?? (item as any).confidence_score,
      }));
    setData(assetData);
    setReview(reviewData);
    setIdentityRow(matchedIdentity);
    setOpsCases(matchedCases);
    setLoading(false);
  }, [asset]);

  useEffect(() => { void load(); }, [load]);

  const identity = useMemo(() => {
    const base = data?.identity || {};
    if (!identityRow) return base;
    const agentId = identityRow.agent_id || identityRow.agent_ids?.[0] || base.agent_id;
    const knownIps = Array.from(new Set([...(base.known_ips || []), ...(identityRow.known_ips || []), ...(identityRow.ips || []), identityRow.ip, identityRow.internal_ip].filter(Boolean)));
    const hostnames = Array.from(new Set([...(base.hostnames || []), identityRow.asset_display, identityRow.asset].filter(Boolean)));
    const sources = Array.from(new Set([...(base.sources || []), ...(identityRow.sources || [])].filter(Boolean)));
    const managed = identityRow.entity_group === "managed_endpoint";
    return {
      ...base,
      agent: identityRow.asset_display || identityRow.asset || base.agent,
      agent_id: agentId,
      fingerprint: base.fingerprint || identityRow.fingerprint,
      hostnames,
      known_ips: knownIps,
      last_seen: identityRow.last_seen || identityRow.last_keepalive || identityRow.latest_seen || base.last_seen,
      sources,
      confidence: managed ? Math.max(n(base.confidence), 90) : n(base.confidence),
      needs_review: !managed,
      status: identityRow.status || identityRow.connection_status || (base as any).status,
      entity_group: identityRow.entity_group,
      asset_kind: identityRow.asset_kind,
    };
  }, [data, identityRow]);
  const mergedCases = useMemo(() => {
    const merged = new Map<string, CaseItem>();
    [...(data?.cases || []), ...opsCases].forEach((item) => {
      const id = String((item as any).id || (item as any).case_id || "");
      if (id) merged.set(id, { ...item, id, confidence: item.confidence ?? (item as any).confidence_score });
    });
    return Array.from(merged.values());
  }, [data, opsCases]);
  const metrics = useMemo(() => {
    const base = data?.metrics || {};
    const linkedCases = Array.isArray(identityRow?.case_ids) ? identityRow.case_ids.length : 0;
    return {
      ...base,
      cases: Math.max(n(base.cases), mergedCases.length, linkedCases),
      events: Math.max(n(base.events), n(identityRow?.alert_count), n(identityRow?.alert_groups)),
      actions: Math.max(n(base.actions), n(identityRow?.response_count)),
    };
  }, [data, identityRow, mergedCases]);
  const reviewForAsset = useMemo(() => (review?.items || []).filter((item) => item.candidate === asset || item.ip === asset), [review, asset]);
  const alerts = useMemo(() => {
    const factor = dir === "desc" ? -1 : 1;
    return (data?.top_alerts || [])
      .filter((alert) => !query.trim() || [alert.title, alert.source, alert.event_type, alert.src_ips?.join(" "), alert.dst_ips?.join(" ")].join(" ").toLowerCase().includes(query.toLowerCase()))
      .sort((a, b) => {
        const av = sortValue(a, sort); const bv = sortValue(b, sort);
        if (typeof av === "number" && typeof bv === "number") return (av - bv) * factor;
        return String(av).localeCompare(String(bv), "ar") * factor;
      });
  }, [data, query, sort, dir]);

  function onSort(key: SortKey) {
    if (key === sort) setDir((current) => (current === "desc" ? "asc" : "desc"));
    else { setSort(key); setDir(key === "title" || key === "source" ? "asc" : "desc"); }
  }

  return (
    <div className="min-h-screen space-y-4 px-4 py-4 text-slate-100" dir="rtl">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="text-[11px] text-slate-500">الرئيسية / الأصول / {asset}</div>
          <div className="mt-1 flex flex-wrap items-center gap-2">
            <h1 className="text-2xl font-black tracking-tight">{text(data?.asset || asset)}</h1>
            {identity.needs_review ? <Pill className="border-amber-400/25 bg-amber-500/10 text-amber-100"><ShieldQuestion className="h-3 w-3" /> يحتاج مراجعة</Pill> : <Pill className="border-emerald-400/25 bg-emerald-500/10 text-emerald-100"><ShieldCheck className="h-3 w-3" /> هوية موثوقة</Pill>}
          </div>
          <div className="mt-1 flex flex-wrap gap-2 text-xs text-slate-500">
            <span>معرف الوكيل: {text(identity.agent_id)}</span>
            <span>·</span>
	            <span>Fingerprint: {text(identity.fingerprint)}</span>
	            <span>·</span>
	            <span>آخر ظهور: {formatDate(locale, identity.last_seen)}</span>
	            <span>·</span>
	            <span>الحالة: {statusLabel((identity as any).status)}</span>
	          </div>
	        </div>
        <div className="flex items-center gap-2 text-xs text-slate-400">
          <SilentLivePulse onPulse={load} />
          <span>آخر تحديث: {formatDate(locale, data?.generated_at)}</span>
        </div>
      </header>

      <section className="grid gap-2 md:grid-cols-6">
        <Metric label="الأحداث" value={n(metrics.events)} />
        <Metric label="عالي/حرج" value={n(metrics.high_or_critical)} tone="red" />
        <Metric label="Wazuh" value={n(metrics.wazuh_events)} tone="green" />
        <Metric label="Suricata" value={n(metrics.suricata_events)} tone="cyan" />
        <Metric label="قضايا" value={n(metrics.cases)} tone="amber" />
        <Metric label="قرارات" value={n(metrics.decisions)} tone="fuchsia" />
      </section>

      <div className="rounded-3xl border border-cyan-400/20 bg-cyan-500/10 px-4 py-3 text-sm text-cyan-100">
        <div className="flex items-start gap-2"><ShieldCheck className="mt-0.5 h-4 w-4" /><div><div className="font-black">الخطوة التالية</div><div className="mt-1 text-xs leading-6 text-cyan-100/80">{data?.next_best_action_ar || "راجع تنبيهات الأصل والقرارات المرتبطة، ثم افتح تقرير الأصل عند الحاجة."}</div></div></div>
      </div>

      <section className="grid gap-3 xl:grid-cols-[300px_minmax(0,1fr)]">
        <aside className="space-y-3 xl:sticky xl:top-4 xl:self-start">
          <Panel title="ملف الأصل">
            <div className="grid grid-cols-2 gap-2 text-xs">
              <Info label="الثقة" value={`${n(identity.confidence)}%`} />
	              <Info label="مصادر الرؤية" value={compact((identity.sources || []).map(sourceLabel))} />
              <Info label="الأسماء" value={compact(identity.hostnames)} />
              <Info label="العناوين" value={compact(identity.known_ips)} />
            </div>
          </Panel>
	          <Panel title="القضايا والقرارات">
	            <div className="space-y-2">
	              {mergedCases.slice(0, 3).map((item) => (
	                <Link key={item.id} href={`/${locale}/cases/${encodeURIComponent(text(item.id, ""))}`} className="block rounded-2xl border border-white/10 bg-white/[0.03] p-3 hover:border-cyan-400/30">
	                  <div className="truncate text-xs font-black">{text(item.title_ar, "قضية")}</div>
	                  <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500"><span>{statusLabel(item.status)}</span><span>{n(item.risk_score)}</span></div>
	                </Link>
	              )) || null}
	              {mergedCases.length === 0 ? <Empty text="لا توجد قضايا مرتبطة." /> : null}
	            </div>
	          </Panel>
          <Panel title="مراجعة هوية محتملة">
            <div className="space-y-2">
              {reviewForAsset.slice(0, 4).map((item) => (
                <div key={item.ip} className="rounded-2xl border border-amber-400/20 bg-amber-500/10 p-3 text-xs">
                  <div className="font-black text-amber-100">{item.ip}</div>
                  <div className="mt-1 text-slate-400">ثقة {n(item.confidence)}% · {n(item.events)} حدث</div>
                  <div className="mt-2 leading-5 text-amber-100/80">{text(item.reason_ar)}</div>
                </div>
              ))}
              {reviewForAsset.length === 0 ? <Empty text="لا توجد عناوين تحتاج مراجعة لهذا الأصل." /> : null}
            </div>
          </Panel>
          <Panel title="اختصارات">
            <div className="grid gap-2">
              <Link className="shortcut" href={`/${locale}/alerts?asset=${encodeURIComponent(asset)}`}>تنبيهات الأصل <AlertTriangle className="h-3.5 w-3.5" /></Link>
              <Link className="shortcut" href={`/${locale}/search?q=${encodeURIComponent(asset)}`}>بحث وتحليل <Search className="h-3.5 w-3.5" /></Link>
              <Link className="shortcut" href={`/${locale}/reports?type=asset&asset=${encodeURIComponent(asset)}`}>تقرير الأصل <FileText className="h-3.5 w-3.5" /></Link>
            </div>
          </Panel>
        </aside>

        <main className="rounded-3xl border border-white/10 bg-[#070b16]/85 p-3">
          <div className="flex flex-col gap-2 border-b border-white/10 pb-3 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex flex-wrap gap-1.5">
              {[
                ["alerts", "تنبيهات الأصل"], ["timeline", "المسار الزمني"], ["cases", "القضايا"], ["response", "القرارات"], ["identity", "الهوية و IP"],
              ].map(([key, label]) => (
                <button key={key} type="button" onClick={() => setTab(key as Tab)} className={`rounded-full border px-3 py-1.5 text-[11px] font-bold ${tab === key ? "border-cyan-400/40 bg-cyan-500/15 text-cyan-100" : "border-white/10 bg-white/[0.03] text-slate-300 hover:border-white/25"}`}>{label}</button>
              ))}
            </div>
            {tab === "alerts" ? <div className="relative w-full lg:w-80"><Search className="pointer-events-none absolute right-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" /><input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="بحث داخل تنبيهات الأصل..." className="w-full rounded-2xl border border-white/10 bg-[#050814] py-2 pl-3 pr-9 text-sm outline-none focus:border-cyan-400/40" /></div> : null}
          </div>

          {loading ? <div className="py-16 text-center text-xs text-slate-500">جاري تحميل ملف الأصل...</div> : null}
          {!loading && tab === "alerts" ? <AlertsTable locale={locale} alerts={alerts} expanded={expanded} setExpanded={setExpanded} sort={sort} dir={dir} onSort={onSort} /> : null}
          {!loading && tab === "timeline" ? <EvidenceTable locale={locale} items={data?.timeline || []} /> : null}
	          {!loading && tab === "cases" ? <CasesTable locale={locale} items={mergedCases} /> : null}
          {!loading && tab === "response" ? <ResponseTable locale={locale} decisions={data?.decisions || []} actions={data?.actions || []} /> : null}
          {!loading && tab === "identity" ? <IdentityTable locale={locale} identity={identity} review={reviewForAsset} /> : null}
        </main>
      </section>
      <style jsx>{`.shortcut{display:flex;align-items:center;justify-content:space-between;border:1px solid rgb(255 255 255 / .10);background:rgb(255 255 255 / .03);border-radius:1rem;padding:.65rem .8rem;font-size:.75rem;font-weight:800;color:#cbd5e1}.shortcut:hover{border-color:rgb(34 211 238 / .35);background:rgb(6 182 212 / .10);color:#cffafe}`}</style>
    </div>
  );
}

function AlertsTable({ locale, alerts, expanded, setExpanded, sort, dir, onSort }: { locale: string; alerts: AssetAlert[]; expanded: number | null; setExpanded: (index: number | null) => void; sort: SortKey; dir: SortDir; onSort: (key: SortKey) => void }) {
  return <div className="mt-3 overflow-hidden rounded-2xl border border-white/10"><table className="w-full table-fixed text-sm"><thead className="bg-white/[0.035] text-right text-[11px] text-slate-400"><tr><th className="w-8 px-2 py-2"></th><th className="px-3 py-2"><SortButton label="التنبيه" sortKey="title" active={sort} dir={dir} onClick={onSort} /></th><th className="w-28 px-3 py-2"><SortButton label="المصدر" sortKey="source" active={sort} dir={dir} onClick={onSort} /></th><th className="w-24 px-3 py-2"><SortButton label="الشدة" sortKey="severity" active={sort} dir={dir} onClick={onSort} /></th><th className="w-24 px-3 py-2"><SortButton label="العدد" sortKey="count" active={sort} dir={dir} onClick={onSort} /></th><th className="w-40 px-3 py-2"><SortButton label="آخر ظهور" sortKey="last_seen" active={sort} dir={dir} onClick={onSort} /></th></tr></thead><tbody>{alerts.length ? alerts.map((alert, index) => { const open = expanded === index; return <><tr key={`alert-${index}`} className="border-t border-white/10 hover:bg-white/[0.03]"><td className="px-2 py-2"><button onClick={() => setExpanded(open ? null : index)} className="rounded-lg p-1 text-slate-400 hover:bg-white/10"><ChevronDown className={`h-4 w-4 transition ${open ? "rotate-180" : ""}`} /></button></td><td className="px-3 py-2"><div className="font-black text-slate-100">{text(alert.title, "تنبيه")}</div><div className="mt-0.5 text-[11px] text-slate-500">{text(alert.event_type)} · {compact(alert.src_ips)} → {compact(alert.dst_ips)}</div></td><td className="px-3 py-2"><Pill className={sourceTone(alert.source)}>{text(alert.source).toUpperCase()}</Pill></td><td className="px-3 py-2"><Pill className={severityTone(alert.severity)}>شدة {n(alert.severity)}</Pill></td><td className="px-3 py-2 font-black">{n(alert.count)}</td><td className="px-3 py-2 text-[11px] text-slate-400">{formatDate(locale, alert.last_seen)}</td></tr>{open ? <tr key={`alert-detail-${index}`} className="border-t border-white/10 bg-black/15"><td></td><td colSpan={5} className="px-3 py-3"><SampleTable locale={locale} sample={alert.sample || []} /></td></tr> : null}</>; }) : <tr><td colSpan={6} className="py-14 text-center text-xs text-slate-500">لا توجد تنبيهات لهذا الأصل.</td></tr>}</tbody></table></div>;
}

function SampleTable({ locale, sample }: { locale: string; sample: { time?: string | null; source?: string; title?: string; src_ip?: string; dst_ip?: string }[] }) {
  return <div className="overflow-hidden rounded-2xl border border-white/10"><table className="w-full text-xs"><thead className="bg-white/[0.03] text-slate-500"><tr><th className="px-2 py-2 text-right">الوقت</th><th className="px-2 py-2 text-right">المصدر</th><th className="px-2 py-2 text-right">الوصف</th><th className="px-2 py-2 text-right">IP</th></tr></thead><tbody>{sample.slice(0, 8).map((item, index) => <tr key={index} className="border-t border-white/10"><td className="px-2 py-2 text-slate-500">{formatDate(locale, item.time)}</td><td className="px-2 py-2 text-slate-400">{text(item.source)}</td><td className="px-2 py-2 font-bold">{text(item.title)}</td><td className="px-2 py-2 text-slate-500">{text(item.src_ip || item.dst_ip, "-")}</td></tr>)}</tbody></table></div>;
}

function EvidenceTable({ locale, items }: { locale: string; items: EvidenceItem[] }) { return <SimpleTable empty="لا يوجد مسار زمني." headers={["الوقت", "النوع", "الوصف", "المصدر", "الشدة"]}>{items.slice(0, 80).map((item, index) => <tr key={index} className="border-t border-white/10"><td className="px-3 py-2 text-slate-500">{formatDate(locale, item.time)}</td><td className="px-3 py-2">{text(item.type)}</td><td className="px-3 py-2 font-bold">{text(item.title)}</td><td className="px-3 py-2 text-slate-400">{text(item.source)}</td><td className="px-3 py-2"><Pill className={severityTone(item.severity)}>{n(item.severity)}</Pill></td></tr>)}</SimpleTable>; }
function CasesTable({ locale, items }: { locale: string; items: CaseItem[] }) { return <SimpleTable empty="لا توجد قضايا مرتبطة." headers={["القضية", "الحالة", "الخطر", "الثقة", "آخر تحديث"]}>{items.map((item) => <tr key={item.id} className="border-t border-white/10"><td className="px-3 py-2"><Link href={`/${locale}/cases/${encodeURIComponent(text(item.id, ""))}`} className="font-black text-cyan-100 hover:underline">{text(item.title_ar, "قضية")}</Link><div className="mt-1 text-[11px] text-slate-500">{text(item.id)}</div></td><td className="px-3 py-2">{statusLabel(item.status)}</td><td className="px-3 py-2"><Pill className={severityTone(item.risk_score)}>{n(item.risk_score)}</Pill></td><td className="px-3 py-2">{n(item.confidence)}</td><td className="px-3 py-2 text-slate-500">{formatDate(locale, item.updated_at || item.opened_at)}</td></tr>)}</SimpleTable>; }
function ResponseTable({
  locale,
  decisions,
  actions,
}: {
  locale: string;
  decisions: DecisionItem[];
  actions: ActionItem[];
}) {
  type ResponseRow = {
    id?: string;
    action?: string;
    status?: string;
    reason?: string;
    actor?: string;
    executed_by?: string;
    updated_at?: string | null;
    created_at?: string | null;
  };

  const rows: ResponseRow[] = decisions.length
    ? decisions.map((d) => ({
      id: d.id,
      action: d.action,
      status: d.status,
      reason: d.reason,
      actor: d.actor,
      "executed_by": d.executed_by,
      updated_at: d.updated_at,
      created_at: d.created_at,
    }))
    : actions.map((a) => ({
      id: a.id,
      action: a.action || a.action_type,
      status: a.status,
      reason: a.reason,
      actor: a.actor,
      updated_at: a.executed_at || a.created_at,
      created_at: a.created_at,
    }));

  return (
    <SimpleTable
      empty="لا توجد قرارات أو إجراءات."
      headers={["القرار", "الحالة", "السبب", "المنفذ", "الوقت"]}
    >
      {rows.map((item, index) => (
        <tr key={item.id || index} className="border-t border-white/10">
          <td className="px-3 py-2 font-black">{actionLabel(item.action)}</td>
          <td className="px-3 py-2">{statusLabel(item.status)}</td>
          <td className="px-3 py-2 text-slate-400">
            {text(item.reason).slice(0, 120)}
          </td>
          <td className="px-3 py-2">{text(item.executed_by || item.actor)}</td>
          <td className="px-3 py-2 text-slate-500">
            {formatDate(locale, item.updated_at || item.created_at)}
          </td>
        </tr>
      ))}
    </SimpleTable>
  );
} function IdentityTable({ locale, identity, review }: { locale: string; identity: IdentityProfile; review: ReviewItem[] }) { return <div className="mt-3 grid gap-3 lg:grid-cols-2"><Panel title="IP History"><SimpleTable empty="لا يوجد سجل IP." headers={["IP", "النوع", "الأحداث", "آخر ظهور"]}>{(identity.ip_history || []).map((ip) => <tr key={ip.ip} className="border-t border-white/10"><td className="px-3 py-2 font-bold">{ip.ip}</td><td className="px-3 py-2">{ip.ip_kind}</td><td className="px-3 py-2">{n(ip.count)}</td><td className="px-3 py-2 text-slate-500">{formatDate(locale, ip.last_seen)}</td></tr>)}</SimpleTable></Panel><Panel title="عناوين تحتاج مراجعة"><div className="space-y-2">{review.length ? review.map((item) => <div key={item.ip} className="rounded-2xl border border-amber-400/20 bg-amber-500/10 p-3 text-xs"><div className="font-black text-amber-100">{item.ip}</div><div className="mt-1 text-slate-400">ثقة {n(item.confidence)}% · {n(item.events)} حدث</div><div className="mt-2 leading-5 text-amber-100/80">{text(item.reason_ar)}</div></div>) : <Empty text="لا توجد مراجعة مطلوبة." />}</div></Panel></div>; }

function SortButton({ label, sortKey, active, dir, onClick }: { label: string; sortKey: SortKey; active: SortKey; dir: SortDir; onClick: (key: SortKey) => void }) { const on = active === sortKey; return <button type="button" onClick={() => onClick(sortKey)} className={`inline-flex items-center gap-1 text-[11px] font-bold ${on ? "text-cyan-100" : "text-slate-400 hover:text-slate-100"}`}>{label}{on ? (dir === "desc" ? <ArrowDown className="h-3 w-3" /> : <ArrowUp className="h-3 w-3" />) : null}</button>; }
function Panel({ title, children }: { title: string; children: React.ReactNode }) { return <section className="rounded-3xl border border-white/10 bg-[#070b16]/85 p-3"><div className="border-b border-white/10 pb-2 text-sm font-black">{title}</div><div className="mt-3">{children}</div></section>; }
function Info({ label, value }: { label: string; value: string }) { return <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-3"><div className="text-[10px] text-slate-500">{label}</div><div className="mt-1 truncate text-xs font-black text-slate-100">{value}</div></div>; }
function Empty({ text: value }: { text: string }) { return <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-4 text-center text-xs text-slate-500">{value}</div>; }
function SimpleTable({ headers, children, empty }: { headers: string[]; children: React.ReactNode; empty: string }) { const count = Array.isArray(children) ? children.length : 1; return <div className="mt-3 overflow-hidden rounded-2xl border border-white/10"><table className="w-full text-sm"><thead className="bg-white/[0.035] text-right text-[11px] text-slate-400"><tr>{headers.map((h) => <th key={h} className="px-3 py-2">{h}</th>)}</tr></thead><tbody>{count ? children : <tr><td colSpan={headers.length} className="py-12 text-center text-xs text-slate-500">{empty}</td></tr>}</tbody></table></div>; }
