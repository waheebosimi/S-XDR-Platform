"use client";

import Link from "next/link";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, Search } from "lucide-react";
import { useLiveEvents } from "@/hooks/useLiveEvents";
import { targetDisplayValue, targetTypeLabel, targetTypeTone } from "@/lib/sxdr/ops-contract";
import {
  Card,
  DataInput,
  DataSelect,
  LoadingBlock,
  PageHeader,
  Pill,
  RouteLink,
  Stat,
  fmt,
  n,
  s,
  sourceLabel,
} from "@/components/soc/SocUI";

type AnyObj = Record<string, any>;
type SortKey = "risk" | "noise" | "time" | "severity" | "asset" | "source" | "count" | "classification";
type SortDir = "asc" | "desc";

async function getJson(url: string, signal?: AbortSignal) {
  const r = await fetch(url, { cache: "no-store", signal });
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}

function classificationLabel(v: any) {
  const x = s(v, "").toLowerCase();
  const map: Record<string, string> = {
    critical_signal: "إشارة حرجة",
    security_signal: "إشارة أمنية",
    operational_signal: "تشغيلي",
    security_context: "سياق أمني",
    network_telemetry: "سياق شبكة",
    network_context: "سياق شبكة",
    network_signal: "إشارة شبكة",
    security_signature: "توقيع أمني",
    network_stream: "سلوك اتصال",
    protocol_anomaly: "شذوذ بروتوكول",
    compliance_baseline: "معيار امتثال",
    lab_context: "سياق اختبار",
    noise: "ضجيج",
    context: "سياق",
    signal: "إشارة",
  };
  return map[x] || s(v, "—");
}

function classificationTone(v: any) {
  const x = s(v, "").toLowerCase();
  if (["critical_signal", "security_signal", "security_signature"].includes(x)) return "rose";
  if (x === "operational_signal") return "amber";
  if (["lab_context", "network_telemetry", "network_context", "network_signal", "network_stream", "protocol_anomaly", "security_context", "context"].includes(x)) return "cyan";
  return "slate";
}

function riskTone(v: any) {
  const x = n(v);
  if (x >= 85) return "rose";
  if (x >= 70) return "amber";
  if (x >= 45) return "cyan";
  return "slate";
}

function targetKind(a: any) {
  return targetTypeTone(a) === "amber" || targetTypeTone(a) === "violet" ? "external" : "internal";
}

function targetLabel(a: any) {
  return targetTypeLabel(a);
}

function targetTone(a: any) {
  return targetTypeTone(a);
}

function targetValue(a: any) {
  return targetDisplayValue(a);
}

function caseForAlert(a: any, cases: any[]) {
  const ids = new Set<string>((cases || []).flatMap((c: any) => (c.group_ids || []).map((x: any) => s(x, ""))));
  const gid = s(a.group_id || a.id, "");
  if (gid && ids.has(gid)) return cases.find((c: any) => (c.group_ids || []).map((x: any) => s(x, "")).includes(gid));
  return cases.find(
    (c: any) =>
      s(c.id) === s(a.case_id) ||
      s(c.case_id) === s(a.case_id) ||
      (s(a.classification) !== "lab_context" && s(c.asset, "").toLowerCase() === s(a.asset || a.target, "").toLowerCase())
  );
}

function SortHeader({ label, k, sort, dir, onSort, className = "" }: { label: string; k: SortKey; sort: SortKey; dir: SortDir; onSort: (k: SortKey) => void; className?: string }) {
  const active = sort === k;
  return (
    <th className={`px-3 py-2 ${className}`}>
      <button onClick={() => onSort(k)} className={`inline-flex items-center gap-1 rounded-lg px-1.5 py-1 text-[11px] font-black transition ${active ? "text-cyan-100" : "text-slate-400 hover:text-slate-200"}`}>
        <span>{label}</span>
        <span className="text-[10px] opacity-80">{active ? (dir === "desc" ? "↓" : "↑") : "↕"}</span>
      </button>
    </th>
  );
}

function compactJson(v: any) {
  try { return JSON.stringify(v, null, 2); } catch { return String(v || ""); }
}

export default function AlertsPro({ params }: { params: { locale: string } }) {
  const locale = params.locale || "ar";

  const [data, setData] = useState<any>({ loading: true });
  const [period, setPeriod] = useState("7d");
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<SortKey>("risk");
  const [sortDir, setSortDir] = useState<SortDir>("desc");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [caseFilter, setCaseFilter] = useState("all");
  const [pageSize] = useState(50);
  const [nextOffset, setNextOffset] = useState(0);
  const nextOffsetRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [totalAvailable, setTotalAvailable] = useState(0);
  const [lastUpdated, setLastUpdated] = useState("");
  const [newCount, setNewCount] = useState(0);
  const [open, setOpen] = useState("");
  const [events, setEvents] = useState<Record<string, AnyObj>>({});
  const [loadingEvents, setLoadingEvents] = useState("");

  const mergeAlerts = (oldItems: any[], newItems: any[]) => {
    const byId = new Map<string, any>();
    for (const item of [...oldItems, ...newItems]) {
      const key = s(item.group_id || item.id || item.aggregation_key || `${item.source}:${item.asset}:${item.last_seen}`);
      byId.set(key, { ...(byId.get(key) || {}), ...item });
    }
    return Array.from(byId.values());
  };

  const load = useCallback((markNew = false, append = false) => {
    const offset = append ? nextOffsetRef.current : 0;
    if (!append) setData((x: any) => ({ ...x, loading: !(x?.alerts?.items || []).length, error: "" }));
    if (!append) {
      abortRef.current?.abort();
      abortRef.current = new AbortController();
    }
    const signal = append ? undefined : abortRef.current?.signal;

    getJson(`/api/operations/alerts?period=${period}&limit=${pageSize}&offset=${offset}&include_telemetry=false&compact=1`, signal)
      .then((alerts) => {
        // Render the alert list immediately. Case linking loads in the background.
        let renderedCount = 0;
        setData((current: any) => ({
          loading: false,
          alerts: { ...alerts, items: (() => {
            const items = append ? mergeAlerts(current?.alerts?.items || [], alerts.items || []) : alerts.items || [];
            renderedCount = items.length;
            return items;
          })() },
          cases: current?.cases || { items: [] },
          casesLoading: true,
        }));
        const next = alerts.next_offset ?? (offset + (alerts.items || []).length);
        nextOffsetRef.current = next;
        setNextOffset(next);
        const total = n(alerts.total || alerts.summary?.total_available || alerts.count);
        const currentCount = renderedCount || (alerts.items || []).length;
        setHasMore(Boolean(alerts.has_more) || (total > currentCount));
        setTotalAvailable(total);
        setLastUpdated(new Date().toISOString());
        if (markNew) setNewCount((x) => x + 1);

        getJson("/api/operations/cases?period=7d&limit=100", signal)
          .then((cases) => setData((x: any) => ({ ...x, cases, casesLoading: false })))
          .catch((e) => setData((x: any) => ({ ...x, casesLoading: false, casesError: String(e) })));
      })
      .catch((e) => {
        if (String(e?.name || "") !== "AbortError") {
          setData((current: any) => ({
            loading: false,
            error: String(e),
            alerts: current?.alerts || { items: [] },
            cases: current?.cases || { items: [] },
          }));
        }
      });
  }, [period, pageSize]);

  const live = useLiveEvents({
    types: ["alert_created", "alerts_updated", "case_created", "case_updated"],
    onEvent: () => {
      setNewCount((x) => x + 1);
      load(false, false);
    },
    onFallback: () => load(),
    fallbackMs: 30000,
  });

  useEffect(() => {
    load();
    return () => abortRef.current?.abort();
  }, [period]);

  const alerts = data?.alerts?.items || [];
  const cases = data?.cases?.items || [];

  function toggleSort(k: SortKey) {
    if (sort === k) {
      setSortDir((d) => (d === "desc" ? "asc" : "desc"));
      return;
    }
    setSort(k);
    setSortDir(["asset", "source", "classification"].includes(k) ? "asc" : "desc");
  }

  const rows = useMemo(() => {
    const query = q.trim().toLowerCase();
    const filtered = alerts.filter((a: any) => {
      const text = JSON.stringify(a).toLowerCase();
      const src = s(a.source, "").toLowerCase();
      const sev = n(a.severity);
      const hasCase = Boolean(a.case_id || a.has_case || caseForAlert(a, cases));
      if (query && !text.includes(query)) return false;
      if (sourceFilter !== "all" && src !== sourceFilter) return false;
      if (severityFilter !== "all" && sev < n(severityFilter)) return false;
      if (caseFilter === "with_case" && !hasCase) return false;
      if (caseFilter === "no_case" && hasCase) return false;
      return true;
    });

    const sorted = filtered.sort((a: any, b: any) => {
      let res = 0;
      if (sort === "risk") res = n(a.risk_score || a.signal_score) - n(b.risk_score || b.signal_score);
      else if (sort === "severity") res = n(a.severity) - n(b.severity);
      else if (sort === "asset") res = targetValue(a).localeCompare(targetValue(b));
      else if (sort === "source") res = s(a.source).localeCompare(s(b.source));
      else if (sort === "classification") res = s(a.classification_label_ar || a.classification_key || a.classification || a.disposition).localeCompare(s(b.classification_label_ar || b.classification_key || b.classification || b.disposition));
      else if (sort === "count") res = n(a.count || a.event_count) - n(b.count || b.event_count);
      else if (sort === "noise") res = n(a.noise_score) - n(b.noise_score);
      else res = String(a.last_seen || "").localeCompare(String(b.last_seen || ""));
      return sortDir === "desc" ? -res : res;
    });

    return sorted;
  }, [alerts, cases, q, sort, sortDir, sourceFilter, severityFilter, caseFilter]);

  async function toggleGroup(a: any) {
    const id = s(a.group_id || a.id, "");
    const next = open === id ? "" : id;
    setOpen(next);
    if (!next || events[id]) return;
    setLoadingEvents(id);
    try {
      const js = await getJson(`/api/operations/alerts/${encodeURIComponent(id)}/events?period=${period}&limit=200`);
      setEvents((x) => ({ ...x, [id]: js }));
    } catch {
      // Samples in the group are still enough for compact drilldown.
    } finally {
      setLoadingEvents("");
    }
  }

  if (data.loading) return <main className="p-3 text-slate-100"><LoadingBlock /></main>;

  const linked = alerts.filter((a: any) => a.case_id || a.has_case || caseForAlert(a, cases)).length;
  const totalEvents = data?.alerts?.summary?.events || alerts.reduce((x: number, a: any) => x + n(a.count || a.event_count), 0);

  return (
    <main className="p-3 text-slate-100">
      <PageHeader
        eyebrow="الرئيسية / التنبيهات"
        title="مستكشف التنبيهات"
        action={<div className="flex flex-wrap items-center gap-2 text-xs"><Pill tone={live.status === "live" ? "emerald" : live.status === "reconnecting" ? "amber" : "slate"}>{live.label}</Pill><span className="text-slate-500">آخر تحديث: {fmt(lastUpdated || live.lastEventAt, locale)}</span><RouteLink href={`/${locale}/cases`} tone="cyan">القضايا</RouteLink></div>}
      />

      <section className="mb-3 grid gap-2 md:grid-cols-4 xl:grid-cols-6">
        <Stat label="المجموعات" value={alerts.length} />
        <Stat label="الأحداث" value={totalEvents} />
        <Stat label="عالية" value={alerts.filter((a: any) => n(a.severity) >= 7 || n(a.risk_score) >= 70).length} tone="rose" />
        <Stat label="مرتبطة" value={linked} tone="emerald" />
        <Stat label="Wazuh" value={alerts.filter((a: any) => s(a.source).toLowerCase() === "wazuh").length} />
        <Stat label="Suricata" value={alerts.filter((a: any) => s(a.source).toLowerCase() === "suricata").length} />
      </section>

      <Card>
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
          <div>المعروض الآن: {rows.length} · الإجمالي: {totalAvailable || alerts.length}</div>
          <div className="flex gap-2">{newCount ? <button onClick={() => { setNewCount(0); live.resetNewItemsCount?.(); }} className="rounded-xl border border-cyan-400/30 px-3 py-1.5 font-black text-cyan-100">تنبيهات جديدة</button> : null}{hasMore || (totalAvailable > alerts.length) ? <button onClick={() => load(false, true)} className="rounded-xl border border-white/10 px-3 py-1.5 font-black text-slate-200">تحميل المزيد</button> : <span className="px-3 py-1.5 text-slate-500">تم عرض كل التنبيهات</span>}</div>
        </div>
        <div className="mb-3 grid gap-2 lg:grid-cols-[minmax(240px,1fr)_repeat(4,150px)]">
          <label className="relative">
            <Search className="pointer-events-none absolute right-3 top-2.5 h-4 w-4 text-slate-500" />
            <DataInput value={q} onChange={(e: any) => setQ(e.target.value)} placeholder="بحث في التنبيهات..." className="w-full pr-9" />
          </label>
          <DataSelect value={period} onChange={(e: any) => setPeriod(e.target.value)}>
            <option value="24h">24 ساعة</option>
            <option value="7d">أسبوع</option>
            <option value="30d">شهر</option>
            <option value="1y">سنة</option>
          </DataSelect>
          <DataSelect value={sourceFilter} onChange={(e: any) => setSourceFilter(e.target.value)}>
            <option value="all">كل المصادر</option>
            <option value="wazuh">Wazuh</option>
            <option value="suricata">Suricata</option>
          </DataSelect>
          <DataSelect value={severityFilter} onChange={(e: any) => setSeverityFilter(e.target.value)}>
            <option value="all">كل الشدة</option>
            <option value="5">5+</option>
            <option value="7">7+</option>
            <option value="8">8+</option>
          </DataSelect>
          <DataSelect value={caseFilter} onChange={(e: any) => setCaseFilter(e.target.value)}>
            <option value="all">كل الحالات</option>
            <option value="with_case">مرتبطة بقضية</option>
            <option value="no_case">بدون قضية</option>
          </DataSelect>
        </div>

        <div className="overflow-hidden rounded-2xl border border-white/10">
          <table className="w-full text-right text-[11px]">
            <thead className="bg-white/[0.035] text-slate-400">
              <tr>
                <SortHeader label="التنبيه" k="risk" sort={sort} dir={sortDir} onSort={toggleSort} className="min-w-[310px]" />
                <SortHeader label="الأصل / المؤشر" k="asset" sort={sort} dir={sortDir} onSort={toggleSort} />
                <SortHeader label="المصدر" k="source" sort={sort} dir={sortDir} onSort={toggleSort} />
                <SortHeader label="التصنيف" k="classification" sort={sort} dir={sortDir} onSort={toggleSort} />
                <SortHeader label="الخطر" k="risk" sort={sort} dir={sortDir} onSort={toggleSort} />
                <SortHeader label="الأحداث" k="count" sort={sort} dir={sortDir} onSort={toggleSort} />
                <SortHeader label="آخر ظهور" k="time" sort={sort} dir={sortDir} onSort={toggleSort} />
                <th className="px-3 py-2 text-[11px] font-black text-slate-400">إجراء</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((a: any) => {
                const c = caseForAlert(a, cases);
                const id = s(a.group_id || a.id);
                const isOpen = open === id;
                const ev = events[id];
                const risk = n(a.risk_score || a.signal_score || a.severity * 10);
                const samples = Array.isArray(a.samples) ? a.samples : [];
                const loadedEvents = Array.isArray(ev?.items) ? ev.items : [];
                const drillRows = loadedEvents.length ? loadedEvents.slice(0, 8) : samples.slice(0, 5);
                const isContext = s(a.classification).toLowerCase() === "lab_context" || s(a.disposition).toLowerCase() === "context";
                const displayTarget = targetValue(a);

                return (
                  <Fragment key={id}>
                    <tr onClick={() => toggleGroup(a)} className="h-[58px] cursor-pointer border-t border-white/10 transition hover:bg-white/[0.04]">
                      <td className="px-3 py-2">
                        <div className="flex items-center gap-2">
                          <ChevronDown className={`h-3.5 w-3.5 shrink-0 text-slate-500 transition ${isOpen ? "rotate-180" : ""}`} />
                          <div className="min-w-0">
                            <div className="truncate font-black text-slate-100">{s(a.title_ar || a.rule)}</div>
                            <div className="mt-0.5 max-w-[520px] truncate text-[10px] text-slate-500">{s(a.original_rule || a.rule)}</div>
                          </div>
                        </div>
                      </td>
                      <td className="px-3 py-2 max-w-[190px]">
                        <div className="truncate font-bold text-cyan-100">{displayTarget}</div>
                        <Pill tone={targetTone(a)}>{targetLabel(a)}</Pill>
                      </td>
                      <td className="px-3 py-2">{sourceLabel(a.source)}</td>
                      <td className="px-3 py-2"><Pill tone={classificationTone(a.classification_key || a.classification || a.disposition)}>{s(a.classification_label_ar) !== "—" ? s(a.classification_label_ar) : classificationLabel(a.classification_key || a.classification || a.disposition)}</Pill></td>
                      <td className="px-3 py-2"><Pill tone={riskTone(risk)}>{risk}</Pill></td>
                      <td className="px-3 py-2 font-black">{n(a.count || a.event_count)}</td>
                      <td className="px-3 py-2 text-slate-500">{fmt(a.last_seen, locale)}</td>
                      <td className="px-3 py-2">
                        {c ? <Pill tone="emerald">فتح قضية</Pill> : isContext ? <Pill tone="cyan">سياق فقط</Pill> : <Pill tone="slate">متابعة</Pill>}
                      </td>
                    </tr>

                    {isOpen ? (
                      <tr className="border-t border-cyan-400/20 bg-cyan-500/[0.025]">
                        <td colSpan={8} className="p-0">
                          <div className="max-h-[340px] overflow-auto p-3">
                            <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_260px]">
                              <div className="space-y-3">
                                <div className="rounded-2xl border border-white/10 bg-black/15 p-3">
                                  <div className="mb-2 flex flex-wrap gap-2">
                                    <Pill tone="cyan">{n(a.count || a.event_count)} حدث مضغوط</Pill>
                                    <Pill tone="slate">{samples.length || loadedEvents.length} عينات</Pill>
                                    {isContext ? <Pill tone="cyan">لا يفتح قضية</Pill> : null}
                                    {a.case_admission ? <Pill tone="violet">{s(a.case_admission)}</Pill> : null}
                                  </div>
                                  <p className="text-xs leading-6 text-slate-300">
                                    {s(a.hygiene_reason_ar || a.explanation_ar || a.aggregation_reason_ar || "تم تجميع الأحداث المتشابهة لهذا الأصل ضمن نفس نافذة التحليل مع حفظ العينات للرجوع إليها.")}
                                  </p>
                                </div>

                                <div className="rounded-2xl border border-white/10">
                                  <div className="flex items-center justify-between border-b border-white/10 px-3 py-2">
                                    <div className="text-xs font-black text-slate-200">عينات الأحداث</div>
                                    {loadingEvents === id ? <div className="text-[10px] text-slate-500">جار التحميل...</div> : <div className="text-[10px] text-slate-500">عرض مختصر</div>}
                                  </div>
                                  <div className="overflow-x-auto">
                                    <table className="w-full text-right text-[10px]">
                                      <thead className="bg-white/[0.025] text-slate-500">
                                        <tr><th className="px-2 py-2">الوقت</th><th>المصدر</th><th>القاعدة</th><th>عنوان المصدر</th><th>عنوان الوجهة</th><th>معرّف الحدث</th><th>التفاصيل</th></tr>
                                      </thead>
                                      <tbody>
                                        {drillRows.map((x: any, idx: number) => (
                                          <tr key={idx} className="border-t border-white/10">
                                            <td className="px-2 py-2 whitespace-nowrap">{fmt(x.timestamp || x["@timestamp"] || x.time, locale)}</td>
                                            <td>{sourceLabel(x.source || a.source)}</td>
                                            <td className="max-w-[280px] truncate">{s(x.rule || x["rule.name"] || x.original_rule || a.rule)}</td>
                                            <td>{s(x.src_ip || x["source.ip"])}</td>
                                            <td>{s(x.dest_ip || x.dst_ip || x["destination.ip"])}</td>
                                            <td className="max-w-[120px] truncate font-mono text-[9px] text-slate-500">{s(x.canonical_event_id, "—")}</td>
                                            <td>
                                              <details>
                                                <summary className="cursor-pointer text-cyan-200">عرض الخام</summary>
                                                <pre dir="ltr" className="mt-2 max-h-56 max-w-[520px] overflow-auto rounded-lg bg-black/50 p-2 text-[9px] text-slate-300">{compactJson(x.raw || x.canonical || x)}</pre>
                                              </details>
                                            </td>
                                          </tr>
                                        ))}
                                        {!drillRows.length ? <tr><td colSpan={7} className="p-4 text-center text-slate-500">لا توجد عينات محفوظة لهذه المجموعة.</td></tr> : null}
                                      </tbody>
                                    </table>
                                  </div>
                                </div>
                              </div>
                              <aside className="grid content-start gap-2">
                                <Link className="rounded-xl border border-cyan-400/30 px-3 py-2 text-center text-xs font-bold text-cyan-100" href={c ? `/${locale}/cases/${c.id || c.case_id}` : `/${locale}/cases`}>{c ? "فتح القضية" : "مركز القضايا"}</Link>
                                <Link className="rounded-xl border border-amber-400/30 px-3 py-2 text-center text-xs font-bold text-amber-100" href={`/${locale}/response?case_id=${c?.id || c?.case_id || ""}`}>الاستجابة</Link>
                                <Link className="rounded-xl border border-white/10 px-3 py-2 text-center text-xs font-bold" href={`/${locale}/reports/asset/${encodeURIComponent(displayTarget)}`}>{targetKind(a) === "external" ? "تقرير المؤشر" : "تقرير الأصل"}</Link>
                              </aside>
                            </div>
                          </div>
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                );
              })}
              {!rows.length ? <tr><td colSpan={8} className="p-8 text-center text-slate-500">لا توجد تنبيهات مطابقة.</td></tr> : null}
            </tbody>
          </table>
        </div>
      </Card>
    </main>
  );
}
