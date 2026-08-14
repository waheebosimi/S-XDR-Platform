"use client";

function isRealHybridCase(c: any) {
  const host = n(c?.host_groups ?? c?.host_evidence ?? c?.wazuh_groups);
  const net = n(c?.network_groups ?? c?.network_evidence ?? c?.suricata_groups);
  return host > 0 && net > 0;
}

function caseTypeLabelGuarded(c: any) {
  const host = n(c?.host_groups ?? c?.host_evidence ?? c?.wazuh_groups);
  const net = n(c?.network_groups ?? c?.network_evidence ?? c?.suricata_groups);
  if (host > 0 && net > 0) return "هجين";
  if (net > 0) return "شبكة";
  return "جهاز";
}


import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Search } from "lucide-react";
import { useLiveEvents } from "@/hooks/useLiveEvents";
import { targetDisplayValue, targetTypeLabel, targetTypeTone } from "@/lib/sxdr/ops-contract";
import {
  Card,
  DataInput,
  DataSelect,
  LoadingBlock,
  PageHeader,
  Pill,
  Progress,
  RouteLink,
  Stat,
  actionLabel,
  fmt,
  n,
  s,
  scoreTone,
  statusLabel,
} from "@/components/soc/SocUI";

async function getJson(url: string, signal?: AbortSignal) {
  const r = await fetch(url, { cache: "no-store", signal });
  if (!r.ok) throw new Error(url);
  return r.json();
}

function caseTypeLabel(v: any) {
  const x = s(v, "").toLowerCase();
  const map: Record<string, string> = {
    network_sniffing: "التقاط شبكة",
    root_integrity: "سلامة النظام",
    auth_failure: "مصادقة",
    resource_exhaustion: "موارد",
    policy_denied: "سياسات",
    service_failure: "خدمة",
    lab_signal: "اختبار",
    hybrid_correlation: "هجين",
    critical_signal: "حرج",
    network_signal: "شبكة",
    endpoint_signal: "جهاز",
  };
  return map[x] || s(v, "—");
}

function responseSummary(c: any) {
  const rows = c.recommended_responses || [];
  const executed = rows.filter((x: any) => x.status === "تم التنفيذ").length;
  const safe = rows.filter((x: any) => x.safety_level === "safe").length;
  const guarded = rows.filter((x: any) => x.safety_level === "guarded" || x.requires_approval).length;
  return { total: rows.length, executed, safe, guarded };
}

function targetKind(c: any) {
  return targetTypeTone(c) === "amber" || targetTypeTone(c) === "violet" ? "external" : "internal";
}

function targetLabel(c: any) {
  return targetTypeLabel(c);
}

function targetTone(c: any) {
  return targetTypeTone(c);
}

function targetValue(c: any) {
  return targetDisplayValue(c);
}

export default function CasesCenter({ params }: { params: { locale: string } }) {
  const locale = params.locale || "ar";
  const [data, setData] = useState<any>({ loading: true });
  const [filter, setFilter] = useState("all");
  const [q, setQ] = useState("");
  const [sort, setSort] = useState("risk");
  const [pageSize, setPageSize] = useState(100);
  const [lastUpdated, setLastUpdated] = useState("");
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(() => {
    abortRef.current?.abort();
    abortRef.current = new AbortController();
    setData((current: any) => ({ ...current, loading: !(current?.cases?.items || []).length, error: "" }));
    const extra = filter === "closed" ? "&include_closed=true" : filter === "history" ? "&include_historical=true&include_closed=true" : "";
    getJson(`/api/operations/cases?period=7d&limit=${pageSize}${extra}`, abortRef.current.signal)
      .then((cases) => { setData({ loading: false, cases }); setLastUpdated(new Date().toISOString()); })
      .catch((e) => {
        if (String(e?.name || "") === "AbortError") return;
        setData((current: any) => ({ loading: false, error: String(e), cases: current?.cases || { items: [] } }));
      });
  }, [pageSize, filter]);

  const live = useLiveEvents({
    types: ["case_created", "case_updated", "case_state_changed", "alerts_updated"],
    onEvent: load,
    onFallback: load,
    fallbackMs: 30000,
  });

  useEffect(() => { load(); return () => abortRef.current?.abort(); }, [load]);

  const cases = data?.cases?.items || [];
  const rows = useMemo(() => {
    const query = q.trim().toLowerCase();
    return cases
      .filter((c: any) => {
        const text = JSON.stringify(c).toLowerCase();
        const risk = n(c.risk_score);
        if (query && !text.includes(query)) return false;
        if (filter === "high") return risk >= 75;
        if (filter === "hybrid") return isRealHybridCase(c);
        if (filter === "network") return s(c.case_type).includes("network") || s(c.effective_sources).toLowerCase().includes("suricata");
        if (filter === "response") return Boolean((c.recommended_responses || []).length);
        if (filter === "closed") return ["closed", "resolved"].includes(s(c.status).toLowerCase()) || Boolean(c.closed_at);
        if (filter === "history") return Boolean(c.historical_case || c.derived || c.fallback);
        return true;
      })
      .sort((a: any, b: any) => {
        if (sort === "confidence") return n(b.confidence_score) - n(a.confidence_score);
        if (sort === "evidence") return n(b.evidence_count) - n(a.evidence_count);
        if (sort === "time") return String(b.updated_at || "").localeCompare(String(a.updated_at || ""));
        return n(b.risk_score) - n(a.risk_score);
      });
  }, [cases, filter, q, sort]);

  if (data.loading) return <main className="p-3 text-slate-100"><LoadingBlock /></main>;

  return (
    <main className="p-3 text-slate-100">
      <PageHeader
        eyebrow="الرئيسية / القضايا"
        title="مركز القضايا"
        action={<div className="flex flex-wrap items-center gap-2 text-xs"><Pill tone={live.status === "live" ? "emerald" : live.status === "reconnecting" ? "amber" : "slate"}>{live.label}</Pill><span className="text-slate-500">آخر تحديث: {fmt(lastUpdated || live.lastEventAt, locale)}</span><RouteLink href={`/${locale}/alerts`} tone="cyan">التنبيهات</RouteLink></div>}
      />

      <section className="mb-3 grid gap-2 md:grid-cols-5">
        <Stat label="القضايا" value={cases.length} />
        <Stat label="عالية" value={cases.filter((c: any) => n(c.risk_score) >= 75).length} tone="rose" />
        <Stat label="هجينة" value={cases.filter(isRealHybridCase).length} tone="violet" />
        <Stat label="لها استجابة" value={cases.filter((c: any) => (c.recommended_responses || []).length).length} tone="emerald" />
        <Stat label="الأدلة" value={cases.reduce((x: number, c: any) => x + n(c.evidence_count), 0)} />
      </section>

      <Card>
        <div className="mb-2 flex justify-end text-xs"><button onClick={() => setPageSize((x) => x + 100)} className="rounded-xl border border-white/10 px-3 py-1.5 font-black text-slate-200">تحميل المزيد</button></div>
        <div className="mb-3 grid gap-2 lg:grid-cols-[minmax(260px,1fr)_repeat(2,150px)]">
          <label className="relative">
            <Search className="pointer-events-none absolute right-3 top-2.5 h-4 w-4 text-slate-500" />
            <DataInput value={q} onChange={(e: any) => setQ(e.target.value)} placeholder="بحث في القضايا..." className="w-full pr-9" />
          </label>
          <DataSelect value={filter} onChange={(e: any) => setFilter(e.target.value)}>
            <option value="all">كل القضايا</option>
            <option value="high">عالية</option>
            <option value="hybrid">هجينة</option>
            <option value="network">شبكية</option>
            <option value="response">لها استجابة</option>
            <option value="closed">مغلقة</option>
            <option value="history">تاريخية</option>
          </DataSelect>
          <DataSelect value={sort} onChange={(e: any) => setSort(e.target.value)}>
            <option value="risk">الأعلى خطرًا</option>
            <option value="confidence">الثقة</option>
            <option value="evidence">الأدلة</option>
            <option value="time">آخر تحديث</option>
          </DataSelect>
        </div>

        <div className="overflow-hidden rounded-2xl border border-white/10">
          <table className="w-full text-right text-[11px]">
            <thead className="bg-white/[0.035] text-slate-400">
              <tr>
                <th className="px-3 py-2">القضية</th>
                <th className="px-3 py-2">الأصل / المؤشر</th>
                <th className="px-3 py-2">النوع</th>
                <th className="px-3 py-2">الخطر</th>
                <th className="px-3 py-2">الثقة</th>
                <th className="px-3 py-2">الجاهزية</th>
                <th className="px-3 py-2">الأدلة</th>
                <th className="px-3 py-2">الاستجابة</th>
                <th className="px-3 py-2">آخر تحديث</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c: any) => {
                const rs = responseSummary(c);
                const why = Array.isArray(c.why_opened) ? c.why_opened.slice(0, 3).join(" · ") : s(c.case_reason_ar || c.next_best_action_ar, "");
                return (
                  <tr key={c.id || c.case_id} className="border-t border-white/10 hover:bg-white/[0.04]">
                    <td className="px-3 py-2">
                      <Link href={`/${locale}/cases/${c.id || c.case_id}`} className="font-black text-slate-100 hover:text-cyan-100">{s(c.title_ar)}</Link>
                      <div className="mt-0.5 max-w-[520px] truncate text-[10px] text-slate-500">{why}</div>
                    </td>
                    <td className="px-3 py-2">
                      <div className="font-bold text-cyan-100">{targetValue(c)}</div>
                      <Pill tone={targetTone(c)}>{targetLabel(c)}</Pill>
                    </td>
                    <td className="px-3 py-2"><Pill tone={isRealHybridCase(c) ? "violet" : "cyan"}>{caseTypeLabelGuarded(c)}</Pill></td>
                    <td className="px-3 py-2"><Pill tone={scoreTone(c.risk_score)}>{n(c.risk_score)}</Pill></td>
                    <td className="px-3 py-2 min-w-[110px]"><Progress value={n(c.confidence_score)} /><span className="text-[10px] text-slate-500">{n(c.confidence_score)}%</span></td>
                    <td className="px-3 py-2 min-w-[110px]"><Progress value={n(c.readiness_score)} /><span className="text-[10px] text-slate-500">{n(c.readiness_score)}%</span></td>
                    <td className="px-3 py-2 font-black">{n(c.evidence_count)}<div className="text-[10px] text-slate-500">جهاز {n(c.host_groups)} · شبكة {n(c.network_groups)}</div></td>
                    <td className="px-3 py-2">
                      <div className="flex flex-wrap gap-1">
                        {rs.total ? <Pill tone="emerald">{rs.total} إجراء</Pill> : <Pill tone="slate">—</Pill>}
                        {rs.guarded ? <Pill tone="amber">اعتماد</Pill> : null}
                        {(c.recommended_responses || []).slice(0, 2).map((r: any, i: number) => <span key={i} className="text-[10px] text-slate-500">{actionLabel(r.action)}</span>)}
                      </div>
                    </td>
                    <td className="px-3 py-2 text-slate-500">{fmt(c.updated_at, locale)}</td>
                  </tr>
                );
              })}
              {!rows.length ? <tr><td colSpan={9} className="p-8 text-center text-slate-500">لا توجد قضايا مطابقة.</td></tr> : null}
            </tbody>
          </table>
        </div>
      </Card>
    </main>
  );
}
