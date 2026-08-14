"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronUp, Search } from "lucide-react";

type AnyObj = Record<string, any>;

type SortKey = "severity" | "count" | "time" | "signal";

type Filters = {
  q: string;
  source: string;
  classType: string;
  severityMin: string;
  hasCase: string;
};

function arr(v: any): any[] {
  if (Array.isArray(v)) return v;
  if (typeof v === "string") return v.split(/[،,\s]+/).filter(Boolean);
  if (v && typeof v === "object") return Object.values(v);
  return [];
}

function s(v: any, f = "—") {
  return v === undefined || v === null || v === "" ? f : String(v);
}

function isNetworkObservedAlert(g: AnyObj) {
  return [g.target, g.asset, g.agent, g.asset_display, g.raw_asset]
    .map((x) => String(x || "").trim().toLowerCase())
    .includes("network-observed");
}

function n(v: any) {
  const x = Number(v);
  return Number.isFinite(x) ? x : 0;
}

function fmt(v: any, locale = "ar") {
  try {
    return v ? new Intl.DateTimeFormat(locale, { dateStyle: "short", timeStyle: "short" }).format(new Date(v)) : "—";
  } catch {
    return "—";
  }
}

function Pill({ children, tone = "slate", className = "" }: { children: React.ReactNode; tone?: string; className?: string }) {
  const m: AnyObj = {
    cyan: "border-cyan-400/30 bg-cyan-500/10 text-cyan-100",
    amber: "border-amber-400/30 bg-amber-500/10 text-amber-100",
    rose: "border-rose-400/30 bg-rose-500/10 text-rose-100",
    emerald: "border-emerald-400/30 bg-emerald-500/10 text-emerald-100",
    violet: "border-violet-400/30 bg-violet-500/10 text-violet-100",
    slate: "border-white/10 bg-white/[0.04] text-slate-300",
  };
  return <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-bold ${m[tone] || m.slate} ${className}`}>{children}</span>;
}

function Stat({ label, value }: { label: string; value: any }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-[#080b17]/80 p-3">
      <div className="text-2xl font-black text-slate-100">{n(value)}</div>
      <div className="mt-1 text-[11px] text-slate-500">{label}</div>
    </div>
  );
}

function Info({ label, value }: { label: string; value: any }) {
  return (
    <div className="rounded-xl border border-white/10 bg-black/10 p-2">
      <div className="text-[10px] text-slate-500">{label}</div>
      <div className="mt-1 text-[11px] leading-5 text-slate-300">{s(value)}</div>
    </div>
  );
}

function sourceLabel(v: string) {
  const x = String(v || "").toLowerCase();
  if (x === "suricata") return "Suricata";
  if (x === "wazuh") return "Wazuh";
  return x ? x.toUpperCase() : "—";
}

function sourceTone(v: string) {
  const x = String(v || "").toLowerCase();
  if (x === "suricata") return "cyan";
  if (x === "wazuh") return "emerald";
  return "slate";
}

function severityTone(sev: number) {
  if (sev >= 8) return "rose";
  if (sev >= 6) return "amber";
  if (sev >= 4) return "cyan";
  return "slate";
}

function signalNoise(g: AnyObj) {
  const sVal = n(g.signal_score ?? g.signal ?? g.signal_percent ?? 0);
  const nVal = n(g.noise_score ?? g.noise ?? g.noise_percent ?? 0);
  return { signal: sVal, noise: nVal, total: Math.max(sVal + nVal, 1) };
}

function thBase(extra = "") {
  return `px-4 py-3 align-top text-right text-[11px] font-bold text-slate-300 ${extra}`;
}

function FilterSelect({ value, onChange, options }: { value: string; onChange: (v: string) => void; options: [string, string][] }) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value)} className="mt-1 w-full rounded-lg border border-white/10 bg-[#0b1020] px-2 py-1 text-[10px] text-slate-300 outline-none">
      {options.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
    </select>
  );
}

function SortButton({ active, direction, onClick }: { active: boolean; direction: "asc" | "desc"; onClick: () => void }) {
  return (
    <button onClick={onClick} className={`mt-1 inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[10px] ${active ? "border-cyan-400/25 bg-cyan-500/10 text-cyan-100" : "border-white/10 bg-white/[0.03] text-slate-400"}`}>
      <span>{direction === "desc" ? "تنازلي" : "تصاعدي"}</span>
      {direction === "desc" ? <ChevronDown className="h-3 w-3" /> : <ChevronUp className="h-3 w-3" />}
    </button>
  );
}

export function AlertsExplorerLive({ locale = "ar" }: { locale?: string }) {
  const [payload, setPayload] = useState<AnyObj | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [filters, setFilters] = useState<Filters>({ q: "", source: "all", classType: "all", severityMin: "0", hasCase: "all" });
  const [sortKey, setSortKey] = useState<SortKey>("severity");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");

  async function load() {
    const r = await fetch("/api/alerts/workbench", { cache: "no-store" }).then((x) => (x.ok ? x.json() : {})).catch(() => ({}));
    setPayload(r);
  }

  useEffect(() => {
    load();
    // Phase 12: live refresh is opt-in to avoid slowing alert exploration.
    if (process.env.NEXT_PUBLIC_SXDR_ALERTS_LIVE_REFRESH !== "1") return;
    const t = setInterval(load, 60000);
    return () => clearInterval(t);
  }, []);

  const groups = arr(payload?.groups || payload?.items);

  const rows = useMemo(() => {
    const filtered = groups.filter((g: AnyObj) => {
      const query = filters.q.trim().toLowerCase();
      const text = JSON.stringify(g).toLowerCase();
      const sev = n(g.severity);
      const classes = arr(g.classification).map((x) => String(x).toLowerCase());
      const src = String(g.source || "").toLowerCase();
      const classType = g.is_hybrid || classes.includes("hybrid") ? "hybrid" : src === "suricata" || classes.includes("network") ? "network" : "host";

      if (query && !text.includes(query)) return false;
      if (filters.source !== "all" && src !== filters.source) return false;
      if (filters.classType !== "all" && classType !== filters.classType) return false;
      if (sev < n(filters.severityMin)) return false;
      if (filters.hasCase === "yes" && !(g.case_id || g.has_case || classes.includes("case"))) return false;
      if (filters.hasCase === "no" && (g.case_id || g.has_case || classes.includes("case"))) return false;
      return true;
    });

    const sorted = [...filtered].sort((a: AnyObj, b: AnyObj) => {
      const dir = sortDir === "asc" ? 1 : -1;
      if (sortKey === "time") return dir * String(a.last_seen || a.timestamp || "").localeCompare(String(b.last_seen || b.timestamp || ""));
      if (sortKey === "count") return dir * (n(a.count || a.event_count) - n(b.count || b.event_count));
      if (sortKey === "signal") return dir * (signalNoise(a).signal - signalNoise(b).signal);
      return dir * (n(a.severity) - n(b.severity));
    });

    return sorted;
  }, [groups, filters, sortKey, sortDir]);

  const summary = useMemo(() => {
    const totalEvents = rows.reduce((acc, g) => acc + n(g.count || g.event_count), 0);
    const high = rows.filter((g) => n(g.severity) >= 7).length;
    const hybrid = rows.filter((g) => g.is_hybrid || arr(g.classification).map((x) => String(x).toLowerCase()).includes("hybrid")).length;
    const wazuh = rows.filter((g) => String(g.source || "").toLowerCase() === "wazuh").length;
    const suricata = rows.filter((g) => String(g.source || "").toLowerCase() === "suricata").length;
    return { groups: rows.length, totalEvents, high, hybrid, wazuh, suricata };
  }, [rows]);

  function toggleSort(next: SortKey) {
    if (sortKey === next) {
      setSortDir((d) => (d === "desc" ? "asc" : "desc"));
      return;
    }
    setSortKey(next);
    setSortDir(next === "time" ? "desc" : "desc");
  }

  return (
    <main dir="rtl" className="min-h-screen bg-[#050713] px-5 py-4 text-slate-100">
      <header className="mb-4 rounded-3xl border border-white/10 bg-[#080b17]/80 px-5 py-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <div className="text-xs text-slate-500">الرئيسية / التنبيهات</div>
            <h1 className="mt-1 text-3xl font-black">مستكشف التنبيهات</h1>
          </div>
          <div className="text-xs text-slate-500">آخر تحديث: {fmt(payload?.generated_at, locale)}</div>
        </div>
      </header>

      <section className="mb-4 grid gap-3 md:grid-cols-6">
        <Stat label="المجموعات" value={summary.groups} />
        <Stat label="إجمالي الأحداث" value={summary.totalEvents} />
        <Stat label="عالي" value={summary.high} />
        <Stat label="هجين" value={summary.hybrid} />
        <Stat label="Wazuh" value={summary.wazuh} />
        <Stat label="Suricata" value={summary.suricata} />
      </section>

      <section className="overflow-hidden rounded-3xl border border-white/10 bg-[#080b17]/80 shadow-[0_20px_60px_rgba(0,0,0,0.18)]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 px-4 py-3">
          <div>
            <div className="text-sm font-black text-slate-100">الجدول التشغيلي</div>
            <div className="text-[11px] text-slate-500">{rows.length} مجموعة بعد التصفية الحالية</div>
          </div>
          <div className="relative w-full max-w-md">
            <Search className="pointer-events-none absolute right-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              value={filters.q}
              onChange={(e) => setFilters((f) => ({ ...f, q: e.target.value }))}
              placeholder="بحث داخل الجدول: أصل، قاعدة، IP أو عنوان"
              className="w-full rounded-2xl border border-white/10 bg-white/[0.03] py-2 pl-3 pr-10 text-xs text-slate-200 outline-none placeholder:text-slate-500"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[1120px] text-right text-[11px]">
            <thead className="sticky top-0 z-10 bg-[#0a101d]">
              <tr className="border-b border-white/10 align-top">
                <th className={thBase("min-w-[360px]")}>
                  <div>التنبيه</div>
                  <div className="mt-1 text-[10px] font-normal text-slate-500">العنوان المختصر والوصف التشغيلي</div>
                </th>
                <th className={thBase("min-w-[140px]")}>
                  <div>الأصل / النوع</div>
                  <FilterSelect value={filters.classType} onChange={(v) => setFilters((f) => ({ ...f, classType: v }))} options={[["all", "الكل"], ["host", "جهاز"], ["network", "شبكة"], ["hybrid", "هجين"]]} />
                </th>
                <th className={thBase("min-w-[120px]")}>
                  <div>المصدر</div>
                  <FilterSelect value={filters.source} onChange={(v) => setFilters((f) => ({ ...f, source: v }))} options={[["all", "الكل"], ["wazuh", "Wazuh"], ["suricata", "Suricata"]]} />
                </th>
                <th className={thBase("min-w-[130px]")}>
                  <div>Signal / Noise</div>
                  <SortButton active={sortKey === "signal"} direction={sortDir} onClick={() => toggleSort("signal")} />
                </th>
                <th className={thBase("min-w-[120px]")}>
                  <div>الشدة</div>
                  <div className="flex items-center gap-2">
                    <div className="min-w-[80px] flex-1"><FilterSelect value={filters.severityMin} onChange={(v) => setFilters((f) => ({ ...f, severityMin: v }))} options={[["0", "الكل"], ["3", "3+"], ["5", "5+"], ["7", "7+"]]} /></div>
                    <SortButton active={sortKey === "severity"} direction={sortDir} onClick={() => toggleSort("severity")} />
                  </div>
                </th>
                <th className={thBase("min-w-[110px]")}>
                  <div>العدد</div>
                  <SortButton active={sortKey === "count"} direction={sortDir} onClick={() => toggleSort("count")} />
                </th>
                <th className={thBase("min-w-[150px]")}>
                  <div>آخر ظهور</div>
                  <SortButton active={sortKey === "time"} direction={sortDir} onClick={() => toggleSort("time")} />
                </th>
                <th className={thBase("min-w-[130px]")}>
                  <div>القضية</div>
                  <FilterSelect value={filters.hasCase} onChange={(v) => setFilters((f) => ({ ...f, hasCase: v }))} options={[["all", "الكل"], ["yes", "له قضية"], ["no", "بدون قضية"]]} />
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((g: AnyObj, i: number) => {
                const id = s(g.id || g.key || `${g.title_ar}-${i}`);
                const sev = n(g.severity);
                const classes = arr(g.classification).map((x) => String(x).toLowerCase());
                const networkContext = isNetworkObservedAlert(g);
                const asset = networkContext ? "ملاحظة شبكة غير منسوبة" : s(g.target || g.asset || g.agent);
                const { signal, noise, total } = signalNoise(g);
                const signalPct = Math.max(0, Math.min(100, Math.round((signal / total) * 100)));
                const hasCase = Boolean(g.case_id || g.has_case || classes.includes("case"));
                const classType = networkContext ? "سياق شبكة" : g.is_hybrid || classes.includes("hybrid") ? "هجين" : String(g.source).toLowerCase() === "suricata" ? "شبكة" : "جهاز";
                return (
                  <>
                    <tr key={id} onClick={() => setOpen(open === id ? null : id)} className="cursor-pointer border-t border-white/8 transition-colors hover:bg-white/[0.035]">
                      <td className="px-4 py-3">
                        <div className="font-black text-slate-100">{s(g.title_ar || g.title || g.rule)}</div>
                        <div className="mt-1 max-w-[520px] truncate text-[10px] text-slate-500">{s(g.original_title || g.rule || g.raw_rule || g.why_ar)}</div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-bold text-cyan-100">{asset}</div>
                        <div className="mt-1"><Pill tone={classType === "هجين" ? "violet" : classType === "شبكة" ? "cyan" : classType === "سياق شبكة" ? "slate" : "emerald"}>{classType}</Pill></div>
                      </td>
                      <td className="px-4 py-3"><Pill tone={sourceTone(s(g.source, "").toLowerCase())}>{sourceLabel(s(g.source, ""))}</Pill></td>
                      <td className="px-4 py-3">
                        <div className="mb-1 flex items-center justify-between text-[10px] text-slate-400"><span>S {signal}</span><span>N {noise}</span></div>
                        <div className="h-2 w-full overflow-hidden rounded-full bg-white/[0.05]">
                          <div className="h-full rounded-full bg-gradient-to-r from-cyan-400 to-emerald-400" style={{ width: `${signalPct}%` }} />
                        </div>
                      </td>
                      <td className="px-4 py-3"><Pill tone={severityTone(sev)} className="px-2.5 py-1 text-[11px]">{sev}</Pill></td>
                      <td className="px-4 py-3 font-black text-slate-100">{n(g.count || g.event_count)}</td>
                      <td className="px-4 py-3 text-slate-400">{fmt(g.last_seen || g.timestamp, locale)}</td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-1">
                          {hasCase ? <Pill tone="amber">له قضية</Pill> : <Pill tone="slate">بدون</Pill>}
                          {g.is_hybrid || classes.includes("hybrid") ? <Pill tone="violet">Hybrid</Pill> : null}
                        </div>
                      </td>
                    </tr>
                    {open === id ? (
                      <tr className="border-t border-cyan-400/20 bg-cyan-500/[0.04]">
                        <td colSpan={8} className="p-4">
                          <div className="grid gap-2 md:grid-cols-4">
                            <Info label="الفئة" value={g.category_ar || g.category || "—"} />
                            <Info label="العلاقة" value={g.relationship_ar || g.relationship || "—"} />
                            <Info label="لماذا مهم؟" value={g.why_ar || g.reason_ar || "—"} />
                            <Info label="الإجراء المقترح" value={g.recommended_action_ar || g.action_ar || "—"} />
                          </div>
                          <div className="mt-3 overflow-hidden rounded-2xl border border-white/10">
                            <table className="w-full text-right text-[10px]">
                              <thead className="bg-white/[0.04] text-slate-500">
                                <tr>
                                  <th className="px-3 py-2">الوقت</th>
                                  <th className="px-3 py-2">المصدر</th>
                                  <th className="px-3 py-2">العنوان</th>
                                  <th className="px-3 py-2">IP</th>
                                </tr>
                              </thead>
                              <tbody>
                                {arr(g.events || g.samples).slice(0, 5).map((e: AnyObj, idx: number) => (
                                  <tr key={idx} className="border-t border-white/10">
                                    <td className="px-3 py-2">{fmt(e.timestamp || e.time, locale)}</td>
                                    <td className="px-3 py-2">{s(e.source || g.source)}</td>
                                    <td className="px-3 py-2">{s(e.title_ar || e.rule || g.title_ar)}</td>
                                    <td className="px-3 py-2 font-mono">{s(e.src_ip || e.dest_ip || e.ip)}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                          <div className="mt-3 flex flex-wrap gap-2">
                            {networkContext ? (
                              <span className="rounded-xl border border-white/10 px-3 py-1.5 text-[10px] text-slate-400">سياق شبكة</span>
                            ) : (
                              <Link className="rounded-xl border border-cyan-400/30 px-3 py-1.5 text-[10px] text-cyan-100" href={`/${locale}/endpoints/${encodeURIComponent(s(g.target || g.asset || g.agent, ""))}`}>الأصل</Link>
                            )}
                            <Link className="rounded-xl border border-white/10 px-3 py-1.5 text-[10px]" href={`/${locale}/search?q=${encodeURIComponent(s(g.target || g.asset || g.rule, ""))}`}>بحث</Link>
                            {g.case_id ? <Link className="rounded-xl border border-amber-400/30 px-3 py-1.5 text-[10px] text-amber-100" href={`/${locale}/cases/${g.case_id}`}>فتح القضية</Link> : null}
                          </div>
                        </td>
                      </tr>
                    ) : null}
                  </>
                );
              })}
              {!rows.length ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-slate-500">لا توجد تنبيهات مطابقة للفلاتر الحالية.</td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  );
}

export default AlertsExplorerLive;
