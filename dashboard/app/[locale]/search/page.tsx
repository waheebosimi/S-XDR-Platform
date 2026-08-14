"use client";

import { useEffect, useMemo, useState } from "react";
import { targetDisplayValue, targetTypeLabel } from "@/lib/sxdr/ops-contract";

type AnyObj = Record<string, any>;

function s(v: any, fallback = "—") {
  if (v === null || v === undefined || v === "") return fallback;
  return String(v);
}

function n(v: any) {
  const x = Number(v);
  return Number.isFinite(x) ? x : 0;
}

async function getJson(url: string) {
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

function pill(text: string, tone = "default") {
  const cls =
    tone === "danger"
      ? "border-rose-400/30 bg-rose-500/10 text-rose-100"
      : tone === "ok"
      ? "border-emerald-400/30 bg-emerald-500/10 text-emerald-100"
      : tone === "cyan"
      ? "border-cyan-400/30 bg-cyan-500/10 text-cyan-100"
      : "border-white/10 bg-white/[0.04] text-slate-300";
  return <span className={`inline-flex rounded-full border px-2 py-1 text-[11px] font-bold ${cls}`}>{text}</span>;
}

export default function SearchPage({ params }: { params: { locale: string } }) {
  const locale = params?.locale || "ar";
  const [q, setQ] = useState("");
  const [source, setSource] = useState("");
  const [linked, setLinked] = useState("all");
  const [asset, setAsset] = useState("");
  const [minRisk, setMinRisk] = useState("0");
  const [data, setData] = useState<AnyObj | null>(null);
  const [live, setLive] = useState<AnyObj | null>(null);
  const [loading, setLoading] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [error, setError] = useState("");

  const searchUrl = useMemo(() => {
    const p = new URLSearchParams();
    p.set("period", "7d");
    p.set("limit", "200");
    if (q.trim()) p.set("q", q.trim());
    if (source) p.set("source", source);
    if (linked !== "all") p.set("linked", linked);
    if (asset.trim()) p.set("asset", asset.trim());
    if (minRisk) p.set("min_risk", minRisk);
    return `/api/operations/search?${p.toString()}`;
  }, [q, source, linked, asset, minRisk]);

  async function load() {
    setLoading(true);
    setError("");
    try {
      const [searchData, liveData] = await Promise.all([
        getJson(searchUrl),
        getJson("/api/operations/live?period=7d&limit=8"),
      ]);
      setData(searchData);
      setLive(liveData);
    } catch (e: any) {
      setError(e?.message || "تعذر تحميل بيانات البحث.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchUrl]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(load, 15000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoRefresh, searchUrl]);

  const items = data?.items || [];
  const summary = data?.summary || {};
  const liveSummary = live?.summary || {};
  const visibleItems = items.filter((x: AnyObj) => !x.is_system_component && x.entity_group !== "system_component");
  const shownCases = Math.max(n(summary.matching_cases), n(summary.linked ? 1 : 0), n(liveSummary.cases));

  return (
    <main dir={locale === "ar" ? "rtl" : "ltr"} className="space-y-4 p-6 text-slate-100">
      <section className="rounded-3xl border border-white/10 bg-white/[0.025] p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="text-xs font-bold text-slate-500">الرئيسية / البحث</div>
            <h1 className="mt-2 text-2xl font-black">مستكشف التحقيق المتقدم</h1>
            <p className="mt-2 max-w-3xl text-sm leading-7 text-slate-400">
              بحث تشغيلي داخل التنبيهات والقضايا الحالية مع تمييز التنبيهات المرتبطة وغير المرتبطة بالقضايا. لا ينفذ هذا المستكشف أي إجراء استجابة.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => setAutoRefresh((x) => !x)}
              className="rounded-2xl border border-white/10 bg-white/[0.04] px-4 py-2 text-xs font-black hover:bg-white/[0.07]"
            >
              {autoRefresh ? "تحديث تلقائي: مفعل" : "تحديث تلقائي: متوقف"}
            </button>
            <button
              onClick={load}
              className="rounded-2xl border border-cyan-400/30 bg-cyan-500/10 px-4 py-2 text-xs font-black text-cyan-100 hover:bg-cyan-500/15"
            >
              تحديث الآن
            </button>
          </div>
        </div>
      </section>

      <section className="grid gap-3 md:grid-cols-6">
        {[
	          ["القضايا", shownCases],
          ["التنبيهات", liveSummary.alerts],
          ["مرتبطة", liveSummary.linked_alerts],
          ["غير مرتبطة", liveSummary.unlinked_alerts],
          ["عالية", liveSummary.high_alerts],
          ["عالية غير مرتبطة", liveSummary.high_unlinked_alerts],
        ].map(([k, v]) => (
          <div key={String(k)} className="rounded-2xl border border-white/10 bg-white/[0.025] p-4">
            <div className="text-xs font-bold text-slate-500">{k}</div>
            <div className="mt-2 text-2xl font-black text-cyan-100">{s(v, "0")}</div>
          </div>
        ))}
      </section>

      <section className="rounded-3xl border border-white/10 bg-white/[0.025] p-4">
        <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_160px_160px_160px_120px]">
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="ابحث باسم الأصل، القاعدة، التنبيه، أو case_id..."
            className="rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none focus:border-cyan-400/40"
          />
          <input
            value={asset}
            onChange={(e) => setAsset(e.target.value)}
            placeholder="الأصل"
            className="rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none focus:border-cyan-400/40"
          />
          <select value={source} onChange={(e) => setSource(e.target.value)} className="rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none">
            <option value="">كل المصادر</option>
            <option value="wazuh">Wazuh</option>
            <option value="suricata">Suricata</option>
          </select>
          <select value={linked} onChange={(e) => setLinked(e.target.value)} className="rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none">
            <option value="all">الكل</option>
            <option value="linked">مرتبطة بقضية</option>
            <option value="unlinked">غير مرتبطة</option>
          </select>
          <select value={minRisk} onChange={(e) => setMinRisk(e.target.value)} className="rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none">
            <option value="0">كل الخطر</option>
            <option value="50">50+</option>
            <option value="75">75+</option>
            <option value="90">90+</option>
          </select>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <div>
	            النتائج: <span className="font-black text-slate-100">{s(summary.returned === undefined ? visibleItems.length : Math.min(visibleItems.length, n(summary.returned)), "0")}</span> /{" "}
            <span className="font-black text-slate-100">{s(summary.total_matches, "0")}</span>
          </div>
          <div className="flex gap-2">
            {pill(`مرتبطة: ${s(summary.linked, "0")}`, "ok")}
            {pill(`غير مرتبطة: ${s(summary.unlinked, "0")}`, "default")}
            {loading ? pill("جاري التحميل", "cyan") : null}
            {error ? pill(error, "danger") : null}
          </div>
        </div>
      </section>

      <section className="overflow-x-auto rounded-3xl border border-white/10 bg-white/[0.025]">
        <table className="w-full min-w-[980px] text-right text-xs">
          <thead className="border-b border-white/10 bg-white/[0.035] text-slate-400">
            <tr>
              <th className="px-4 py-3">التنبيه</th>
              <th className="px-4 py-3">الأصل</th>
              <th className="px-4 py-3">المصدر</th>
              <th className="px-4 py-3">الخطر</th>
              <th className="px-4 py-3">الأحداث</th>
              <th className="px-4 py-3">القضية</th>
              <th className="px-4 py-3">آخر ظهور</th>
            </tr>
          </thead>
          <tbody>
	            {visibleItems.length === 0 ? (
	              <tr><td colSpan={7} className="p-8 text-center text-sm text-slate-500">لا توجد نتائج مطابقة للبحث الحالي.</td></tr>
	            ) : (
	              visibleItems.map((x: AnyObj) => (
                <tr key={s(x.id) + s(x.case_id)} className="border-b border-white/5 hover:bg-white/[0.025]">
                  <td className="px-4 py-3">
                    <div className="max-w-[360px] truncate font-black text-slate-100">{s(x.title_ar)}</div>
                    <div className="mt-1 max-w-[360px] truncate text-[11px] text-slate-500">{s(x.id)}</div>
                  </td>
	                  <td className="px-4 py-3"><div className="font-bold text-cyan-100">{targetDisplayValue(x)}</div><div className="mt-1 text-[10px] text-slate-500">{targetTypeLabel(x)}</div></td>
                  <td className="px-4 py-3">{pill(s(x.source), String(x.source).toLowerCase() === "wazuh" ? "ok" : "cyan")}</td>
                  <td className={n(x.risk_score) >= 75 ? "px-4 py-3 font-black text-rose-200" : "px-4 py-3 font-black text-slate-200"}>{s(x.risk_score, "0")}</td>
                  <td className="px-4 py-3">{s(x.count, "0")}</td>
                  <td className="px-4 py-3">
                    {x.case_id ? (
                      <a href={`/${locale}/cases/${encodeURIComponent(x.case_id)}`} className="font-black text-cyan-200 hover:underline">
                        فتح القضية
                      </a>
                    ) : (
                      <span className="text-slate-500">غير مرتبطة</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-slate-400">{s(x.last_seen)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </section>
    </main>
  );
}
