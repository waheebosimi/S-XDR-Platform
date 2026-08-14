"use client";

import { useEffect, useMemo, useState } from "react";
import { useLiveEvents } from "@/hooks/useLiveEvents";

type AnyObj = Record<string, any>;

async function api(path: string) {
  const res = await fetch(path, { cache: "no-store" });
  const text = await res.text();
  let data: any = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!res.ok) throw new Error(data?.message || data?.detail || `${res.status}`);
  return data;
}

function arr(v: any): AnyObj[] {
  if (Array.isArray(v)) return v.filter((x) => x && typeof x === "object");
  for (const key of ["items", "actions", "response", "data"]) {
    if (Array.isArray(v?.[key])) return v[key];
  }
  return [];
}

function s(v: any, fallback = "—") {
  if (v === null || v === undefined || v === "") return fallback;
  return String(v);
}

function fmt(v: any) {
  if (!v) return "—";
  const d = new Date(String(v));
  if (Number.isNaN(d.getTime())) return String(v);
  return new Intl.DateTimeFormat("ar", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }).format(d);
}

function actionLabel(v: any) {
  const key = String(v || "").toLowerCase();
  const map: Record<string, string> = {
    block_ip: "حظر عنوان IP",
    unblock_ip: "رفع حظر IP",
    isolate_endpoint: "عزل أصل",
    unisolate_endpoint: "رفع العزل",
    add_watchlist: "إضافة للمراقبة",
    remove_watchlist: "إزالة من المراقبة",
    apply_recommendation: "تطبيق توصية",
    approve: "اعتماد",
    reject: "رفض",
    execute: "تنفيذ",
    rollback: "تراجع",
  };
  return map[key] || s(v);
}

function resultLabel(v: any) {
  const key = String(v || "").toLowerCase();
  const map: Record<string, string> = {
    success: "نجح",
    executed: "منفذ",
    failed: "فشل",
    error: "خطأ",
    denied: "مرفوض",
    approval_required: "يتطلب اعتمادًا",
    not_executed: "لم ينفذ",
  };
  return map[key] || s(v);
}

export default function AuditPage() {
  const [home, setHome] = useState<AnyObj>({});
  const [events, setEvents] = useState<AnyObj>({});
  const [summary, setSummary] = useState<AnyObj>({});
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState("");
  const [filters, setFilters] = useState({ actor: "", action: "", source: "", result: "", case_id: "" });
  const [limit, setLimit] = useState(120);

  async function load() {
    setError("");
    const [h, ev, sum] = await Promise.allSettled([
      api("/api/overview/home"),
      api(`/api/audit/events?limit=${limit}`),
      api("/api/audit/summary"),
    ]);
    if (h.status === "fulfilled") setHome(h.value);
    if (ev.status === "fulfilled") setEvents(ev.value);
    if (sum.status === "fulfilled") setSummary(sum.value);
    setLastUpdated(new Date().toISOString());
    const failed = [h, ev, sum].filter((x) => x.status === "rejected").length;
    if (failed) setError(`بعض مصادر التدقيق غير متوفرة حاليًا (${failed}).`);
  }

  useEffect(() => {
    load();
  }, [limit]);

  const live = useLiveEvents({
    types: ["audit_event_created", "response_updated", "watchlist_updated"],
    onEvent: load,
    onFallback: load,
    fallbackMs: 30000,
  });

  const rows = useMemo(() => {
    const out: AnyObj[] = [];
    for (const item of arr(home.actions)) {
      out.push({
        time: item.created_at || item.executed_at || item.updated_at,
        actor: item.details?.actor || item.actor || item.executed_by,
        action: item.kind || item.action,
        target: item.target || item.target_value,
        result: item.result || item.status,
        case_id: item.details?.case_id || item.case_id,
        source: "إجراءات الاستجابة",
      });
    }
    for (const item of arr(events)) out.push(item);
    return out
      .filter((row) => Object.entries(filters).every(([k, v]) => !v.trim() || s(row[k]).toLowerCase().includes(v.toLowerCase())))
      .sort((a, b) => String(b.time || "").localeCompare(String(a.time || "")))
      .slice(0, limit);
  }, [home, events, filters, limit]);

  return (
    <main dir="rtl" className="min-h-screen bg-[#050713] p-5 text-slate-100">
      <header className="mb-4 border-b border-white/10 pb-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <div className="text-xs text-slate-500">الرئيسية / التدقيق</div>
            <h1 className="mt-1 text-3xl font-black">سجل التدقيق</h1>
          </div>
          <button onClick={load} className="rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-3 py-2 text-xs font-black text-cyan-100">تحديث</button>
        </div>
        <div className="mt-3 flex flex-wrap gap-2 text-xs">
          <span className={`rounded-full border px-3 py-1 font-black ${live.status === "live" ? "border-emerald-400/30 bg-emerald-500/10 text-emerald-100" : "border-amber-400/30 bg-amber-500/10 text-amber-100"}`}>{live.label}</span>
          <span className="rounded-full border border-white/10 px-3 py-1 text-slate-400">آخر تحديث: {fmt(lastUpdated || live.lastEventAt)}</span>
        </div>
        {error ? <div className="mt-3 rounded-2xl border border-amber-400/30 bg-amber-500/10 p-3 text-sm text-amber-100">{error}</div> : null}
      </header>

      <section className="rounded-2xl border border-white/10 bg-[#080b17]/85 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-black">الأحداث المتاحة</div>
          <div className="text-xs text-slate-500">الإجمالي: {s(summary.total, "0")}</div>
        </div>
        <div className="mb-3 grid gap-2 md:grid-cols-5">
          {(["actor", "action", "source", "result", "case_id"] as const).map((key) => (
            <input key={key} value={filters[key]} onChange={(e) => setFilters((x) => ({ ...x, [key]: e.target.value }))} placeholder={{ actor: "المستخدم", action: "الإجراء", source: "المصدر", result: "النتيجة", case_id: "القضية" }[key]} className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-xs outline-none" />
          ))}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-right text-xs">
            <thead className="text-slate-500"><tr><th className="py-2">الوقت</th><th>المستخدم</th><th>الإجراء</th><th>الهدف</th><th>النتيجة</th><th>القضية</th><th>المصدر</th></tr></thead>
            <tbody>
              {rows.map((row, idx) => (
                <tr key={idx} className="border-t border-white/10">
                  <td className="py-3">{fmt(row.time)}</td>
                  <td>{s(row.actor, "غير متوفر حاليًا")}</td>
                  <td className="font-black text-cyan-100">{actionLabel(row.action)}</td>
                  <td>{s(row.target)}</td>
                  <td>{resultLabel(row.result)}</td>
                  <td>{s(row.case_id)}</td>
                  <td className="text-slate-400">{s(row.source)}</td>
                </tr>
              ))}
              {!rows.length ? <tr><td colSpan={7} className="py-8 text-center text-slate-500">لا توجد أحداث تدقيق متاحة من المصادر الحالية.</td></tr> : null}
            </tbody>
          </table>
        </div>
        {rows.length >= limit ? <div className="mt-3 text-center"><button onClick={() => setLimit((x) => x + 120)} className="rounded-xl border border-white/10 px-4 py-2 text-xs font-black text-slate-200">تحميل المزيد</button></div> : null}
      </section>
    </main>
  );
}
