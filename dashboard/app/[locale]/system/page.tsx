"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { useLiveEvents } from "@/hooks/useLiveEvents";

type AnyObj = Record<string, any>;

async function api(path: string, signal?: AbortSignal) {
  const res = await fetch(path, { cache: "no-store", signal });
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

function n(v: any) {
  const x = Number(v);
  return Number.isFinite(x) ? x : 0;
}

function fmt(v: any) {
  if (!v) return "—";
  const d = new Date(String(v));
  if (Number.isNaN(d.getTime())) return String(v);
  return new Intl.DateTimeFormat("ar", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }).format(d);
}

function Card({ label, value, hint, ok }: { label: string; value: string; hint?: string; ok?: boolean }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-[#080b17]/85 p-4">
      <div className="text-xs font-bold text-slate-500">{label}</div>
      <div className={`mt-2 text-2xl font-black ${ok === false ? "text-amber-100" : ok ? "text-emerald-100" : "text-cyan-100"}`}>{value}</div>
      {hint ? <div className="mt-2 text-xs leading-6 text-slate-500">{hint}</div> : null}
    </div>
  );
}

export default function SystemPage({ params }: { params: { locale: string } }) {
  const locale = params.locale === "en" ? "en" : "ar";
  const [health, setHealth] = useState<AnyObj>({});
  const [fresh, setFresh] = useState<AnyObj>({});
  const [snapshot, setSnapshot] = useState<AnyObj>({});
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState("");
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    abortRef.current = new AbortController();
    const signal = abortRef.current.signal;
    setError("");
    const [h, f, s] = await Promise.allSettled([
      api("/api/system/health", signal),
      api("/api/operations/runtime/freshness?period=7d&limit=300", signal),
      api("/api/operations/snapshot?period=7d&limit=120", signal),
    ]);
    if (signal.aborted) return;
    if (h.status === "fulfilled") setHealth(h.value);
    if (f.status === "fulfilled") setFresh(f.value);
    if (s.status === "fulfilled") setSnapshot(s.value);
    setLastUpdated(new Date().toISOString());
    const failed = [h, f, s].filter((x) => x.status === "rejected").length;
    if (failed) setError(`تعذر تحميل بعض حالات النظام (${failed}).`);
  }, []);

  useEffect(() => {
    load();
    return () => abortRef.current?.abort();
  }, [load]);

  const live = useLiveEvents({
    types: ["system_health_changed", "heartbeat"],
    onEvent: load,
    onFallback: load,
    fallbackMs: 30000,
  });

  const connectors = health.connectors || {};
  const redisOk = Boolean(health.redis?.ok);
  const wazuhOk = Boolean(connectors.wazuh?.ok);
  const suricataOk = Boolean(connectors.suricata?.ok);
  const cacheStatus = snapshot?.cache?.status || fresh?.cache?.status || "غير متوفر حاليًا";

  return (
    <main dir="rtl" className="min-h-screen bg-[#050713] p-5 text-slate-100">
      <header className="mb-4 border-b border-white/10 pb-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <div className="text-xs text-slate-500">الرئيسية / صحة النظام</div>
            <h1 className="mt-1 text-3xl font-black">صحة النظام</h1>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <span className={`rounded-full border px-3 py-2 font-black ${live.status === "live" ? "border-emerald-400/30 bg-emerald-500/10 text-emerald-100" : "border-amber-400/30 bg-amber-500/10 text-amber-100"}`}>{live.label}</span>
            <span className="rounded-xl border border-white/10 px-3 py-2 text-slate-400">آخر تحديث: {fmt(lastUpdated || live.lastEventAt)}</span>
            <button onClick={load} className="rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-3 py-2 font-black text-cyan-100">تحديث يدوي</button>
          </div>
        </div>
        {error ? <div className="mt-3 rounded-2xl border border-amber-400/30 bg-amber-500/10 p-3 text-sm text-amber-100">{error}</div> : null}
      </header>

      <section className="mb-4 grid gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Card label="Core API" value={health.status === "healthy" ? "سليم" : "يحتاج فحص"} hint={fmt(health.generated_at)} ok={health.status === "healthy"} />
        <Card label="Core Worker" value={fresh.status ? "نشط" : "غير مؤكد"} hint={String(fresh.status || "من بيانات الجاهزية")} ok={Boolean(fresh.status)} />
        <Card label="Redis" value={redisOk ? "متصل" : "غير متصل"} hint={health.redis?.prefix ? `prefix: ${health.redis.prefix}` : undefined} ok={redisOk} />
        <Card label="Wazuh" value={wazuhOk ? "متصل" : "يحتاج فحص"} hint={`${n(connectors.wazuh?.cached_events)} حدث مخزن`} ok={wazuhOk} />
        <Card label="Suricata" value={suricataOk ? "متصل" : "يحتاج فحص"} hint={`${n(connectors.suricata?.security_alerts)} تنبيه أمني`} ok={suricataOk} />
        <Card label="الكاش" value={String(cacheStatus)} hint="يعرض فقط إذا وفرته مسارات العمليات." />
      </section>

      <section className="mb-4 grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        <Card label="آخر تنبيه Wazuh" value={fmt(fresh.sources?.wazuh?.latest_seen || connectors.wazuh?.latest_alert?.timestamp || connectors.wazuh?.latest_alert?.["@timestamp"])} hint={`${n(fresh.sources?.wazuh?.latest_age_seconds)} ثانية`} />
        <Card label="آخر تنبيه Suricata" value={fmt(fresh.sources?.suricata?.latest_seen || connectors.suricata?.latest_alert?.timestamp || connectors.suricata?.latest_alert?.["@timestamp"])} hint={`${n(fresh.sources?.suricata?.latest_age_seconds)} ثانية`} />
        <Card label="آخر rebuild-index" value={fmt(snapshot.rebuild_index?.last_run_at || fresh.rebuild_index?.last_run_at || health.rebuild_index?.last_run_at)} hint="غير متوفر حاليًا إذا لم يسجله backend." />
        <Card label="القضايا" value={String(fresh.summary?.case_registry_cases || health.intelligence?.cases || 0)} />
      </section>

      <section className="rounded-2xl border border-white/10 bg-[#080b17]/85 p-4">
        <div className="mb-3 text-sm font-black">روابط سريعة</div>
        <div className="flex flex-wrap gap-2">
          {[
            ["settings", "مركز الإدارة"],
            ["audit", "سجل التدقيق"],
            ["watchlist", "المراقبة"],
            ["response", "الاستجابة"],
            ["reports", "التقارير"],
            ["cases", "القضايا"],
          ].map(([href, label]) => (
            <Link key={href} href={`/${locale}/${href}`} className="rounded-xl border border-white/10 px-3 py-2 text-xs font-black text-slate-300 hover:bg-white/[0.04]">{label}</Link>
          ))}
        </div>
      </section>
    </main>
  );
}
