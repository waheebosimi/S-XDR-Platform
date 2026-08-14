"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useLiveEvents } from "@/hooks/useLiveEvents";

type AnyObj = Record<string, any>;

function v(x: any, fallback = "—") {
  if (x === null || x === undefined || x === "") return fallback;
  return String(x);
}

function n(x: any) {
  const y = Number(x);
  return Number.isFinite(y) ? y : 0;
}

function isIpValue(x: any) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(String(x || "").trim());
}

function isNetworkOnlyAsset(row: AnyObj) {
  const sources = (row.sources || []).map((x: any) => String(x).toLowerCase());
  const hasAgent = Boolean(row.agentId || row.agent_id || (row.agent_ids || []).length);
  return isIpValue(row.asset) && !hasAgent && sources.includes("suricata") && n(row.caseCount) === 0;
}

function isNetworkObserved(row: AnyObj) {
  const values = [
    row.asset,
    row.asset_display,
    row.target,
    row.value,
    row.raw_asset,
  ].map((x) => String(x || "").trim().toLowerCase());
  return values.includes("network-observed");
}

function entityGroup(row: AnyObj) {
  if (isNetworkObserved(row)) return "network_context";
  if (row.entity_group) return String(row.entity_group);
  if (row.asset_kind === "external_observable") return "external_observable";
  if (row.asset_kind === "internal_ip" || row.asset_kind === "internal_ip_mapped") return "internal_ip_unmapped";
  const sources = (row.sources || []).map((x: any) => String(x).toLowerCase());
  const hasWazuh = sources.includes("wazuh_agent_inventory") || sources.includes("wazuh") || Boolean(row.agentId || row.agent_id || (row.agent_ids || []).length);
  return hasWazuh ? "managed_endpoint" : "custom_asset";
}

function fmtTime(x: any, locale = "ar") {
  if (!x) return "—";
  try {
    const d = new Date(String(x));
    if (Number.isNaN(d.getTime())) return String(x);
    return new Intl.DateTimeFormat(locale === "ar" ? "ar" : "en", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    }).format(d);
  } catch {
    return String(x);
  }
}

async function getJson(url: string, signal?: AbortSignal) {
  const res = await fetch(url, { cache: "no-store", signal });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

function Card({ label, value, tone = "normal" }: { label: string; value: any; tone?: "normal" | "ok" | "warn" | "bad" }) {
  const color = tone === "ok" ? "text-emerald-100" : tone === "warn" ? "text-amber-100" : tone === "bad" ? "text-rose-100" : "text-cyan-100";
  return (
    <div className="rounded-3xl border border-white/10 bg-white/[0.025] p-4">
      <div className="text-xs font-bold text-slate-500">{label}</div>
      <div className={`mt-2 text-2xl font-black ${color}`}>{v(value)}</div>
    </div>
  );
}

function Pill({ children, tone = "default" }: { children: React.ReactNode; tone?: "default" | "ok" | "warn" | "bad" | "cyan" }) {
  const cls =
    tone === "ok"
      ? "border-emerald-400/30 bg-emerald-500/10 text-emerald-100"
      : tone === "warn"
      ? "border-amber-400/30 bg-amber-500/10 text-amber-100"
      : tone === "bad"
      ? "border-rose-400/30 bg-rose-500/10 text-rose-100"
      : tone === "cyan"
      ? "border-cyan-400/30 bg-cyan-500/10 text-cyan-100"
      : "border-white/10 bg-white/[0.04] text-slate-300";
  return <span className={`inline-flex rounded-full border px-3 py-1 text-xs font-black ${cls}`}>{children}</span>;
}

function sourceLabel(s: string) {
  const x = String(s || "").toLowerCase();
  if (x === "wazuh_agent_inventory") return "جرد Wazuh";
  if (x === "identity_map") return "خريطة الهوية";
  if (x === "live_index") return "مؤشر مباشر";
  if (x === "historical_index") return "أرشيف العمليات";
  if (x === "case_registry") return "القضايا";
  if (x === "response_history") return "الاستجابة";
  if (x === "wazuh") return "الجهاز";
  if (x === "suricata") return "الشبكة";
  return s || "—";
}

function statusLabel(s: any) {
  const x = String(s || "").toLowerCase();
  if (x === "active") return "نشط";
  if (x === "disconnected") return "غير متصل";
  if (x === "never_connected") return "لم يتصل";
  if (x === "pending") return "قيد الانتظار";
  return v(s);
}

export default function AssetsPage({ params }: { params: { locale: string } }) {
  const locale = params?.locale || "ar";
  const [identity, setIdentity] = useState<AnyObj | null>(null);
  const [cases, setCases] = useState<AnyObj | null>(null);
  const [alerts, setAlerts] = useState<AnyObj | null>(null);
  const [agents, setAgents] = useState<Record<string, AnyObj>>({});
  const [pageSize, setPageSize] = useState(50);
  const [lastUpdated, setLastUpdated] = useState("");
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState("all");
  const [error, setError] = useState("");
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    abortRef.current = new AbortController();
    const signal = abortRef.current.signal;
    setError("");
    try {
      const i = await getJson(`/api/operations/assets/identity-map?period=7d&limit=${pageSize}`, signal);
      setIdentity(i);
      setAgents({});
      setLastUpdated(new Date().toISOString());

      const [casesResult, alertsResult] = await Promise.allSettled([
        getJson("/api/operations/cases?period=7d&limit=50", signal),
        getJson("/api/operations/alerts?period=7d&limit=50&compact=1&include_telemetry=false", signal),
      ]);
      if (casesResult.status === "fulfilled") setCases(casesResult.value);
      if (alertsResult.status === "fulfilled") setAlerts(alertsResult.value);
    } catch (e: any) {
      if (String(e?.name || "") === "AbortError") return;
      setError(e?.message || "تعذر تحميل الأصول.");
    }
  }, [pageSize]);

  useEffect(() => {
    load();
    return () => abortRef.current?.abort();
  }, [load]);

  const live = useLiveEvents({
    types: ["asset_seen", "asset_updated", "alert_created", "alerts_updated", "case_updated"],
    onEvent: load,
    onFallback: load,
    fallbackMs: 30000,
  });

  const rows = useMemo<AnyObj[]>(() => {
    const base: AnyObj[] = Array.isArray(identity?.items) ? identity!.items : [];
    const caseItems: AnyObj[] = Array.isArray(cases?.items) ? cases!.items : [];
    const alertItems: AnyObj[] = Array.isArray(alerts?.items) ? alerts!.items : Array.isArray(alerts?.groups) ? alerts!.groups : [];

    return base.map((asset) => {
      const name = String(asset.asset || "");
      const agent = agents[name] || {};

      const relatedCases = caseItems.filter((c) => {
        const cid = c.id || c.case_id;
        return (
          String(c.asset || c.raw_asset || c.hostname || "") === name ||
          (Array.isArray(asset.case_ids) && asset.case_ids.includes(cid))
        );
      });

      const relatedAlerts = alertItems.filter((a) => String(a.asset || a.raw_asset || a.agent || "") === name);
      const risk = Math.max(n(asset.risk_max), ...relatedCases.map((c) => n(c.risk_score)), ...relatedAlerts.map((a) => n(a.risk_score)));
      const agentId = agent.id || agent.agent_id || (asset.agent_ids || [])[0];
      const ip = agent.ip || agent.address || (asset.ips || [])[0];
      const status = agent.status || asset.status || asset.connection_status || asset.wazuh_status || "—";
      const lastSeen = agent.lastKeepAlive || agent.last_seen || asset.latest_seen || relatedAlerts[0]?.last_seen || relatedCases[0]?.updated_at;

      return {
        ...asset,
        risk,
        relatedCases,
        relatedAlerts,
        caseCount: relatedCases.length || (asset.case_ids || []).length || 0,
        alertCount: relatedAlerts.length || n(asset.alert_groups),
        lastSeen,
        status,
        agentId,
        ip,
      };
    });
  }, [identity, cases, alerts, agents]);

  const externalRows: AnyObj[] = Array.isArray(identity?.external_observables)
    ? identity!.external_observables.map((x: AnyObj) => ({ ...x, lastSeen: x.latest_seen, ip: x.external_observable || x.asset, caseCount: (x.case_ids || []).length }))
    : [];
  const networkContextRows = rows.filter((r: AnyObj) => entityGroup(r) === "network_context");
  const managedRows = rows.filter((r: AnyObj) => entityGroup(r) === "managed_endpoint");
  const registeredRows = rows.filter((r: AnyObj) => entityGroup(r) === "registered_endpoint");
  const internalReviewRows = rows.filter((r: AnyObj) => !isNetworkObserved(r) && (entityGroup(r) === "internal_ip_unmapped" || isNetworkOnlyAsset(r)));
  const customRows = rows.filter((r: AnyObj) => !isNetworkObserved(r) && entityGroup(r) === "custom_asset");
  const networkReviewRows = [...externalRows];

  const endpointRows = [...managedRows, ...registeredRows];
  const visibleAll = endpointRows
    .filter((r: AnyObj) => {
      const text = `${r.asset} ${r.agentId} ${r.ip} ${(r.sources || []).join(" ")} ${(r.ips || []).join(" ")} ${(r.agent_ids || []).join(" ")}`.toLowerCase();
      if (q && !text.includes(q.toLowerCase())) return false;
      if (filter === "with_cases") return n(r.caseCount) > 0;
      if (filter === "high") return n(r.risk) >= 75;
      if (filter === "multi_source") return (r.sources || []).length > 1;
      return true;
    })
    .sort((a: AnyObj, b: AnyObj) => n(b.risk) - n(a.risk) || n(b.alertCount) - n(a.alertCount));
  const visible = visibleAll.slice(0, pageSize);

  const total = endpointRows.length;
  const withCases = endpointRows.filter((x: AnyObj) => n(x.caseCount) > 0).length;
  const high = endpointRows.filter((x: AnyObj) => n(x.risk) >= 75).length;
  const active = endpointRows.filter((x: AnyObj) => String(x.status).toLowerCase() === "active").length;

  return (
    <main dir={locale === "ar" ? "rtl" : "ltr"} className="space-y-4 p-6 text-slate-100">
      <section className="rounded-3xl border border-white/10 bg-white/[0.025] p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="text-xs font-bold text-slate-500">الرئيسية / الأصول</div>
            <h1 className="mt-2 text-2xl font-black">الأصول</h1>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <Pill tone={live.status === "live" ? "ok" : live.status === "reconnecting" ? "warn" : "default"}>{live.label}</Pill>
            <span className="rounded-xl border border-white/10 px-3 py-2 text-slate-400">آخر تحديث: {fmtTime(lastUpdated || live.lastEventAt, locale)}</span>
            <button onClick={load} className="rounded-2xl border border-cyan-400/30 bg-cyan-500/10 px-4 py-2 font-black text-cyan-100">تحديث يدوي</button>
          </div>
        </div>
        {error ? <div className="mt-4 rounded-2xl border border-amber-400/30 bg-amber-500/10 p-3 text-sm text-amber-100">{error}</div> : null}
      </section>

      <section className="grid gap-3 md:grid-cols-4">
        <Card label="إجمالي الأصول" value={total} />
        <Card label="أصول عليها قضايا" value={withCases} tone={withCases ? "ok" : "normal"} />
        <Card label="أصول عالية الخطورة" value={high} tone={high ? "warn" : "ok"} />
        <Card label="أصول نشطة" value={active} tone="ok" />
      </section>

      <section className="rounded-3xl border border-white/10 bg-white/[0.025] p-4">
        <div className="flex flex-wrap gap-3">
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="بحث بالأصل أو IP أو معرف الوكيل"
            className="min-w-[260px] flex-1 rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none focus:border-cyan-400/40"
          />
          <select value={filter} onChange={(e) => setFilter(e.target.value)} className="rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none">
            <option value="all">كل الأصول</option>
            <option value="with_cases">لديها قضايا</option>
            <option value="high">عالية الخطورة</option>
            <option value="multi_source">متعددة المصادر</option>
          </select>
        </div>
      </section>

      <section className="overflow-hidden rounded-3xl border border-white/10 bg-white/[0.025]">
        <div className="grid grid-cols-[1.2fr_110px_1fr_100px_90px_90px_1fr_100px] bg-white/[0.035] px-4 py-3 text-xs font-black text-slate-400">
          <div>الأصل</div>
          <div>معرف الوكيل</div>
          <div>IP</div>
          <div>الحالة</div>
          <div>الخطر</div>
          <div>قضايا</div>
          <div>آخر ظهور</div>
          <div>إجراء</div>
        </div>

        {visible.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">لا توجد أصول مطابقة.</div>
        ) : (
          visible.map((r: AnyObj) => {
            const risk = n(r.risk);
            const tone = risk >= 90 ? "bad" : risk >= 75 ? "warn" : risk >= 50 ? "cyan" : "ok";
            return (
              <div key={v(r.asset)} className="grid grid-cols-[1.2fr_110px_1fr_100px_90px_90px_1fr_100px] items-center border-t border-white/5 px-4 py-4 text-xs">
	                <div>
	                  <div className="font-black text-cyan-100">{v(r.asset)}</div>
	                  <div className="mt-1 text-slate-500">{entityGroup(r) === "registered_endpoint" ? "جهاز داخلي مسجل" : (r.sources || []).map(sourceLabel).join("، ") || "—"}</div>
	                </div>
                <div>{v(r.agentId)}</div>
                <div className="truncate">{v(r.ip)}</div>
	                <div><Pill tone={String(r.status).toLowerCase() === "active" ? "ok" : "warn"}>{statusLabel(r.status)}</Pill></div>
                <div><Pill tone={tone as any}>{risk || 0}</Pill></div>
                <div className="font-black">{n(r.caseCount)}</div>
                <div className="text-slate-400">{fmtTime(r.lastSeen, locale)}</div>
                <Link href={`/${locale}/assets/${encodeURIComponent(v(r.asset))}`} className="rounded-xl border border-cyan-400/25 bg-cyan-500/10 px-3 py-2 text-center font-black text-cyan-100">
                  فتح
                </Link>
              </div>
            );
          })
        )}
        {visibleAll.length > visible.length ? <div className="border-t border-white/10 p-3 text-center"><button onClick={() => setPageSize((x) => x + 50)} className="rounded-xl border border-white/10 px-4 py-2 text-xs font-black text-slate-200">تحميل المزيد</button></div> : null}
      </section>

      {internalReviewRows.length ? (
        <section className="rounded-3xl border border-white/10 bg-white/[0.025] p-4">
          <div className="mb-3 text-sm font-black text-slate-100">عناوين داخلية تحتاج ربط</div>
          <div className="grid gap-2 md:grid-cols-2">
            {internalReviewRows.map((r: AnyObj) => (
              <div key={v(r.asset)} className="rounded-2xl border border-amber-400/20 bg-amber-500/10 p-3 text-xs">
                <div className="font-black text-amber-100" dir="ltr">{v(r.internal_ip || r.asset)}</div>
                <div className="mt-1 text-slate-400">IP داخلي غير مربوط · آخر ظهور {fmtTime(r.lastSeen, locale)}</div>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      {customRows.length ? (
        <section className="rounded-3xl border border-white/10 bg-white/[0.025] p-4">
          <div className="mb-3 text-sm font-black text-slate-100">عناصر مخصصة</div>
          <div className="grid gap-2 md:grid-cols-2">
            {customRows.map((r: AnyObj) => (
              <div key={v(r.asset)} className="rounded-2xl border border-white/10 bg-black/10 p-3 text-xs">
                <div className="font-black text-slate-100">{v(r.asset)}</div>
                <div className="mt-1 text-slate-400">{(r.sources || []).map(sourceLabel).join("، ") || "يدوي"} · آخر ظهور {fmtTime(r.lastSeen, locale)}</div>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      {networkContextRows.length ? (
        <section className="rounded-3xl border border-white/10 bg-white/[0.025] p-4">
          <div className="mb-3 text-sm font-black text-slate-100">ملاحظات شبكة غير منسوبة</div>
          <div className="grid gap-2 md:grid-cols-2">
            {networkContextRows.map((r: AnyObj) => (
              <div key={v(r.asset)} className="rounded-2xl border border-white/10 bg-black/10 p-3 text-xs">
                <div className="font-black text-slate-100">ملاحظة شبكة غير منسوبة</div>
                <div className="mt-1 text-slate-400">سياق شبكة · آخر ظهور {fmtTime(r.lastSeen, locale)}</div>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      {networkReviewRows.length ? (
        <section className="rounded-3xl border border-white/10 bg-white/[0.025] p-4">
          <div className="mb-3 text-sm font-black text-slate-100">مؤشرات خارجية</div>
          <div className="grid gap-2 md:grid-cols-2">
            {networkReviewRows.map((r: AnyObj) => (
              <div key={v(r.asset)} className="rounded-2xl border border-white/10 bg-black/10 p-3 text-xs">
                <div className="font-black text-cyan-100" dir="ltr">{v(r.asset)}</div>
                <div className="mt-1 text-slate-400">مؤشر خارجي · آخر ظهور {fmtTime(r.lastSeen, locale)}</div>
              </div>
            ))}
          </div>
        </section>
      ) : null}
    </main>
  );
}
