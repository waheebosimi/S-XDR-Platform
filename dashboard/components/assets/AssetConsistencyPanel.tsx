"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useMemo, useState } from "react";

type AnyObj = Record<string, any>;

function v(x: any, fallback = "—") {
  if (x === null || x === undefined || x === "") return fallback;
  return String(x);
}

function fmt(x: any) {
  if (!x) return "—";
  try {
    const d = new Date(String(x));
    if (Number.isNaN(d.getTime())) return String(x);
    return new Intl.DateTimeFormat("ar", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    }).format(d);
  } catch {
    return String(x);
  }
}

async function getJson(url: string) {
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

async function getJsonSafe(url: string) {
  try {
    return await getJson(url);
  } catch {
    return null;
  }
}

function Card({ label, value }: { label: string; value: any }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-black/15 px-4 py-3">
      <div className="text-[11px] font-bold text-slate-500">{label}</div>
      <div className="mt-1 truncate text-sm font-black text-cyan-100">{v(value)}</div>
    </div>
  );
}

export default function AssetConsistencyPanel() {
  const path = usePathname();

  const { asset, locale } = useMemo(() => {
    const parts = String(path || "").split("/").filter(Boolean);
    const loc = parts[0] || "ar";
    const i = parts.indexOf("assets") >= 0 ? parts.indexOf("assets") : parts.indexOf("endpoints");
    const id = i >= 0 ? parts[i + 1] : "";
    try {
      return { asset: decodeURIComponent(id || ""), locale: loc };
    } catch {
      return { asset: id || "", locale: loc };
    }
  }, [path]);

  const [identity, setIdentity] = useState<AnyObj | null>(null);
  const [cases, setCases] = useState<AnyObj | null>(null);
  const [agent, setAgent] = useState<AnyObj | null>(null);

  async function load() {
    if (!asset) return;
    const [i, c, a] = await Promise.all([
      getJson("/api/operations/assets/identity-map?period=7d"),
      getJson("/api/operations/cases?period=7d&limit=500"),
      getJsonSafe(`/api/operations/enrollment/status?agent=${encodeURIComponent(asset)}&name=${encodeURIComponent(asset)}`),
    ]);
    setIdentity(i);
    setCases(c);
    setAgent(a?.agent || a || null);
  }

  useEffect(() => {
    load();
    const t = window.setInterval(load, 20000);
    return () => window.clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [asset]);

  const row = ((identity?.items || []) as AnyObj[]).find((x: AnyObj) => String(x.asset || "") === String(asset)) || {};
  const related = ((cases?.items || []) as AnyObj[]).filter((c: AnyObj) => {
    const cid = c.id || c.case_id;
    return String(c.asset || c.raw_asset || c.hostname || "") === String(asset) || (row.case_ids || []).includes(cid);
  });

  if (!asset) return null;

  const agentId = agent?.id || agent?.agent_id || (row.agent_ids || [])[0];
  const ip = agent?.ip || agent?.address || (row.ips || [])[0];
  const lastSeen = agent?.lastKeepAlive || agent?.last_seen || row.latest_seen;
  const status = agent?.status || row.status || row.wazuh_status || "active";

  return (
    <section className="mb-4 rounded-3xl border border-white/10 bg-white/[0.025] p-5 text-slate-100">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-black">اتساق الأصل</h2>
        <span className="rounded-full border border-cyan-400/30 bg-cyan-500/10 px-3 py-1 text-xs font-black text-cyan-100">
          {related.length ? `${related.length} قضية مرتبطة` : "لا توجد قضايا مفتوحة"}
        </span>
      </div>

      <div className="grid gap-3 md:grid-cols-6">
        <Card label="الأصل" value={asset} />
        <Card label="معرف الوكيل" value={agentId} />
        <Card label="IP الحالي" value={ip} />
        <Card label="الحالة" value={String(status).toLowerCase() === "active" ? "نشط" : status} />
        <Card label="مصادر الرؤية" value={(row.sources || []).join("، ")} />
        <Card label="آخر ظهور" value={fmt(lastSeen)} />
      </div>

      {related.length ? (
        <div className="mt-4 overflow-hidden rounded-2xl border border-white/10">
          <div className="grid grid-cols-[1fr_100px_100px_1fr_110px] bg-white/[0.035] px-4 py-3 text-xs font-black text-slate-400">
            <div>القضية</div>
            <div>الخطر</div>
            <div>الثقة</div>
            <div>آخر تحديث</div>
            <div>إجراء</div>
          </div>
          {related.slice(0, 6).map((c: AnyObj) => {
            const id = c.id || c.case_id;
            return (
              <div key={v(id)} className="grid grid-cols-[1fr_100px_100px_1fr_110px] border-t border-white/5 px-4 py-3 text-xs">
                <div className="font-black text-cyan-100">{v(c.title_ar || c.title || "قضية")}</div>
                <div>{v(c.risk_score, "0")}</div>
                <div>{v(c.confidence_score ?? c.confidence, "—")}</div>
                <div className="text-slate-400">{fmt(c.updated_at || c.last_seen)}</div>
                <Link className="rounded-xl border border-cyan-400/25 bg-cyan-500/10 px-3 py-1 text-center font-black text-cyan-100" href={`/${locale}/cases/${encodeURIComponent(v(id))}`}>
                  فتح
                </Link>
              </div>
            );
          })}
        </div>
      ) : null}
    </section>
  );
}
