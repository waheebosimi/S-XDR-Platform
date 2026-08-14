"use client";

import { useEffect, useMemo, useState } from "react";
import { usePathname } from "next/navigation";

type AnyObj = Record<string, any>;

function v(x: any, fallback = "—") {
  if (x === null || x === undefined || x === "") return fallback;
  return String(x);
}

function n(x: any) {
  const y = Number(x);
  return Number.isFinite(y) ? y : 0;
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

async function getJson(url: string) {
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

function pickCase(payload: AnyObj | null): AnyObj {
  if (!payload) return {};
  if (payload.case && typeof payload.case === "object") return payload.case;
  return payload;
}

function sourceKind(caseSummary: AnyObj | undefined, c: AnyObj) {
  const sources = (caseSummary?.sources || c.effective_sources || []) as any[];
  const src = sources.map((x) => String(x).toLowerCase());
  const wazuh = n(caseSummary?.wazuh_alerts ?? c.wazuh_alerts ?? c.host_groups) > 0 || src.includes("wazuh");
  const suri = n(caseSummary?.suricata_alerts ?? c.suricata_alerts ?? c.network_groups) > 0 || src.includes("suricata");

  if (wazuh && suri) return { label: "هجينة", tone: "cyan" as const };
  if (suri && !wazuh) return { label: "شبكة", tone: "warn" as const };
  return { label: "جهاز", tone: "ok" as const };
}

function hasProtectedSignal(obj: any): boolean {
  try {
    const text = JSON.stringify(obj || {}).toLowerCase();
    return text.includes("protected_agent") || text.includes('"protected":true') || text.includes('"is_protected":true');
  } catch {
    return false;
  }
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

function Mini({ label, value: valueText, tone = "normal" }: { label: string; value: any; tone?: "normal" | "ok" | "warn" | "bad" }) {
  const color = tone === "ok" ? "text-emerald-100" : tone === "warn" ? "text-amber-100" : tone === "bad" ? "text-rose-100" : "text-cyan-100";
  return (
    <div className="rounded-2xl border border-white/10 bg-black/15 px-4 py-3">
      <div className="text-[11px] font-bold text-slate-500">{label}</div>
      <div className={`mt-1 truncate text-sm font-black ${color}`}>{v(valueText)}</div>
    </div>
  );
}

export function CaseOperationalSnapshot() {
  const pathname = usePathname();
  const [caseData, setCaseData] = useState<AnyObj | null>(null);
  const [timeline, setTimeline] = useState<AnyObj | null>(null);
  const [integrity, setIntegrity] = useState<AnyObj | null>(null);
  const [identity, setIdentity] = useState<AnyObj | null>(null);
  const [enrollment, setEnrollment] = useState<AnyObj | null>(null);
  const [error, setError] = useState("");

  const routeId = useMemo(() => {
    const parts = String(pathname || "").split("/").filter(Boolean);
    const i = parts.indexOf("cases");
    const id = i >= 0 ? parts[i + 1] : parts[parts.length - 1];
    try {
      return decodeURIComponent(id || "");
    } catch {
      return id || "";
    }
  }, [pathname]);

  async function load() {
    if (!routeId) return;
    setError("");
    try {
      const c = await getJson(`/api/operations/cases/${encodeURIComponent(routeId)}`);
      const picked = pickCase(c);
      const asset = picked.asset || picked.agent || picked.raw_asset || picked.hostname || "";

      const [t, integ, ident, enr] = await Promise.allSettled([
        getJson(`/api/operations/cases/${encodeURIComponent(routeId)}/timeline?period=7d&limit=20`),
        getJson("/api/operations/cases/integrity?period=7d"),
        getJson("/api/operations/assets/identity-map?period=7d"),
        asset
          ? getJson(`/api/operations/enrollment/status?agent=${encodeURIComponent(asset)}&name=${encodeURIComponent(asset)}`)
          : Promise.resolve(null),
      ]);

      setCaseData(c);
      if (t.status === "fulfilled") setTimeline(t.value);
      if (integ.status === "fulfilled") setIntegrity(integ.value);
      if (ident.status === "fulfilled") setIdentity(ident.value);
      if (enr.status === "fulfilled") setEnrollment(enr.value);
    } catch (e: any) {
      setError(e?.message || "تعذر تحميل ملخص القضية.");
    }
  }

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 20000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [routeId]);

  const c = pickCase(caseData);
  const caseId = c.case_id || c.id || routeId;
  const asset = c.asset || c.agent || c.raw_asset || c.hostname || "—";

  const integCases = Array.isArray(integrity?.cases) ? integrity?.cases : [];
  const matched = integCases.find((x: AnyObj) => String(x.case_id || x.id) === String(caseId) || (asset !== "—" && String(x.asset || "") === String(asset)));
  const kind = sourceKind(matched, c);

  const assets = Array.isArray(identity?.items) ? identity?.items : [];
  const assetRow = assets.find((x: AnyObj) => String(x.asset || "") === String(asset)) || {};

  const agent = enrollment?.agent || {};
  const agentId = agent.id || c.agent_id || assetRow.agent_ids?.[0] || "—";
  const ip = agent.ip || c.ip || c.agent_ip || assetRow.ips?.[0] || "—";
  const hostname = agent.name || c.hostname || asset || "—";
  const wazuhStatus = agent.status || c.wazuh_status || "—";
  const lastKeepAlive = agent.lastKeepAlive || c.lastKeepAlive || c.last_seen || c.updated_at || "—";
  const protectedState = hasProtectedSignal(caseData) ? "محمي" : "حسب السياسة";

  const linked = n(matched?.linked_alerts ?? c.linked_alerts);
  const highUnlinked = n(integrity?.summary?.high_unlinked_alerts);
  const linkTone = linked > 0 ? "ok" : "warn";
  const timelineItems = Array.isArray(timeline?.items) ? timeline.items : [];
  const timelineCount = n(timeline?.total ?? timelineItems.length);
  const linkState = linked > 0 ? "متسق" : "يحتاج فحص";

  if (!caseData && !error) {
    return null;
  }

  return (
    <section className="mb-4 rounded-3xl border border-white/10 bg-white/[0.025] p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-black text-slate-100">ملخص القضية</h2>
        <div className="flex flex-wrap gap-2">
          <Pill tone={kind.tone}>{kind.label}</Pill>
          <Pill tone={linkTone}>الربط: {linkState}</Pill>
          {highUnlinked > 0 ? <Pill tone="bad">عالية غير مرتبطة: {highUnlinked}</Pill> : <Pill tone="ok">لا توجد عالية غير مرتبطة</Pill>}
        </div>
      </div>

      {error ? <div className="mt-3 rounded-2xl border border-amber-400/30 bg-amber-500/10 p-3 text-sm text-amber-100">{error}</div> : null}

      <div className="mt-4 grid gap-3 md:grid-cols-6">
        <Mini label="الأصل" value={asset} />
        <Mini label="Agent ID" value={agentId} />
        <Mini label="IP" value={ip} />
        <Mini label="Wazuh" value={wazuhStatus} tone={String(wazuhStatus).toLowerCase() === "active" ? "ok" : "warn"} />
        <Mini label="آخر اتصال" value={fmtTime(lastKeepAlive)} />
        <Mini label="الحماية" value={protectedState} />
      </div>

      <div className="mt-3 grid gap-3 md:grid-cols-5">
        <Mini label="تنبيهات مرتبطة" value={linked || "—"} tone={linked > 0 ? "ok" : "warn"} />
        <Mini label="Wazuh" value={matched?.wazuh_alerts ?? c.wazuh_alerts ?? c.host_groups ?? "—"} />
        <Mini label="Suricata" value={matched?.suricata_alerts ?? c.suricata_alerts ?? c.network_groups ?? "—"} />
        <Mini label="مجموعات الأدلة" value={timelineCount || "—"} />
        <Mini label="آخر دليل" value={fmtTime(timelineItems?.[0]?.time || timelineItems?.[0]?.last_seen || c.updated_at)} />
      </div>

      {timelineItems.length ? (
        <div className="mt-4 rounded-2xl border border-white/10 bg-black/10">
          <div className="border-b border-white/10 px-4 py-3 text-xs font-black text-slate-400">آخر الأدلة</div>
          <div className="divide-y divide-white/5">
            {timelineItems.slice(0, 5).map((x: AnyObj, idx: number) => (
              <div key={`${v(x.id, String(idx))}-${idx}`} className="grid grid-cols-[120px_90px_minmax(0,1fr)_90px] gap-3 px-4 py-3 text-xs">
                <div className="text-slate-400">{fmtTime(x.time || x.last_seen)}</div>
                <div className="font-black text-cyan-100">{v(x.source)}</div>
                <div className="truncate text-slate-200">{v(x.title_ar || x.title)}</div>
                <div className={n(x.risk_score) >= 75 ? "font-black text-rose-200" : "font-black text-slate-300"}>{v(x.risk_score, "—")}</div>
              </div>
            ))}
          </div>
        </div>
      ) : null}
    </section>
  );
}

export default CaseOperationalSnapshot;
