"use client";

import { useEffect, useMemo, useState } from "react";
import { Empty, MiniHeader, PageFrame, Panel, Pill, Stat } from "@/components/ops/OpsPrimitives";

type Obj = Record<string, unknown>;
type AlertItem = { source?: string; source_label?: string; severity?: number; agent?: string; event_timestamp?: string };
type AgentItem = { name?: string; id?: string; ip?: string; status?: string; last_seen?: string | null };
function obj(v: unknown): Obj { return v && typeof v === "object" ? (v as Obj) : {}; }
function pick<T>(payload: unknown, keys: string[]): T[] { const o = obj(payload); for (const k of keys) if (Array.isArray(o[k])) return o[k] as T[]; return []; }
function minutesSince(v?: string | null) { if (!v) return Infinity; const t = new Date(v).getTime(); return Number.isFinite(t) ? Math.floor((Date.now() - t) / 60000) : Infinity; }
async function safeJson(path: string): Promise<unknown> { try { const r = await fetch(path, { cache: "no-store" }); return r.ok ? await r.json() : {}; } catch { return {}; } }

export default function SensorsPage() {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  useEffect(() => { (async () => { const [home, alertsJson] = await Promise.all([safeJson("/api/overview/home"), safeJson("/api/overview/alerts")]); setAgents(pick<AgentItem>(home, ["agents"])); setAlerts([...pick<AlertItem>(alertsJson, ["summary", "items"]), ...pick<AlertItem>(alertsJson, ["history"])]); })(); }, []);
  const wazuh = alerts.filter((x) => String(x.source_label || x.source || "").toLowerCase().includes("wazuh"));
  const suricata = alerts.filter((x) => String(x.source_label || x.source || "").toLowerCase().includes("suricata"));
  const activeAgents = agents.filter((x) => minutesSince(x.last_seen) <= 60);
  const staleAgents = agents.filter((x) => minutesSince(x.last_seen) > 1440);
  const health = useMemo(() => [{ name: "Wazuh", state: wazuh.length || agents.length ? "يعمل" : "لا بيانات", count: wazuh.length }, { name: "Suricata", state: suricata.length ? "يعمل" : "لا تنبيهات", count: suricata.length }, { name: "Agents", state: activeAgents.length ? "نشط" : "تحقق", count: agents.length }], [wazuh.length, suricata.length, agents.length, activeAgents.length]);
  return <PageFrame><MiniHeader title="المصادر والحساسات" meta={<Pill tone="cyan">تشغيلي</Pill>} /><section className="grid gap-2 sm:grid-cols-4"><Stat label="Wazuh" value={wazuh.length} tone="cyan" /><Stat label="Suricata" value={suricata.length} tone="amber" /><Stat label="Agents" value={agents.length} tone="emerald" /><Stat label="منقطعة" value={staleAgents.length} tone="slate" /></section><section className="grid gap-4 xl:grid-cols-[1fr_380px]"><Panel title="حالة المصادر"><div className="space-y-2">{health.map((x) => <div key={x.name} className="grid grid-cols-[1fr_90px_70px] rounded-2xl border border-white/8 bg-white/[0.025] p-3 text-xs"><div className="font-black text-white">{x.name}</div><div className="text-slate-400">{x.state}</div><Pill tone={x.count ? "emerald" : "slate"}>{x.count}</Pill></div>)}</div></Panel><Panel title="Agents"><div className="space-y-2">{agents.length ? agents.slice(0, 12).map((x) => <div key={x.id || x.name} className="rounded-2xl border border-white/8 bg-white/[0.025] p-3 text-xs"><div className="font-black text-white">{x.name || x.id || "agent"}</div><div className="mt-1 text-slate-500">{x.ip || "-"} · {minutesSince(x.last_seen) > 1440 ? "غير متصل" : "متصل"}</div></div>) : <Empty />}</div></Panel></section></PageFrame>;
}
