"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { Empty, MiniHeader, PageFrame, Panel, Pill, Stat } from "@/components/ops/OpsPrimitives";

type Obj = Record<string, unknown>;
type AlertItem = { agent?: string; source?: string; source_label?: string; title?: string; title_ar?: string; rule?: string; severity?: number; count_total?: number };
type CaseItem = { id?: string; title_ar?: string; target_value?: string; risk_level?: number; status?: string };
type Group = { agent: string; wazuh: number; suricata: number; total: number; severity: number; caseId?: string; caseTitle?: string };
function obj(v: unknown): Obj { return v && typeof v === "object" ? (v as Obj) : {}; }
function pick<T>(payload: unknown, keys: string[]): T[] { const o = obj(payload); for (const k of keys) if (Array.isArray(o[k])) return o[k] as T[]; return []; }
function n(v: unknown, fallback = 0) { const x = Number(v); return Number.isFinite(x) ? x : fallback; }
async function safeJson(path: string): Promise<unknown> { try { const r = await fetch(path, { cache: "no-store" }); return r.ok ? await r.json() : {}; } catch { return {}; } }

export default function CorrelationsPage({ params }: { params: { locale: string } }) {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [cases, setCases] = useState<CaseItem[]>([]);
  useEffect(() => { (async () => { const [alertsJson, casesJson] = await Promise.all([safeJson("/api/overview/alerts"), safeJson("/api/overview/cases")]); setAlerts([...pick<AlertItem>(alertsJson, ["summary", "items"]), ...pick<AlertItem>(alertsJson, ["history"])]); setCases(pick<CaseItem>(casesJson, ["cases", "items"])); })(); }, []);
  const groups = useMemo<Group[]>(() => {
    const map = new Map<string, Group>();
    for (const a of alerts) {
      const agent = a.agent || "غير محدد";
      const g = map.get(agent) || { agent, wazuh: 0, suricata: 0, total: 0, severity: 0 };
      const src = String(a.source_label || a.source || "").toLowerCase();
      const count = n(a.count_total, 1);
      if (src.includes("suricata")) g.suricata += count; else g.wazuh += count;
      g.total += count; g.severity = Math.max(g.severity, n(a.severity));
      map.set(agent, g);
    }
    for (const c of cases) { const g = map.get(c.target_value || ""); if (g) { g.caseId = c.id; g.caseTitle = c.title_ar; g.severity = Math.max(g.severity, n(c.risk_level)); } }
    return Array.from(map.values()).sort((a, b) => (b.wazuh && b.suricata ? 1 : 0) - (a.wazuh && a.suricata ? 1 : 0) || b.severity - a.severity).slice(0, 40);
  }, [alerts, cases]);
  const hybrid = groups.filter((x) => x.wazuh > 0 && x.suricata > 0).length;
  return <PageFrame><MiniHeader title="الارتباطات" meta={<Pill tone="cyan">Host + Network</Pill>} /><section className="grid gap-2 sm:grid-cols-4"><Stat label="كيانات" value={groups.length} tone="cyan" /><Stat label="هجينة" value={hybrid} tone="red" /><Stat label="Wazuh" value={groups.reduce((a, b) => a + b.wazuh, 0)} tone="emerald" /><Stat label="Suricata" value={groups.reduce((a, b) => a + b.suricata, 0)} tone="amber" /></section><Panel title="خريطة الارتباط"><div className="space-y-2">{groups.length ? groups.map((g) => <div key={g.agent} className="grid grid-cols-[1fr_80px_80px_80px_100px] gap-2 rounded-2xl border border-white/8 bg-white/[0.025] p-3 text-xs"><div className="min-w-0"><div className="truncate font-black text-white">{g.agent}</div><div className="mt-1 truncate text-slate-500">{g.caseTitle || "لا توجد قضية مرتبطة"}</div></div><Pill tone="emerald">{`W ${g.wazuh}`}</Pill><Pill tone="amber">{`S ${g.suricata}`}</Pill><Pill tone={g.wazuh && g.suricata ? "red" : "slate"}>{g.wazuh && g.suricata ? "هجين" : "منفرد"}</Pill>{g.caseId ? <Link href={`/${params.locale}/cases/${encodeURIComponent(g.caseId)}`} className="rounded-full border border-cyan-400/20 bg-cyan-500/10 px-2 py-1 text-center text-[10px] font-black text-cyan-100">قضية</Link> : <span />}</div>) : <Empty />}</div></Panel></PageFrame>;
}
