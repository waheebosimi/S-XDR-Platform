"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { AlertTriangle, Eye, Lock, Search, Shield, Signal, SignalZero, Trash2, Unlock } from "lucide-react";
import { Empty, PageFrame, Panel, Pill, Stat } from "@/components/ops/OpsPrimitives";
import { formatDate } from "@/lib/ux/format";

type AgentState = {
  containment_status?: string;
  monitoring_level?: string;
  health_score?: number;
  shield_status?: string;
  response_posture?: string;
  policy_version?: string;
};

type FleetAsset = {
  agent: string;
  hostname?: string;
  ip?: string;
  status?: string;
  last_seen?: string | null;
  max_severity?: number;
  open_cases?: number;
  policy_version?: string;
  security_state?: AgentState;
};

type FleetResponse = { serverNowIso?: string; items?: FleetAsset[] };

type WatchEntry = {
  id: string;
  target_type?: string;
  target_value?: string;
  reason?: string;
  source?: string;
  actor?: string;
  status?: string;
  created_at?: string | null;
  expires_at?: string | null;
  case_id?: string | null;
  legacy?: boolean;
};

type WatchResponse = { items?: WatchEntry[]; total?: number };

type LiveState = { label: string; tone: string; online: boolean; rank: number };

function text(value: unknown, fallback = "-") {
  return typeof value === "string" && value.trim() ? value : fallback;
}

function num(value: unknown, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function minutesSince(value?: string | null) {
  if (!value) return Number.POSITIVE_INFINITY;
  const t = new Date(value).getTime();
  if (!Number.isFinite(t)) return Number.POSITIVE_INFINITY;
  return Math.floor((Date.now() - t) / 60000);
}

function liveState(lastSeen?: string | null): LiveState {
  const mins = minutesSince(lastSeen);
  if (mins <= 5) return { label: "متصل الآن", tone: "border-emerald-400/25 bg-emerald-500/10 text-emerald-100", online: true, rank: 0 };
  if (mins <= 60) return { label: "متصل مؤخرًا", tone: "border-sky-400/25 bg-sky-500/10 text-sky-100", online: true, rank: 1 };
  if (mins <= 1440) return { label: "متأخر", tone: "border-amber-400/25 bg-amber-500/10 text-amber-100", online: false, rank: 2 };
  return { label: "غير متصل", tone: "border-slate-500/25 bg-slate-500/10 text-slate-300", online: false, rank: 3 };
}

function statusAr(value?: string) {
  const key = String(value || "").toLowerCase();
  const map: Record<string, string> = {
    normal: "طبيعي",
    isolated: "معزول",
    monitored: "مراقب",
    watch: "مراقبة",
    recovering: "استعادة",
    investigating: "تحقيق",
    high: "مرتفع",
    elevated: "مرفوع",
    critical: "حرج",
  };
  return map[key] || value || "غير معروف";
}

function riskTone(score: number) {
  if (score < 40) return "border-red-400/25 bg-red-500/10 text-red-100";
  if (score < 65) return "border-amber-400/25 bg-amber-500/10 text-amber-100";
  if (score < 85) return "border-cyan-400/20 bg-cyan-500/10 text-cyan-100";
  return "border-emerald-400/20 bg-emerald-500/10 text-emerald-100";
}

async function readJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { cache: "no-store", ...init });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(typeof body?.error === "string" ? body.error : `request_failed_${res.status}`);
  return body as T;
}

function watchFor(entries: WatchEntry[], agent?: string) {
  return entries.find((x) => x.status !== "removed" && x.target_type === "agent" && x.target_value === agent) || null;
}

export function FleetControlCenter({ locale }: { locale: string }) {
  const [fleet, setFleet] = useState<FleetAsset[]>([]);
  const [watchlist, setWatchlist] = useState<WatchEntry[]>([]);
  const [selectedAgent, setSelectedAgent] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<"all" | "risk" | "offline" | "watch" | "cases">("all");
  const [feedback, setFeedback] = useState("");

  const load = useCallback(async () => {
    const [fleetData, watchData] = await Promise.all([
      readJson<FleetResponse>("/api/overview/fleet"),
      readJson<WatchResponse>("/api/watchlist"),
    ]);
    const rows = Array.isArray(fleetData.items) ? fleetData.items : [];
    const watchRows = Array.isArray(watchData.items) ? watchData.items : [];
    setFleet(rows);
    setWatchlist(watchRows);
    setSelectedAgent((current) => current || rows[0]?.agent || null);
  }, []);

  useEffect(() => {
    load().catch((exc) => setFeedback(exc instanceof Error ? exc.message : "تعذر تحميل الأصول"));
    const timer = setInterval(() => load().catch(() => undefined), 12000);
    return () => clearInterval(timer);
  }, [load]);

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return fleet
      .filter((item) => {
        const state = item.security_state || {};
        const live = liveState(item.last_seen);
        const watch = watchFor(watchlist, item.agent);
        if (mode === "risk" && num(state.health_score, 100) >= 65) return false;
        if (mode === "offline" && live.rank < 2) return false;
        if (mode === "watch" && !watch) return false;
        if (mode === "cases" && num(item.open_cases) <= 0) return false;
        if (!q) return true;
        return [item.agent, item.hostname, item.ip, item.status].some((v) => String(v || "").toLowerCase().includes(q));
      })
      .sort((a, b) => {
        const aw = watchFor(watchlist, a.agent) ? 0 : 1;
        const bw = watchFor(watchlist, b.agent) ? 0 : 1;
        if (aw !== bw) return aw - bw;
        const al = liveState(a.last_seen).rank;
        const bl = liveState(b.last_seen).rank;
        if (al !== bl) return al - bl;
        return num(a.security_state?.health_score, 100) - num(b.security_state?.health_score, 100);
      });
  }, [fleet, mode, query, watchlist]);

  const selected = rows.find((x) => x.agent === selectedAgent) || rows[0] || null;
  const selectedWatch = watchFor(watchlist, selected?.agent);

  const stats = useMemo(() => ({
    total: fleet.length,
    risk: fleet.filter((x) => num(x.security_state?.health_score, 100) < 65).length,
    offline: fleet.filter((x) => liveState(x.last_seen).rank >= 2).length,
    watch: fleet.filter((x) => watchFor(watchlist, x.agent)).length,
    cases: fleet.filter((x) => num(x.open_cases) > 0).length,
  }), [fleet, watchlist]);

  async function addWatch(agent: string) {
    const reason = window.prompt("سبب وضع الأصل تحت المراقبة:", "متابعة تشغيلية بسبب مؤشرات مرتبطة بالأصل.");
    if (!reason) return;
    try {
      await readJson("/api/watchlist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_type: "agent", target_value: agent, reason, actor: "admin", source: "manual_fleet" }),
      });
      setFeedback("تمت إضافة الأصل إلى قائمة المراقبة.");
      await load();
    } catch (exc) {
      setFeedback(exc instanceof Error ? exc.message : "تعذر إضافة المراقبة");
    }
  }

  async function removeWatch(entry: WatchEntry) {
    if (!window.confirm("إزالة هذا الأصل من قائمة المراقبة؟")) return;
    try {
      await readJson(`/api/watchlist/${encodeURIComponent(entry.id)}`, { method: "DELETE" });
      setFeedback("تمت إزالة الأصل من قائمة المراقبة.");
      await load();
    } catch (exc) {
      setFeedback(exc instanceof Error ? exc.message : "تعذر إزالة المراقبة");
    }
  }

  return (
    <PageFrame>
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-xs text-slate-500">
          <Link href={`/${locale}`} className="hover:text-cyan-100">الرئيسية</Link>
          <span>/</span>
          <span className="text-slate-300">الأصول</span>
        </div>
        <Pill tone="slate">{`${fleet.length} أصل`}</Pill>
      </div>

      <section className="grid gap-2 sm:grid-cols-5">
        <Stat label="الأصول" value={stats.total} tone="cyan" />
        <Stat label="تحتاج مراجعة" value={stats.risk} tone="amber" />
        <Stat label="منقطعة" value={stats.offline} tone="slate" />
        <Stat label="مراقبة" value={stats.watch} tone="red" />
        <Stat label="لها قضايا" value={stats.cases} tone="emerald" />
      </section>

      {feedback ? <div className="rounded-2xl border border-cyan-400/20 bg-cyan-500/10 p-3 text-xs text-cyan-100">{feedback}</div> : null}

      <section className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_390px]">
        <main className="space-y-3">
          <div className="flex flex-wrap items-center gap-2 rounded-3xl border border-white/8 bg-[#080d1a]/90 p-3">
            <div className="flex min-w-[280px] flex-1 items-center gap-2 rounded-2xl border border-white/8 bg-black/20 px-3 py-2">
              <Search className="h-4 w-4 text-slate-500" />
              <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="بحث باسم الجهاز أو IP..." className="w-full bg-transparent text-xs text-slate-200 outline-none placeholder:text-slate-600" />
            </div>
            <Mode active={mode === "all"} label="الكل" onClick={() => setMode("all")} />
            <Mode active={mode === "risk"} label="خطر" onClick={() => setMode("risk")} />
            <Mode active={mode === "offline"} label="منقطع" onClick={() => setMode("offline")} />
            <Mode active={mode === "watch"} label="مراقبة" onClick={() => setMode("watch")} />
            <Mode active={mode === "cases"} label="قضايا" onClick={() => setMode("cases")} />
          </div>

          <div className="overflow-hidden rounded-3xl border border-white/8 bg-[#080d1a]/90">
            <div className="grid grid-cols-12 gap-2 border-b border-white/8 bg-white/[0.035] px-4 py-3 text-[11px] font-bold text-slate-400">
              <div className="col-span-3">الأصل</div>
              <div className="col-span-2">الاتصال</div>
              <div className="col-span-2">الصحة</div>
              <div className="col-span-2">المراقبة</div>
              <div className="col-span-1">قضايا</div>
              <div className="col-span-2">آخر ظهور</div>
            </div>
            <div className="max-h-[calc(100vh-330px)] divide-y divide-white/6 overflow-auto">
              {rows.length ? rows.map((item) => {
                const state = item.security_state || {};
                const live = liveState(item.last_seen);
                const score = num(state.health_score, 100);
                const watch = watchFor(watchlist, item.agent);
                const active = selected?.agent === item.agent;
                const Icon = live.online ? Signal : SignalZero;
                return (
                  <button key={item.agent} onClick={() => setSelectedAgent(item.agent)} className={`grid w-full grid-cols-12 gap-2 px-4 py-3 text-right transition ${active ? "bg-cyan-500/[0.08]" : "hover:bg-white/[0.04]"}`}>
                    <div className="col-span-3 min-w-0">
                      <div className="truncate font-black text-white">{item.agent}</div>
                      <div className="mt-1 truncate text-[11px] text-slate-500">{text(item.ip || item.hostname)}</div>
                    </div>
                    <div className="col-span-2"><span className={`inline-flex items-center gap-1 rounded-full border px-2 py-1 text-[10px] font-black ${live.tone}`}><Icon className="h-3 w-3" />{live.label}</span></div>
                    <div className="col-span-2"><span className={`rounded-full border px-2 py-1 text-[10px] font-black ${riskTone(score)}`}>{`${score}%`}</span></div>
                    <div className="col-span-2">{watch ? <Pill tone="red">مراقب</Pill> : <Pill tone="slate">لا</Pill>}</div>
                    <div className="col-span-1 text-xs font-black text-white">{num(item.open_cases)}</div>
                    <div className="col-span-2 truncate text-[11px] text-slate-500">{formatDate(locale, item.last_seen)}</div>
                  </button>
                );
              }) : <div className="p-6"><Empty /></div>}
            </div>
          </div>
        </main>

        <aside className="space-y-4">
          {selected ? (
            <>
              <Panel title="ملف الأصل">
                <div className="space-y-3">
                  <div>
                    <div className="text-xl font-black text-white">{selected.agent}</div>
                    <div className="mt-1 text-xs text-slate-500">{text(selected.ip || selected.hostname)}</div>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <Info label="الصحة" value={`${num(selected.security_state?.health_score, 100)}%`} />
                    <Info label="الاحتواء" value={statusAr(selected.security_state?.containment_status)} />
                    <Info label="المراقبة" value={statusAr(selected.security_state?.monitoring_level)} />
                    <Info label="آخر ظهور" value={formatDate(locale, selected.last_seen)} />
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Link href={`/${locale}/endpoints/${encodeURIComponent(selected.agent)}`} className="rounded-full border border-cyan-400/20 bg-cyan-500/10 px-3 py-2 text-xs font-black text-cyan-100"><Eye className="inline h-4 w-4" /> فتح الأصل</Link>
                    <Link href={`/${locale}/reports?asset=${encodeURIComponent(selected.agent)}`} className="rounded-full border border-white/10 bg-white/[0.035] px-3 py-2 text-xs font-black text-slate-200">تقرير الأصل</Link>
                  </div>
                </div>
              </Panel>

              <Panel title="سبب المراقبة">
                {selectedWatch ? (
                  <div className="space-y-3">
                    <div className="rounded-2xl border border-red-400/20 bg-red-500/10 p-3 text-xs leading-6 text-red-100">{text(selectedWatch.reason, "لا يوجد سبب تفصيلي.")}</div>
                    <div className="grid grid-cols-2 gap-2">
                      <Info label="المصدر" value={text(selectedWatch.source)} />
                      <Info label="المنفذ" value={text(selectedWatch.actor)} />
                      <Info label="تاريخ الإضافة" value={selectedWatch.created_at ? formatDate(locale, selectedWatch.created_at) : "قديم/غير معروف"} />
                      <Info label="القضية" value={text(selectedWatch.case_id)} />
                    </div>
                    <button onClick={() => removeWatch(selectedWatch)} className="inline-flex items-center gap-2 rounded-full border border-red-400/20 bg-red-500/10 px-3 py-2 text-xs font-black text-red-100"><Trash2 className="h-4 w-4" /> إزالة المراقبة</button>
                  </div>
                ) : (
                  <div className="space-y-3">
                    <div className="text-xs leading-6 text-slate-400">الأصل ليس ضمن قائمة المراقبة الحالية.</div>
                    <button onClick={() => addWatch(selected.agent)} className="inline-flex items-center gap-2 rounded-full border border-amber-400/20 bg-amber-500/10 px-3 py-2 text-xs font-black text-amber-100"><Shield className="h-4 w-4" /> إضافة للمراقبة</button>
                  </div>
                )}
              </Panel>

              <Panel title="إجراءات سريعة">
                <div className="grid grid-cols-2 gap-2">
                  <button className="rounded-2xl border border-red-400/20 bg-red-500/10 px-3 py-2 text-xs font-black text-red-100"><Lock className="inline h-4 w-4" /> عزل</button>
                  <button className="rounded-2xl border border-white/10 bg-white/[0.035] px-3 py-2 text-xs font-black text-slate-200"><Unlock className="inline h-4 w-4" /> رفع عزل</button>
                  <Link href={`/${locale}/alerts?agent=${encodeURIComponent(selected.agent)}`} className="rounded-2xl border border-white/10 bg-white/[0.035] px-3 py-2 text-center text-xs font-black text-slate-200"><AlertTriangle className="inline h-4 w-4" /> التنبيهات</Link>
                  <button onClick={() => addWatch(selected.agent)} className="rounded-2xl border border-amber-400/20 bg-amber-500/10 px-3 py-2 text-xs font-black text-amber-100"><Shield className="inline h-4 w-4" /> مراقبة</button>
                </div>
              </Panel>
            </>
          ) : <Empty />}
        </aside>
      </section>
    </PageFrame>
  );
}

function Mode({ active, label, onClick }: { active: boolean; label: string; onClick: () => void }) {
  return <button onClick={onClick} className={`rounded-full border px-3 py-2 text-xs font-bold ${active ? "border-cyan-400/30 bg-cyan-500/15 text-cyan-100" : "border-white/8 bg-white/[0.03] text-slate-400 hover:text-white"}`}>{label}</button>;
}

function Info({ label, value }: { label: string; value: string }) {
  return <div className="rounded-2xl border border-white/8 bg-white/[0.025] p-3"><div className="text-[10px] text-slate-500">{label}</div><div className="mt-1 truncate text-xs font-black text-white">{value}</div></div>;
}
