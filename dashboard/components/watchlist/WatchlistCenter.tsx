"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { Eye, Plus, RefreshCw, Search } from "lucide-react";
import { useLiveEvents } from "@/hooks/useLiveEvents";
import { targetTypeLabel, targetTypeTone } from "@/lib/sxdr/ops-contract";

type AnyObj = Record<string, any>;

type WatchItem = {
  id: string;
  type?: string;
  value?: string;
  display_name?: string;
  active?: boolean;
  source?: string;
  case_id?: string;
  risk_score?: number | string;
  risk_level?: string;
  reason_ar?: string;
  created_by?: string;
  updated_at?: string;
  created_at?: string;
  last_seen?: string;
  hit_count?: number;
  verification?: AnyObj;
  duplicate_count?: number;
  duplicate_ids?: string[];
  duplicate_items?: WatchItem[];
};

type FilterMode = "all" | "active" | "inactive" | "asset" | "ip" | "domain" | "historical";

function s(v: unknown, fallback = "—") {
  return typeof v === "string" && v.trim() ? v : v === 0 ? "0" : fallback;
}

function n(v: unknown) {
  const x = Number(v);
  return Number.isFinite(x) ? x : 0;
}

function arNum(v: unknown) {
  return new Intl.NumberFormat("ar").format(n(v));
}

function fmtDate(v?: string) {
  if (!v) return "—";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return v;
  return new Intl.DateTimeFormat("ar", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }).format(d);
}

function newer(a?: string, b?: string) {
  if (!a) return b || "";
  if (!b) return a || "";
  return String(a) > String(b) ? a : b;
}

function typeLabel(item: WatchItem) {
  return targetTypeLabel(item);
}

function typeTone(item: WatchItem) {
  const tone = targetTypeTone(item);
  if (tone === "cyan") return "border-cyan-400/30 bg-cyan-500/10 text-cyan-100";
  if (tone === "amber") return "border-amber-400/30 bg-amber-500/10 text-amber-100";
  if (tone === "violet") return "border-violet-400/30 bg-violet-500/10 text-violet-100";
  return "border-white/10 bg-white/[0.04] text-slate-300";
}

function evidenceCount(item: WatchItem) {
  return n(item.verification?.evidence_count || item.verification?.matches || item.hit_count || 0);
}

function isMatched(item: WatchItem) {
  return item.verification?.result === "matched_recent_events" || evidenceCount(item) > 0;
}

function isHistorical(item: WatchItem) {
  return item.active !== false && !isMatched(item);
}

function statusLabel(item: WatchItem) {
  if (item.active === false) return "معطل";
  if (isMatched(item)) return "نشط مطابق";
  return "نشط بلا تطابق";
}

function statusTone(item: WatchItem) {
  if (item.active === false) return "border-slate-400/20 bg-slate-500/10 text-slate-300";
  if (isMatched(item)) return "border-emerald-400/30 bg-emerald-500/10 text-emerald-100";
  return "border-amber-400/25 bg-amber-500/10 text-amber-100";
}

function verificationLabel(item: WatchItem) {
  if (isMatched(item)) return "مطابق";
  if (item.active === false) return "غير نشط";
  return "لا يوجد تطابق حديث";
}

function Pill({ children, className = "" }: { children: any; className?: string }) {
  return <span className={`inline-flex rounded-full border px-2 py-0.5 text-[10px] font-black ${className}`}>{children}</span>;
}

function Stat({ label, value, tone = "cyan" }: { label: string; value: any; tone?: "cyan" | "emerald" | "amber" | "rose" | "slate" }) {
  const tones = { cyan: "text-cyan-100", emerald: "text-emerald-100", amber: "text-amber-100", rose: "text-rose-100", slate: "text-slate-100" };
  return <div className="rounded-2xl border border-white/10 bg-[#080b17]/85 p-3"><div className={`text-2xl font-black ${tones[tone]}`}>{arNum(value)}</div><div className="mt-1 text-[11px] text-slate-500">{label}</div></div>;
}

async function api(path: string, init?: RequestInit) {
  const res = await fetch(path, { cache: "no-store", ...init, headers: { ...(init?.body ? { "Content-Type": "application/json" } : {}), ...(init?.headers || {}) } });
  const text = await res.text();
  let data: any = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  if (!res.ok) throw new Error(data?.detail || data?.error || data?.raw || `${res.status}`);
  return data;
}

function mergeWatchItems(items: WatchItem[]) {
  const byKey = new Map<string, WatchItem>();
  for (const item of items) {
    const type = String(item.type || "unknown").toLowerCase();
    const value = String(item.value || item.display_name || item.id || "").trim().toLowerCase();
    const key = `${type}:${value}`;
    if (!byKey.has(key)) {
      byKey.set(key, { ...item, duplicate_count: 1, duplicate_ids: [item.id], duplicate_items: [item] });
      continue;
    }
    const base = byKey.get(key)!;
    const existingEvidence = Array.isArray(base.verification?.evidence) ? base.verification.evidence : [];
    const newEvidence = Array.isArray(item.verification?.evidence) ? item.verification.evidence : [];
    base.active = base.active !== false || item.active !== false;
    base.hit_count = n(base.hit_count) + n(item.hit_count);
    base.last_seen = newer(base.last_seen, item.last_seen);
    base.updated_at = newer(base.updated_at, item.updated_at);
    base.reason_ar = base.reason_ar || item.reason_ar;
    base.case_id = base.case_id || item.case_id;
    base.source = Array.from(new Set([base.source, item.source].filter(Boolean))).join("، ");
    base.duplicate_count = n(base.duplicate_count) + 1;
    base.duplicate_ids = [...(base.duplicate_ids || []), item.id];
    base.duplicate_items = [...(base.duplicate_items || []), item];
    base.verification = {
      ...(base.verification || {}),
      result: isMatched(base) || isMatched(item) ? "matched_recent_events" : (base.verification?.result || item.verification?.result),
      evidence_count: evidenceCount(base) + evidenceCount(item),
      evidence: [...existingEvidence, ...newEvidence],
    };
  }
  return Array.from(byKey.values());
}

export function WatchlistCenter({ locale }: { locale: string }) {
  const [items, setItems] = useState<WatchItem[]>([]);
  const [summary, setSummary] = useState<AnyObj>({});
  const [filter, setFilter] = useState<FilterMode>("all");
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<WatchItem | null>(null);
  const [busy, setBusy] = useState("");
  const [pageSize, setPageSize] = useState(80);
  const [lastUpdated, setLastUpdated] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [form, setForm] = useState({ type: "ip", value: "", reason_ar: "" });

  const load = async () => {
    const [watch, sum] = await Promise.all([api("/api/operations/watchlist").catch(() => ({ items: [] })), api("/api/operations/watchlist/summary").catch(() => ({}))]);
    setItems(Array.isArray(watch.items) ? watch.items : []);
    setSummary(sum || {});
    setLastUpdated(new Date().toISOString());
  };

  useEffect(() => { load(); }, []);
  const live = useLiveEvents({
    types: ["watchlist_updated", "audit_event_created"],
    onEvent: load,
    onFallback: load,
    fallbackMs: 30000,
  });

  const displayItems = useMemo(() => mergeWatchItems(items), [items]);

  const filtered = useMemo(() => {
    let out = [...displayItems];
    if (filter === "active") out = out.filter((x) => x.active !== false);
    if (filter === "inactive") out = out.filter((x) => x.active === false);
    if (filter === "historical") out = out.filter(isHistorical);
    if (["asset", "ip", "domain"].includes(filter)) out = out.filter((x) => String(x.type || "").toLowerCase() === filter);
    if (q.trim()) {
      const query = q.trim().toLowerCase();
      out = out.filter((x) => [x.value, x.display_name, x.reason_ar, x.case_id, x.source, ...(x.duplicate_ids || [])].some((v) => String(v || "").toLowerCase().includes(query)));
    }
    return out.sort((a, b) => (Number(isMatched(b)) - Number(isMatched(a))) || (Number(b.active !== false) - Number(a.active !== false)) || n(b.hit_count) - n(a.hit_count) || String(b.updated_at || b.created_at || "").localeCompare(String(a.updated_at || a.created_at || "")));
  }, [displayItems, filter, q]);
  const visibleItems = filtered.slice(0, pageSize);

  async function run(name: string, fn: () => Promise<any>, ok: string) {
    setBusy(name); setError(""); setNotice("");
    try { await fn(); setNotice(ok); await load(); } catch (e: any) { setError(String(e?.message || e)); } finally { setBusy(""); }
  }

  async function addManual() {
    if (!form.value.trim()) { setError("أدخل قيمة للمراقبة."); return; }
    await run("add", () => api("/api/operations/watchlist", { method: "POST", body: JSON.stringify({ type: form.type, value: form.value.trim(), actor: "admin", reason_ar: form.reason_ar || "إضافة يدوية من مركز المراقبة." }) }), "تمت إضافة المؤشر إلى المراقبة.");
    setForm({ type: form.type, value: "", reason_ar: "" });
  }

  async function verifyAll() { await run("verify-all", () => api("/api/operations/watchlist/verify-all", { method: "POST", body: JSON.stringify({ actor: "admin" }) }), "تم تحديث التحقق لعناصر المراقبة."); }
  async function verifyOne(item: WatchItem) { await run(`verify-${item.id}`, () => api(`/api/operations/watchlist/${encodeURIComponent(item.id)}/verify`, { method: "POST", body: JSON.stringify({ actor: "admin" }) }), "تم تحديث التحقق لهذا العنصر."); }
  async function removeOne(item: WatchItem) { await run(`remove-${item.id}`, () => api(`/api/operations/watchlist/${encodeURIComponent(item.id)}/remove`, { method: "POST", body: JSON.stringify({ actor: "admin", reason: "تعطيل من مركز المراقبة." }) }), "تم تعطيل عنصر المراقبة."); }

  const active = displayItems.filter((x) => x.active !== false).length;
  const inactive = displayItems.filter((x) => x.active === false).length;
  const hits = displayItems.reduce((x, i) => x + n(i.hit_count), 0);
  const verified = displayItems.filter(isMatched).length;
  const historical = displayItems.filter(isHistorical).length;

  return (
    <main dir="rtl" className="min-h-screen bg-[#050713] px-5 py-4 text-slate-100">
      <header className="mb-3 rounded-3xl border border-white/10 bg-[#080b17]/85 px-5 py-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div><div className="text-xs text-slate-500">الرئيسية / المراقبة</div><h1 className="mt-1 text-3xl font-black">مركز المراقبة</h1></div>
          <div className="flex flex-wrap items-center gap-2">
            <Pill className={live.status === "live" ? "border-emerald-400/30 bg-emerald-500/10 text-emerald-100" : "border-amber-400/30 bg-amber-500/10 text-amber-100"}>{live.label}</Pill>
            <span className="rounded-xl border border-white/10 px-3 py-2 text-xs text-slate-400">آخر تحديث: {fmtDate(lastUpdated || live.lastEventAt)}</span>
            <button disabled={!!busy} onClick={verifyAll} className="inline-flex items-center gap-2 rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-3 py-2 text-xs font-black text-cyan-100 disabled:opacity-40"><RefreshCw className={`h-3.5 w-3.5 ${busy === "verify-all" ? "animate-spin" : ""}`} /> {busy === "verify-all" ? "جار التحقق..." : "تحقق شامل"}</button>
          </div>
        </div>
      </header>

      <section className="mb-3 grid gap-2 md:grid-cols-5">
        <Stat label="العناصر المعروضة" value={displayItems.length} />
        <Stat label="نشطة" value={active} tone="emerald" />
        <Stat label="غير نشطة" value={inactive} tone="slate" />
        <Stat label="مطابقات" value={hits} tone="amber" />
        <Stat label="بلا تطابق" value={historical || (summary?.stale || 0)} tone="cyan" />
      </section>

      {notice ? <div className="mb-3 rounded-2xl border border-emerald-400/30 bg-emerald-500/10 p-3 text-sm text-emerald-100">{notice}</div> : null}
      {error ? <div className="mb-3 rounded-2xl border border-rose-400/30 bg-rose-500/10 p-3 text-sm text-rose-100">{error}</div> : null}

      <section className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_370px]">
        <div className="overflow-hidden rounded-3xl border border-white/10 bg-[#080b17]/85">
          <div className="border-b border-white/10 p-3">
            <div className="grid gap-2 lg:grid-cols-[minmax(260px,1fr)_auto]"><div className="relative"><Search className="pointer-events-none absolute right-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" /><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="بحث في المراقبة..." className="w-full rounded-2xl border border-white/10 bg-black/20 px-9 py-2 text-xs text-slate-100 outline-none focus:border-cyan-400/35" /></div><div className="flex flex-wrap gap-2">{[["all", "الكل"], ["active", "نشطة"], ["inactive", "معطلة"], ["historical", "بلا تطابق"], ["asset", "أصول"], ["ip", "IP"], ["domain", "نطاقات"]].map(([id, label]) => <button key={id} onClick={() => setFilter(id as FilterMode)} className={`rounded-xl border px-3 py-2 text-[11px] font-black ${filter === id ? "border-cyan-400/40 bg-cyan-500/10 text-cyan-100" : "border-white/10 text-slate-400 hover:bg-white/[0.04]"}`}>{label}</button>)}</div></div>
          </div>

          <div className="overflow-x-auto"><table className="w-full text-right text-xs"><thead className="bg-white/[0.035] text-slate-500"><tr><th className="px-3 py-2">المؤشر</th><th>الحالة</th><th>المطابقات</th><th>آخر ظهور</th><th>التحقق</th><th>إجراءات</th></tr></thead><tbody>
            {visibleItems.map((item) => {
              const count = evidenceCount(item);
	              return <tr key={`${item.type}:${item.value}:${item.id}`} onClick={() => setSelected(item)} className="cursor-pointer border-t border-white/10 hover:bg-white/[0.025]"><td className="px-3 py-3"><div className="flex flex-wrap items-center gap-2"><Pill className={typeTone(item)}>{typeLabel(item)}</Pill><div className="font-black text-slate-100">{s(item.display_name || item.value)}</div>{n(item.duplicate_count) > 1 ? <Pill className="border-violet-400/25 bg-violet-500/10 text-violet-100">متعدد</Pill> : null}</div><div className="mt-1 max-w-[520px] truncate text-[11px] text-slate-500">{s(item.reason_ar)}</div></td><td><Pill className={statusTone(item)}>{statusLabel(item)}</Pill></td><td className="font-black text-amber-100">{arNum(item.hit_count || 0)}</td><td className="text-slate-400">{fmtDate(item.last_seen || item.updated_at)}</td><td><div className="flex flex-col gap-1"><span className="text-slate-300">{verificationLabel(item)}</span>{count ? <span className="text-[10px] text-cyan-300">{arNum(count)} دليل</span> : <span className="text-[10px] text-slate-500">—</span>}</div></td><td><div className="flex flex-wrap gap-1"><button onClick={(e) => { e.stopPropagation(); verifyOne(item); }} disabled={!!busy} className="rounded-lg border border-cyan-400/25 px-2 py-1 text-[10px] text-cyan-100 disabled:opacity-40">تحقق</button>{item.active !== false ? <button onClick={(e) => { e.stopPropagation(); removeOne(item); }} disabled={!!busy} className="rounded-lg border border-rose-400/25 px-2 py-1 text-[10px] text-rose-100 disabled:opacity-40">تعطيل</button> : null}</div></td></tr>;
            })}
            {!filtered.length ? <tr><td colSpan={6} className="p-6 text-center text-slate-500">لا توجد عناصر مطابقة.</td></tr> : null}
          </tbody></table></div>
          {filtered.length > visibleItems.length ? <div className="border-t border-white/10 p-3 text-center"><button onClick={() => setPageSize((x) => x + 80)} className="rounded-xl border border-white/10 px-4 py-2 text-xs font-black text-slate-200">تحميل المزيد</button></div> : null}
        </div>

        <aside className="space-y-3">
          <section className="rounded-3xl border border-white/10 bg-[#080b17]/85 p-4"><div className="mb-3 flex items-center gap-2 text-sm font-black"><Plus className="h-4 w-4 text-cyan-200" /> إضافة مؤشر</div><div className="grid gap-2"><select value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })} className="rounded-2xl border border-white/10 bg-[#090f1d] px-3 py-2 text-xs text-slate-100 outline-none"><option value="ip">IP</option><option value="asset">أصل</option><option value="domain">نطاق</option><option value="user">مستخدم</option></select><input value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} placeholder="القيمة: my-computer أو 8.8.8.8" className="rounded-2xl border border-white/10 bg-black/20 px-3 py-2 text-xs text-slate-100 outline-none" /><textarea value={form.reason_ar} onChange={(e) => setForm({ ...form, reason_ar: e.target.value })} placeholder="سبب المراقبة" rows={3} className="rounded-2xl border border-white/10 bg-black/20 px-3 py-2 text-xs text-slate-100 outline-none" /><button disabled={!!busy} onClick={addManual} className="rounded-2xl border border-emerald-400/30 bg-emerald-500/10 px-3 py-2 text-xs font-black text-emerald-100 disabled:opacity-40">إضافة للمراقبة</button></div></section>

	        <section className="rounded-3xl border border-white/10 bg-[#080b17]/85 p-4"><div className="mb-3 flex items-center gap-2 text-sm font-black"><Eye className="h-4 w-4 text-cyan-200" /> تفاصيل العنصر</div>{selected ? <div className="space-y-3"><div><div className="text-xl font-black">{s(selected.display_name || selected.value)}</div><div className="mt-1 flex flex-wrap gap-2"><Pill className={typeTone(selected)}>{typeLabel(selected)}</Pill><Pill className={statusTone(selected)}>{statusLabel(selected)}</Pill></div></div><div className="rounded-2xl border border-white/10 p-3 text-xs leading-6 text-slate-400">{s(selected.reason_ar)}</div><div className="grid grid-cols-2 gap-2 text-xs"><Info label="المصدر" value={selected.source} /><Info label="أضيف بواسطة" value={selected.created_by} /><Info label="آخر تحديث" value={fmtDate(selected.updated_at)} /><Info label="المطابقات" value={selected.hit_count || 0} /></div>{selected.case_id ? <Link href={`/${locale}/cases/${selected.case_id}`} className="block rounded-2xl border border-cyan-400/25 bg-cyan-500/10 px-3 py-2 text-center text-xs font-black text-cyan-100">فتح القضية المرتبطة</Link> : null}<EvidenceList item={selected} locale={locale} /></div> : <div className="rounded-2xl border border-white/10 p-4 text-center text-xs text-slate-500">اختر عنصرًا لعرض السبب والأدلة.</div>}</section>
        </aside>
      </section>
    </main>
  );
}

function Info({ label, value }: { label: string; value: any }) {
  return <div className="rounded-2xl border border-white/10 bg-black/10 p-3"><div className="text-[10px] text-slate-500">{label}</div><div className="mt-1 truncate text-xs font-bold text-slate-200">{s(value)}</div></div>;
}

function EvidenceList({ item, locale }: { item: WatchItem; locale: string }) {
  const evidence = Array.isArray(item.verification?.evidence) ? item.verification.evidence : [];
  return <div className="rounded-2xl border border-white/10 p-3"><div className="mb-2 text-xs font-black">أدلة التحقق</div><div className="grid gap-2">{evidence.slice(0, 6).map((e: AnyObj, idx: number) => <Link key={String(e.group_id || idx)} href={`/${locale}/alerts`} className="rounded-xl border border-white/10 p-2 text-xs hover:bg-white/[0.04]"><div className="font-bold text-slate-200">{s(e.title_ar || e.group_id)}</div><div className="mt-1 flex justify-between gap-2 text-[10px] text-slate-500"><span>{s(e.asset)}</span><span>{fmtDate(e.last_seen)}</span></div></Link>)}{!evidence.length ? <div className="rounded-xl border border-white/10 p-3 text-xs text-slate-500">لا توجد أدلة مطابقة في آخر تحقق.</div> : null}</div></div>;
}
