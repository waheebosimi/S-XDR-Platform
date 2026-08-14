"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Database, Search } from "lucide-react";

export const dynamic = "force-dynamic";

type AlertHistoryItem = {
  id?: string;
  source?: string;
  event_type?: string;
  record_class?: string;
  is_security_alert?: boolean;
  timestamp?: string;
  asset?: string;
  raw_asset?: string;
  agent?: string;
  src_ip?: string;
  dest_ip?: string;
  title_ar?: string;
  category_ar?: string;
  severity?: number;
  rule?: string;
  explanation_ar?: string;
  recommended_action_ar?: string;
};

type Payload = { items?: AlertHistoryItem[]; total?: number; scanned?: number; limit?: number; offset?: number; mode?: string; note_ar?: string; include_telemetry?: boolean };
type SortKey = "timestamp" | "asset" | "source" | "severity" | "record_class";
type SortDir = "asc" | "desc";

function text(v: unknown, fallback = "-") { const s = typeof v === "string" ? v : v == null ? "" : String(v); return s.trim() || fallback; }
function n(v: unknown) { const x = Number(v || 0); return Number.isFinite(x) ? x.toLocaleString("ar") : "0"; }
function formatDate(locale: string, value?: string) { if (!value) return "-"; const d = new Date(value); if (Number.isNaN(d.getTime())) return value; return new Intl.DateTimeFormat(locale === "ar" ? "ar" : "en", { dateStyle: "short", timeStyle: "short" }).format(d); }
function tone(sev?: number) { const s = Number(sev || 0); if (s >= 8) return "border-red-400/30 bg-red-500/10 text-red-100"; if (s >= 6) return "border-orange-400/30 bg-orange-500/10 text-orange-100"; if (s >= 4) return "border-amber-400/30 bg-amber-500/10 text-amber-100"; return "border-slate-500/30 bg-slate-500/10 text-slate-200"; }
function sourceLabel(src?: string) { return src === "wazuh" ? "Wazuh" : src === "suricata" ? "Suricata" : text(src); }
function classLabel(cls?: string) { if (cls === "security_alert") return "تنبيه أمني"; if (cls === "network_telemetry") return "Telemetry"; if (cls === "host_alert") return "تنبيه جهاز"; if (cls === "host_event") return "حدث جهاز"; return text(cls, "غير مصنف"); }
function classTone(cls?: string) { if (cls === "security_alert" || cls === "host_alert") return "border-red-400/20 bg-red-500/10 text-red-100"; if (cls === "network_telemetry") return "border-sky-400/20 bg-sky-500/10 text-sky-100"; return "border-white/10 bg-white/[0.04] text-slate-200"; }
function Pill({ children, className = "" }: { children: React.ReactNode; className?: string }) { return <span className={`inline-flex items-center rounded-full border px-2 py-1 text-[10px] font-bold ${className}`}>{children}</span>; }

export default function AlertHistoryPage({ params }: { params: { locale: string } }) {
  const locale = params.locale || "ar";
  const [payload, setPayload] = useState<Payload | null>(null);
  const [q, setQ] = useState("");
  const [asset, setAsset] = useState("");
  const [source, setSource] = useState("all");
  const [severity, setSeverity] = useState("0");
  const [includeTelemetry, setIncludeTelemetry] = useState(false);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [sort, setSort] = useState<SortKey>("timestamp");
  const [dir, setDir] = useState<SortDir>("desc");
  const [loading, setLoading] = useState(false);

  async function load() {
    setLoading(true);
    try {
      const qs = new URLSearchParams({ limit: "250", q, asset, source, severity_gte: severity, include_telemetry: String(includeTelemetry) });
      const res = await fetch(`/api/alerts/history?${qs.toString()}`, { cache: "no-store" });
      setPayload(await res.json());
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  const rows = useMemo(() => {
    const items = [...(payload?.items || [])];
    items.sort((a, b) => {
      const av = sort === "severity" ? Number(a.severity || 0) : text((a as any)[sort], "");
      const bv = sort === "severity" ? Number(b.severity || 0) : text((b as any)[sort], "");
      const cmp = typeof av === "number" && typeof bv === "number" ? av - bv : String(av).localeCompare(String(bv));
      return dir === "asc" ? cmp : -cmp;
    });
    return items;
  }, [payload, sort, dir]);

  function onSort(key: SortKey) { if (sort === key) setDir(dir === "asc" ? "desc" : "asc"); else { setSort(key); setDir("desc"); } }

  return (
    <main className="min-h-screen bg-[#050914] p-4 text-slate-100" dir="rtl">
      <div className="mb-3 flex items-center justify-between gap-3">
        <div>
          <div className="text-xs text-slate-500"><Link href={`/${locale}`} className="hover:text-cyan-200">الرئيسية</Link> / <Link href={`/${locale}/alerts`} className="hover:text-cyan-200">التنبيهات</Link> / السجل</div>
          <h1 className="mt-1 text-xl font-black">سجل التنبيهات</h1>
        </div>
        <div className="flex items-center gap-2">
          <Pill className="border-cyan-400/20 bg-cyan-500/10 text-cyan-100"><Database className="ml-1 h-3 w-3" />{n(payload?.total)} نتيجة</Pill>
          <Pill className="border-slate-500/20 bg-slate-500/10 text-slate-300">{loading ? "تحديث..." : "جاهز"}</Pill>
        </div>
      </div>

      <section className="mb-3 rounded-2xl border border-white/10 bg-[#08101f] p-3">
        <div className="grid gap-2 md:grid-cols-[minmax(0,1fr)_180px_150px_130px_140px_100px]">
          <label className="relative"><Search className="absolute right-3 top-2.5 h-4 w-4 text-slate-500" /><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="بحث في القاعدة، الأصل، IP..." className="w-full rounded-xl border border-white/10 bg-black/20 py-2 pr-9 text-sm outline-none focus:border-cyan-400/40" /></label>
          <input value={asset} onChange={(e) => setAsset(e.target.value)} placeholder="الأصل" className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none focus:border-cyan-400/40" />
          <select value={source} onChange={(e) => setSource(e.target.value)} className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none"><option value="all">كل المصادر</option><option value="wazuh">Wazuh</option><option value="suricata">Suricata</option></select>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm outline-none"><option value="0">كل الشدات</option><option value="4">4+</option><option value="6">6+</option><option value="8">8+</option></select>
          <label className="flex items-center justify-center gap-2 rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-xs text-slate-300"><input type="checkbox" checked={includeTelemetry} onChange={(e) => setIncludeTelemetry(e.target.checked)} /> إظهار Telemetry</label>
          <button onClick={load} className="rounded-xl bg-cyan-400 px-4 py-2 text-sm font-black text-slate-950 hover:bg-cyan-300">تطبيق</button>
        </div>
      </section>

      <section className="overflow-hidden rounded-2xl border border-white/10 bg-[#07101f]">
        <table className="w-full table-fixed text-right text-xs">
          <thead className="bg-white/[0.04] text-slate-400">
            <tr>
              <th className="w-9 px-2 py-2"></th>
              <th className="px-3 py-2 text-right">التنبيه</th>
              <th className="w-40 px-3 py-2"><SortButton label="الأصل" k="asset" sort={sort} dir={dir} onClick={onSort} /></th>
              <th className="w-28 px-3 py-2"><SortButton label="المصدر" k="source" sort={sort} dir={dir} onClick={onSort} /></th>
              <th className="w-32 px-3 py-2"><SortButton label="النوع" k="record_class" sort={sort} dir={dir} onClick={onSort} /></th>
              <th className="w-24 px-3 py-2"><SortButton label="الشدة" k="severity" sort={sort} dir={dir} onClick={onSort} /></th>
              <th className="w-44 px-3 py-2"><SortButton label="الوقت" k="timestamp" sort={sort} dir={dir} onClick={onSort} /></th>
            </tr>
          </thead>
          <tbody>
            {rows.map((item, index) => {
              const id = item.id || `${index}`;
              const open = expanded === id;
              return (
                <>
                  <tr key={id} className="border-t border-white/10 hover:bg-white/[0.03]">
                    <td className="px-2 py-2"><button onClick={() => setExpanded(open ? null : id)} className="rounded-lg border border-white/10 px-2 py-1 text-slate-300">{open ? "−" : "+"}</button></td>
                    <td className="px-3 py-2"><div className="truncate font-black text-slate-100">{text(item.title_ar)}</div><div className="mt-1 truncate text-[11px] text-slate-500">الأصل: {text(item.rule)}</div></td>
                    <td className="truncate px-3 py-2 font-bold text-cyan-100">{text(item.asset || item.agent)}</td>
                    <td className="px-3 py-2">{sourceLabel(item.source)}</td>
                    <td className="px-3 py-2"><Pill className={classTone(item.record_class)}>{classLabel(item.record_class)}</Pill></td>
                    <td className="px-3 py-2"><Pill className={tone(item.severity)}>{n(item.severity)}</Pill></td>
                    <td className="px-3 py-2 text-slate-500">{formatDate(locale, item.timestamp)}</td>
                  </tr>
                  {open ? <tr key={`${id}-details`} className="border-t border-white/10 bg-black/20"><td></td><td colSpan={6} className="px-3 py-3"><div className="grid gap-3 lg:grid-cols-[1fr_320px]"><div><div className="text-sm font-black text-slate-100">{text(item.title_ar)}</div><p className="mt-2 text-xs leading-6 text-slate-300">{text(item.explanation_ar, "لا يوجد شرح إضافي.")}</p><p className="mt-2 text-xs leading-6 text-cyan-100/80">{text(item.recommended_action_ar, "راجع السياق واربط الحدث بقضية عند الحاجة.")}</p><div className="mt-3 rounded-xl border border-white/10 bg-white/[0.03] p-3 text-[11px] text-slate-400">القاعدة الأصلية: <span className="text-slate-100">{text(item.rule)}</span></div></div><div className="rounded-xl border border-white/10 bg-white/[0.03] p-3 text-[11px] text-slate-400"><div>البيانات الخام asset: <span className="text-slate-100">{text(item.raw_asset)}</span></div><div className="mt-1">Source IP: <span className="text-slate-100">{text(item.src_ip)}</span></div><div className="mt-1">Dest IP: <span className="text-slate-100">{text(item.dest_ip)}</span></div><div className="mt-1">Event type: <span className="text-slate-100">{text(item.event_type)}</span></div></div></div></td></tr> : null}
                </>
              );
            })}
            {!rows.length ? <tr><td colSpan={7} className="px-3 py-8 text-center text-slate-500">لا توجد نتائج في السجل.</td></tr> : null}
          </tbody>
        </table>
      </section>
    </main>
  );
}

function SortButton({ label, k, sort, dir, onClick }: { label: string; k: SortKey; sort: SortKey; dir: SortDir; onClick: (k: SortKey) => void }) {
  const active = sort === k;
  return <button onClick={() => onClick(k)} className={`inline-flex items-center gap-1 ${active ? "text-cyan-100" : "text-slate-400 hover:text-slate-100"}`}>{label}{active ? (dir === "desc" ? <ArrowDown className="h-3 w-3" /> : <ArrowUp className="h-3 w-3" />) : null}</button>;
}
