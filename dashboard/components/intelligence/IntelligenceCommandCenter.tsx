"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { RefreshCw, ShieldCheck, Workflow, DatabaseZap, Network, PlayCircle } from "lucide-react";

type MetricMap = Record<string, number | string | undefined>;
type TopItem = { value?: string; asset?: string; ip?: string; count?: number; events?: number };
type RuleMatch = {
  id?: string;
  title_ar?: string;
  asset?: string;
  severity?: number;
  confidence?: number;
  reason_ar?: string;
  recommended_action_ar?: string;
  evidence_count?: number;
  sources?: string[];
  playbook_hint?: string;
};
type Playbook = {
  id?: string;
  title_ar?: string;
  risk?: string;
  requires_approval?: boolean;
  steps?: string[];
  safe_actions?: string[];
  guarded_actions?: string[];
  why_ar?: string;
  asset?: string;
};
type Overview = { metrics?: MetricMap; top_assets?: TopItem[]; top_rules?: TopItem[]; top_external_ips?: TopItem[] };
type RulesResponse = { matches?: RuleMatch[]; summary?: Record<string, unknown> };
type PlaybooksResponse = { items?: Playbook[] };

const n = (v: unknown) => Number(v || 0).toLocaleString("ar");
const text = (v: unknown, fallback = "غير مرفق") => (v === null || v === undefined || v === "" ? fallback : String(v));

async function getJson<T>(url: string, fallback: T): Promise<T> {
  try {
    const res = await fetch(url, { cache: "no-store" });
    if (!res.ok) return fallback;
    return (await res.json()) as T;
  } catch {
    return fallback;
  }
}

export default function IntelligenceCommandCenter({ locale }: { locale: string }) {
  const [overview, setOverview] = useState<Overview>({});
  const [rules, setRules] = useState<RulesResponse>({ matches: [] });
  const [playbooks, setPlaybooks] = useState<PlaybooksResponse>({ items: [] });
  const [asset, setAsset] = useState("");
  const [loading, setLoading] = useState(false);

  const load = async () => {
    setLoading(true);
    const qs = asset.trim() ? `?asset=${encodeURIComponent(asset.trim())}` : "";
    const [o, r, p] = await Promise.all([
      getJson<Overview>("/api/intelligence/overview", {}),
      getJson<RulesResponse>(`/api/rules/evaluate${qs}`, { matches: [] }),
      getJson<PlaybooksResponse>(`/api/playbooks/recommend${qs}`, { items: [] }),
    ]);
    setOverview(o);
    setRules(r);
    setPlaybooks(p);
    setLoading(false);
  };

  useEffect(() => { void load(); }, []);

  const metrics = overview.metrics || {};
  const matches = rules.matches || [];
  const pbs = playbooks.items || [];

  return (
    <section className="space-y-4 text-slate-100" dir="rtl">
      <div className="rounded-3xl border border-white/10 bg-[#050915]/85 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-xs text-slate-500">الرئيسية / الذكاء التشغيلي</div>
            <h1 className="mt-1 text-2xl font-black">Rules + Playbooks + Enrichment</h1>
            <p className="mt-1 text-xs text-slate-500">محرك تشغيل يقرأ سجل S-XDR، يقيّم القواعد، ويقترح Playbooks آمنة حسب الأصل أو كل النظام.</p>
          </div>
          <div className="flex items-center gap-2">
            <input value={asset} onChange={(e) => setAsset(e.target.value)} placeholder="فلترة حسب أصل: qqq / my-computer" className="h-10 w-72 rounded-2xl border border-white/10 bg-white/[0.03] px-4 text-xs outline-none focus:border-cyan-400/60" />
            <button onClick={() => void load()} className="inline-flex h-10 items-center gap-2 rounded-2xl border border-cyan-400/30 bg-cyan-500/10 px-4 text-xs font-bold text-cyan-100 hover:bg-cyan-500/20"><RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />تحديث</button>
          </div>
        </div>
      </div>

      <div className="grid gap-3 md:grid-cols-4">
        <Metric icon={<DatabaseZap className="h-4 w-4" />} label="سجلات أمنية" value={metrics.security_records} />
        <Metric icon={<ShieldCheck className="h-4 w-4" />} label="الأصول" value={metrics.assets} />
        <Metric icon={<Network className="h-4 w-4" />} label="Suricata" value={metrics.suricata} />
        <Metric icon={<Workflow className="h-4 w-4" />} label="Wazuh" value={metrics.wazuh} />
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <main className="space-y-4">
          <Panel title="القواعد المطابقة" subtitle={`${matches.length} نتيجة`}>
            <table className="w-full text-right text-xs">
              <thead className="bg-white/[0.04] text-slate-400"><tr><th className="px-3 py-2">القاعدة</th><th className="px-3 py-2">الأصل</th><th className="px-3 py-2">الشدة</th><th className="px-3 py-2">الثقة</th><th className="px-3 py-2">الأدلة</th><th className="px-3 py-2">Playbook</th></tr></thead>
              <tbody>{matches.length ? matches.map((m, i) => <tr key={`${m.id}-${i}`} className="border-t border-white/10 hover:bg-white/[0.025]"><td className="px-3 py-2"><div className="font-black text-slate-100">{text(m.title_ar)}</div><div className="mt-1 text-[11px] leading-5 text-slate-500">{text(m.reason_ar)}</div></td><td className="px-3 py-2 font-bold text-cyan-100">{text(m.asset)}</td><td className="px-3 py-2"><Pill tone="rose">{n(m.severity)}</Pill></td><td className="px-3 py-2"><Pill tone="cyan">{n(m.confidence)}%</Pill></td><td className="px-3 py-2">{n(m.evidence_count)}</td><td className="px-3 py-2 text-slate-400">{text(m.playbook_hint)}</td></tr>) : <EmptyRow colSpan={6} text="لا توجد قواعد مطابقة حاليًا." />}</tbody>
            </table>
          </Panel>

          <Panel title="الأصول الأعلى نشاطًا" subtitle="من السجل الدائم">
            <div className="grid gap-2 md:grid-cols-2">{(overview.top_assets || []).slice(0, 10).map((item, i) => <Link key={i} href={`/${locale}/endpoints/${encodeURIComponent(text(item.asset || item.value, ""))}`} className="rounded-2xl border border-white/10 bg-white/[0.025] p-3 hover:border-cyan-400/30"><div className="font-black text-cyan-100">{text(item.asset || item.value)}</div><div className="mt-1 text-xs text-slate-500">{n(item.count || item.events)} حدث</div></Link>)}</div>
          </Panel>
        </main>

        <aside className="space-y-4">
          <Panel title="Playbooks مقترحة" subtitle={`${pbs.length} خطة`}>
            <div className="space-y-2">{pbs.map((pb, i) => <div key={`${pb.id}-${i}`} className="rounded-2xl border border-white/10 bg-[#080d1a] p-3"><div className="flex items-center justify-between gap-2"><div className="font-black text-slate-100">{text(pb.title_ar)}</div><Pill tone={pb.requires_approval ? "amber" : "cyan"}>{pb.requires_approval ? "موافقة" : "آمن"}</Pill></div><p className="mt-2 text-xs leading-5 text-slate-400">{text(pb.why_ar)}</p><ol className="mt-2 list-decimal space-y-1 pr-4 text-[11px] text-slate-500">{(pb.steps || []).slice(0, 4).map((s, idx) => <li key={idx}>{s}</li>)}</ol><button className="mt-3 inline-flex items-center gap-2 rounded-xl border border-cyan-400/20 px-3 py-2 text-[11px] font-bold text-cyan-100"><PlayCircle className="h-3.5 w-3.5" />تشغيل تجريبي</button></div>)}</div>
          </Panel>

          <Panel title="أعلى IPs خارجية" subtitle="للمراجعة">
            <div className="space-y-2">{(overview.top_external_ips || []).slice(0, 8).map((item, i) => <div key={i} className="flex items-center justify-between rounded-2xl border border-white/10 bg-white/[0.025] px-3 py-2 text-xs"><span className="font-bold text-slate-200">{text(item.ip || item.value)}</span><span className="text-slate-500">{n(item.count)} حدث</span></div>)}</div>
          </Panel>
        </aside>
      </div>
    </section>
  );
}

function Metric({ icon, label, value }: { icon: React.ReactNode; label: string; value: unknown }) { return <div className="rounded-3xl border border-white/10 bg-[#080d1a] p-4"><div className="flex items-center justify-between text-slate-400">{icon}<span className="text-xs">{label}</span></div><div className="mt-4 text-2xl font-black text-slate-100">{n(value)}</div></div>; }
function Panel({ title, subtitle, children }: { title: string; subtitle?: string; children: React.ReactNode }) { return <section className="overflow-hidden rounded-3xl border border-white/10 bg-[#050915]/85"><header className="flex items-center justify-between border-b border-white/10 px-4 py-3"><h2 className="text-sm font-black text-slate-100">{title}</h2>{subtitle ? <span className="text-xs text-slate-500">{subtitle}</span> : null}</header><div className="p-3">{children}</div></section>; }
function Pill({ children, tone = "slate" }: { children: React.ReactNode; tone?: "slate" | "cyan" | "rose" | "amber" }) { const tones = { slate: "border-white/10 bg-white/[0.04] text-slate-300", cyan: "border-cyan-400/20 bg-cyan-500/10 text-cyan-100", rose: "border-rose-400/20 bg-rose-500/10 text-rose-100", amber: "border-amber-400/20 bg-amber-500/10 text-amber-100" }; return <span className={`inline-flex rounded-full border px-2 py-1 text-[11px] font-bold ${tones[tone]}`}>{children}</span>; }
function EmptyRow({ colSpan, text }: { colSpan: number; text: string }) { return <tr><td colSpan={colSpan} className="px-3 py-10 text-center text-xs text-slate-500">{text}</td></tr>; }
