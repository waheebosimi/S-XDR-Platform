"use client";
import Link from "next/link";

export type AnyObj = Record<string, any>;
export const s = (v: any, fallback = "—") => v === null || v === undefined || v === "" ? fallback : String(v);
export const n = (v: any) => Number.isFinite(Number(v)) ? Number(v) : 0;
export const arr = (v: any): any[] => Array.isArray(v) ? v : [];
export const fmt = (v: any, locale = "ar") => {
  if (!v) return "—";
  const d = new Date(String(v));
  if (Number.isNaN(d.getTime())) return String(v);
  return new Intl.DateTimeFormat(locale === "ar" ? "ar" : "en", { dateStyle: "short", timeStyle: "short" }).format(d);
};
export const riskTone = (risk: any) => n(risk) >= 80 ? "rose" : n(risk) >= 60 ? "amber" : n(risk) >= 40 ? "cyan" : "slate";

export function Shell({ children }: { children: React.ReactNode }) {
  return <main dir="rtl" className="min-h-screen bg-[#050712] p-4 text-slate-100 print:bg-white print:p-0 print:text-black">{children}</main>;
}
export function Header({ crumb, title, subtitle, actions }: { crumb: string; title: string; subtitle?: string; actions?: React.ReactNode }) {
  return <header className="mb-3 rounded-2xl border border-white/10 bg-[#080b17]/90 px-4 py-3 print:border-slate-300 print:bg-white">
    <div className="text-xs text-slate-500 print:text-slate-600">{crumb}</div>
    <div className="mt-1 flex flex-wrap items-end justify-between gap-3">
      <div><h1 className="text-2xl font-black">{title}</h1>{subtitle ? <p className="mt-1 text-xs text-slate-500 print:text-slate-600">{subtitle}</p> : null}</div>
      <div className="flex flex-wrap gap-2 print:hidden">{actions}</div>
    </div>
  </header>;
}
export function Card({ title, children, action }: { title?: string; children: React.ReactNode; action?: React.ReactNode }) {
  return <section className="rounded-2xl border border-white/10 bg-[#080b17]/90 p-3 print:border-slate-300 print:bg-white">
    {title ? <div className="mb-2 flex items-center justify-between gap-2"><h2 className="text-sm font-black">{title}</h2>{action}</div> : null}{children}
  </section>;
}
export function Stat({ label, value, hint }: { label: string; value: any; hint?: string }) {
  return <div className="rounded-2xl border border-white/10 bg-[#080b17]/90 p-3 print:border-slate-300 print:bg-white"><div className="text-2xl font-black">{s(value)}</div><div className="text-[10px] text-slate-500">{label}</div>{hint ? <div className="mt-1 text-[10px] text-slate-600">{hint}</div> : null}</div>;
}
export function Pill({ children, tone = "slate" }: { children: React.ReactNode; tone?: string }) {
  const map: Record<string, string> = { rose: "border-rose-400/40 bg-rose-500/10 text-rose-100", amber: "border-amber-400/40 bg-amber-500/10 text-amber-100", cyan: "border-cyan-400/40 bg-cyan-500/10 text-cyan-100", emerald: "border-emerald-400/40 bg-emerald-500/10 text-emerald-100", violet: "border-violet-400/40 bg-violet-500/10 text-violet-100", slate: "border-white/10 bg-white/5 text-slate-300" };
  return <span className={`inline-flex rounded-full border px-2 py-0.5 text-[10px] font-bold ${map[tone] || map.slate}`}>{children}</span>;
}
export function ButtonLink({ href, children, tone = "slate" }: { href: string; children: React.ReactNode; tone?: string }) {
  const color = tone === "cyan" ? "border-cyan-400/30 text-cyan-100" : tone === "amber" ? "border-amber-400/30 text-amber-100" : tone === "rose" ? "border-rose-400/30 text-rose-100" : "border-white/10 text-slate-200";
  return <Link href={href} className={`rounded-xl border px-3 py-1.5 text-xs ${color}`}>{children}</Link>;
}
export function Info({ label, value }: { label: string; value: any }) {
  return <div className="rounded-xl border border-white/10 bg-white/[0.025] p-2 print:border-slate-200"><div className="text-[10px] text-slate-500">{label}</div><div className="mt-1 break-words text-xs font-bold">{s(value)}</div></div>;
}
export async function getJson<T = AnyObj>(url: string, fallback: T): Promise<T> {
  try { const res = await fetch(url, { cache: "no-store" }); if (!res.ok) return fallback; return await res.json(); } catch { return fallback; }
}
export function Empty({ text = "لا توجد بيانات." }) { return <div className="py-8 text-center text-xs text-slate-500">{text}</div>; }
export function CaseLink({ locale, id, children }: { locale: string; id: any; children?: React.ReactNode }) {
  return <Link className="rounded-lg border border-white/10 px-2 py-1 text-[10px] text-cyan-100" href={`/${locale}/cases/${encodeURIComponent(s(id, ""))}`}>{children || "فتح القضية"}</Link>;
}
